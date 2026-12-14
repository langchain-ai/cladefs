// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import Darwin
import ExtensionFoundation
import Foundation
import FSKit
import OSLog

private let logger = Logger(subsystem: "com.semistrict.cladefs.filesystem", category: "extension")

@main
struct CladeFSExtension: UnaryFileSystemExtension {
    var fileSystem: FSUnaryFileSystem & FSUnaryFileSystemOperations {
        CladeFSUnaryFileSystem()
    }
}

/// Bridges an `FSBlockDeviceResource` into `CladefsBlockCallbacks` for Rust's `CallbackBacking`.
private final class BlockResourceBridge {
    let resource: FSBlockDeviceResource

    init(resource: FSBlockDeviceResource) {
        self.resource = resource
    }
}

private func blockReadCallback(
    ctx: UnsafeMutableRawPointer?,
    offset: UInt64,
    buf: UnsafeMutablePointer<UInt8>?,
    len: Int
) -> Int32 {
    guard let ctx, let buf else { return EINVAL }
    let bridge = Unmanaged<BlockResourceBridge>.fromOpaque(ctx).takeUnretainedValue()
    let rawBuf = UnsafeMutableRawBufferPointer(start: buf, count: len)
    do {
        let got = try bridge.resource.read(into: rawBuf, startingAt: off_t(offset), length: len)
        if got < len {
            rawBuf.baseAddress?.advanced(by: got).initializeMemory(as: UInt8.self, repeating: 0, count: len - got)
        }
        return 0
    } catch let err as NSError {
        return err.domain == NSPOSIXErrorDomain ? Int32(err.code) : EIO
    }
}

private func blockDropCallback(ctx: UnsafeMutableRawPointer?) {
    guard let ctx else { return }
    Unmanaged<BlockResourceBridge>.fromOpaque(ctx).release()
}

/// Checks bundled `unkernel-fs-hardened` (AOT wasm2c helper), optional `unkernel.wasm` (legacy
/// V8 fallback for non-ext4/XFS images), and `cladefs-lisafsd` inside the containing `.app` or
/// `.appex`.
private func locateBundledArtifacts() -> (w2c: String?, wasm: String?, lisafsd: String, cache: String)? {
    let candidates: [Bundle] = [
        Bundle.main,
        // Extension lives at `CladeFS.app/Contents/Extensions/CladeFSExtension.appex`
        Bundle(url: Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()),
    ].compactMap { $0 }

    var w2cPath: String?
    var wasmPath: String?
    var lisafsdPath: String?
    for b in candidates {
        if w2cPath == nil, let p = b.path(forResource: "unkernel-fs-hardened", ofType: nil) {
            w2cPath = p
        }
        if wasmPath == nil, let p = b.path(forResource: "unkernel", ofType: "wasm") {
            wasmPath = p
        }
        if lisafsdPath == nil, let p = b.path(forResource: "cladefs-lisafsd", ofType: nil) {
            lisafsdPath = p
        }
    }
    guard (w2cPath != nil || wasmPath != nil), let lisafsd = lisafsdPath else {
        return nil
    }
    let cacheDir = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
        ?? FileManager.default.temporaryDirectory
    let cachePath = cacheDir.appendingPathComponent("unkernel.wasm.v8cache").path
    return (w2cPath, wasmPath, lisafsd, cachePath)
}

/// Checks whether a local disk image starts with ext4 (`0xEF53 @ 0x438`) or XFS (`"XFSB" @ 0x0`)
/// superblock magic, which are handled directly by the lean hardened `unkernel-fs-hardened` AOT
/// kernel with zero JIT.
private func isExt4OrXfsImage(_ url: URL) -> Bool {
    guard let fh = try? FileHandle(forReadingFrom: url) else { return false }
    defer { try? fh.close() }
    guard let data = try? fh.read(upToCount: 0x440), data.count >= 0x440 else { return false }
    let bytes = [UInt8](data)
    let isXfs = bytes[0] == 0x58 && bytes[1] == 0x46 && bytes[2] == 0x53 && bytes[3] == 0x42
    let isExt4 = bytes[0x438] == 0x53 && bytes[0x439] == 0xEF
    return isXfs || isExt4
}

/// Runs a fast startup check verifying whether `MAP_JIT` is allowed inside this FSKit sandbox
/// (only needed when falling back to legacy V8 `unkernel.wasm`; the AOT `unkernel-fs-hardened`
/// backend requires zero JIT).
private func probeMapJit() -> Bool {
    let ptr = mmap(nil, 65536, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0)
    if ptr == MAP_FAILED {
        logger.notice("MAP_JIT unavailable in FSKit sandbox (errno=\(errno)); AOT wasm2c backend unaffected")
        return false
    }
    munmap(ptr!, 65536)
    logger.notice("MAP_JIT available in FSKit sandbox")
    return true
}

@objc
final class CladeFSUnaryFileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations {
    private var loadedVolume: CladeFSBaseVolume?
    private var securityScopedURL: URL?

    func didFinishLoading() {
        _ = probeMapJit()
    }

    func probeResource(
        resource: FSResource,
        replyHandler: @escaping (FSProbeResult?, (any Error)?) -> Void
    ) {
        let containerID = FSContainerIdentifier(uuid: UUID())
        if let pathRes = resource as? FSPathURLResource {
            let name = pathRes.url.deletingPathExtension().lastPathComponent
            replyHandler(.usable(name: name.isEmpty ? "Linux Disk" : name, containerID: containerID), nil)
            return
        }
        if let urlRes = resource as? FSGenericURLResource {
            let name = urlRes.url.lastPathComponent
            replyHandler(.usable(name: name.isEmpty ? "Linux Disk" : name, containerID: containerID), nil)
            return
        }
        if let blockRes = resource as? FSBlockDeviceResource {
            // Check Linux ext4 (0xEF53 @ 0x438), XFS ("XFSB" @ 0x0), or EROFS (0xE0F5E1E2 @ 0x400).
            var buf = [UInt8](repeating: 0, count: 4096)
            let ok = buf.withUnsafeMutableBytes { raw -> Bool in
                (try? blockRes.read(into: raw, startingAt: 0, length: 4096)) != nil
            }
            if ok && Self.hasLinuxFsMagic(buf) {
                replyHandler(.usable(name: "LinuxVolume", containerID: containerID), nil)
            } else {
                replyHandler(.notRecognized, nil)
            }
            return
        }
        replyHandler(.notRecognized, nil)
    }

    private static func hasLinuxFsMagic(_ head: [UInt8]) -> Bool {
        guard head.count >= 0x440 else { return false }
        // XFS superblock magic "XFSB" at offset 0
        if head[0] == 0x58 && head[1] == 0x46 && head[2] == 0x53 && head[3] == 0x42 {
            return true
        }
        // ext2/3/4 magic 0xEF53 (LE) at offset 0x438
        if head[0x438] == 0x53 && head[0x439] == 0xEF {
            return true
        }
        // EROFS magic 0xE0F5E1E2 (LE) at offset 0x400
        if head[0x400] == 0xE2 && head[0x401] == 0xE1 && head[0x402] == 0xF5 && head[0x403] == 0xE0 {
            return true
        }
        return false
    }

    func loadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler: @escaping (FSVolume?, (any Error)?) -> Void
    ) {
        let jitOk = probeMapJit()
        logger.notice("loadResource jit=\(jitOk) options=\(options.taskOptions.joined(separator: " "), privacy: .public)")

        var volName = "Linux Disk"
        if let pathRes = resource as? FSPathURLResource {
            let name = pathRes.url.deletingPathExtension().lastPathComponent
            if !name.isEmpty { volName = name }
        } else if let urlRes = resource as? FSGenericURLResource {
            let name = urlRes.url.lastPathComponent
            if !name.isEmpty { volName = name }
        } else if resource is FSBlockDeviceResource {
            volName = "LinuxDisk"
        }

        let volume: CladeFSBaseVolume
        if #available(macOS 27.0, *) {
            volume = CladeFSVolumeV3(
                volumeID: FSVolume.Identifier(uuid: UUID()),
                volumeName: FSFileName(string: volName),
                resource: resource,
                loadOptions: options.taskOptions
            )
        } else {
            volume = CladeFSVolume(
                volumeID: FSVolume.Identifier(uuid: UUID()),
                volumeName: FSFileName(string: volName),
                resource: resource,
                loadOptions: options.taskOptions
            )
        }
        self.loadedVolume = volume
        self.containerStatus = .ready
        replyHandler(volume, nil)
    }

    func unloadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler: @escaping ((any Error)?) -> Void
    ) {
        if let vol = loadedVolume {
            vol.closeIfNeeded()
            loadedVolume = nil
        }
        self.containerStatus = .notReady(status: NSError(domain: NSPOSIXErrorDomain, code: 0))
        replyHandler(nil)
    }
}

/// Mounts the underlying `FSResource` using combined load + activate options (invoked by `CladeFSVolume.activate`).
func mountCladeFSResource(
    resource: FSResource,
    optionStrings: [String],
    outScopedURL: inout URL?
) throws -> OpaquePointer {
    let jitOk = probeMapJit()
    logger.notice("activate mount options=\(optionStrings.joined(separator: " "), privacy: .public)")

    // Parse both `["-o", "ro,cell=..."]` and `["--rdonly", "cell=..."]`.
    var tokens: [String] = []
    var i = 0
    while i < optionStrings.count {
        let tok = optionStrings[i]
        if tok == "-o", i + 1 < optionStrings.count {
            tokens.append(contentsOf: optionStrings[i + 1].split(separator: ",").map(String.init))
            i += 2
        } else if tok.hasPrefix("-o") && tok.count > 2 {
            tokens.append(contentsOf: tok.dropFirst(2).split(separator: ",").map(String.init))
            i += 1
        } else {
            tokens.append(contentsOf: tok.split(separator: ",").map(String.init))
            i += 1
        }
    }

    let readOnly = tokens.contains("--rdonly") || tokens.contains("ro") || tokens.contains("-r") || tokens.contains("rdonly")
    let cellOpt = tokens.first(where: { $0.hasPrefix("cell=") }).map { String($0.dropFirst("cell=".count)) }
    let bucketOpt = tokens.first(where: { $0.hasPrefix("bucket=") }).map { String($0.dropFirst("bucket=".count)) }
    let grpcOpt = tokens.first(where: { $0.hasPrefix("grpc=") }).map { String($0.dropFirst("grpc=".count)) }

    guard let artifacts = locateBundledArtifacts() else {
        throw NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(ENOENT),
            userInfo: [NSLocalizedDescriptionKey: "Missing bundled unkernel-fs-hardened/unkernel.wasm or cladefs-lisafsd (MAP_JIT=\(jitOk))"]
        )
    }

    // Prefer the hardened AOT `wasm2c` subprocess (`unkernel-fs-hardened`) for local ext4 and XFS
    // disk images (zero JIT, OS process isolation). Use `unkernel.wasm` (when bundled) for
    // callback/cell backings or non-ext4/XFS filesystems (NTFS, exFAT, FAT, EROFS, squashfs).
    let selectedKernel: String = {
        if let pathRes = resource as? FSPathURLResource,
           (cellOpt == nil || cellOpt!.isEmpty),
           let w2c = artifacts.w2c,
           (artifacts.wasm == nil || isExt4OrXfsImage(pathRes.url)) {
            return w2c
        }
        return artifacts.wasm ?? artifacts.w2c!
    }()

    var errBuf = [CChar](repeating: 0, count: 1024)
    var errCode: Int32 = EIO
    var handle: OpaquePointer?

    try selectedKernel.withCString { kPtr in
        try artifacts.lisafsd.withCString { lPtr in
            try artifacts.cache.withCString { cPtr in
                var cfg = CladefsMountConfig(
                    kernel_path: kPtr,
                    lisafsd_path: lPtr,
                    wasm_cache_path: cPtr,
                    memory_mib: 256,
                    read_only: readOnly
                )

                if let pathRes = resource as? FSPathURLResource {
                    let url = pathRes.url
                    if url.startAccessingSecurityScopedResource() {
                        outScopedURL = url
                    }
                    cfg.read_only = readOnly || !pathRes.isWritable
                    var targetStr = url.path
                    if let cellSpec = cellOpt, !cellSpec.isEmpty {
                        let segCount = cellSpec.split(separator: "/").count
                        if segCount == 2 {
                            // Persistent RW/RO cell served by the local cladefsd service:
                            // `-o cell=<tenant>/<cell>[,grpc=<sock>][,ro]`
                            var u = "cladefs://cell/\(cellSpec)"
                            if let g = grpcOpt, !g.isEmpty {
                                let encG = g.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? g
                                u += "?grpc=\(encG)"
                            }
                            targetStr = u
                            cfg.read_only = readOnly
                        } else {
                            let encCfg = url.path.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? url.path
                            var u = "cladefs://version/\(cellSpec)?config=\(encCfg)"
                            if let b = bucketOpt, !b.isEmpty {
                                let encB = b.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? b
                                u += "&bucket=\(encB)"
                            }
                            if let g = grpcOpt, !g.isEmpty {
                                let encG = g.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? g
                                u += "&grpc=\(encG)"
                            }
                            targetStr = u
                            cfg.read_only = true
                        }
                    }
                    if targetStr == url.path {
                        handle = try GuestTools.withMountGuest(image: url, guest: artifacts.lisafsd) { path in
                            path.withCString { guest in
                                var local = cfg
                                local.lisafsd_path = guest
                                return cladefs_fskit_mount_target(targetStr, &local, &errBuf, errBuf.count)
                            }
                        }
                    } else {
                        handle = cladefs_fskit_mount_target(targetStr, &cfg, &errBuf, errBuf.count)
                    }
                } else if let urlRes = resource as? FSGenericURLResource {
                    let urlStr = urlRes.url.absoluteString
                    handle = urlStr.withCString { targetPtr in
                        cladefs_fskit_mount_target(targetPtr, &cfg, &errBuf, errBuf.count)
                    }
                } else if let blockRes = resource as? FSBlockDeviceResource {
                    logger.notice("activate block bsd=\(blockRes.bsdName, privacy: .public) blockSize=\(blockRes.blockSize) blockCount=\(blockRes.blockCount) isWritable=\(blockRes.isWritable) readOnlyOpt=\(readOnly)")
                    if !readOnly && blockRes.isWritable {
                        // FSKit's `FSBlockDeviceResource` exposes no drive-cache flush barrier
                        // (`metadataFlush` only covers `delayedMetadataWrite`). Refuse read-write
                        // block-device mounts rather than silently dropping guest `fsync` barriers.
                        let msg = "Read-write FSBlockDeviceResource mounts are unsupported (FSKit lacks a drive flush barrier); mount read-only with -o ro"
                        _ = msg.withCString { src in
                            strlcpy(&errBuf, src, errBuf.count)
                        }
                        errCode = ENOTSUP
                        handle = nil
                    } else {
                        let bridge = BlockResourceBridge(resource: blockRes)
                        let ctx = Unmanaged.passRetained(bridge).toOpaque()
                        let diskSize = blockRes.blockCount * blockRes.blockSize
                        var callbacks = CladefsBlockCallbacks(
                            ctx: ctx,
                            disk_size: diskSize,
                            read_only: true,
                            read_fn: blockReadCallback,
                            write_fn: nil,
                            flush_fn: nil,
                            drop_fn: blockDropCallback
                        )
                        cfg.read_only = true
                        handle = cladefs_fskit_mount_block(&callbacks, &cfg, &errBuf, errBuf.count)
                    }
                }
            }
        }
    }

    guard let rawHandle = handle else {
        let msg = String(cString: errBuf)
        logger.error("activate mount failed: \(msg, privacy: .public)")
        if let scoped = outScopedURL {
            scoped.stopAccessingSecurityScopedResource()
            outScopedURL = nil
        }
        throw NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(errCode),
            userInfo: [NSLocalizedDescriptionKey: msg.isEmpty ? "Failed to mount volume" : msg]
        )
    }
    return rawHandle
}
