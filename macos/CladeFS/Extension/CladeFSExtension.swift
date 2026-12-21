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

/// Locates the bundled fused guest `unkernel-fs-hardened` (the `unkernel` kernel with `lisafsd`
/// linked into it, compiled AOT by `wasm2c`) inside the containing `.app` or `.appex`.
private func locateBundledFusedGuest() -> String? {
    let candidates: [Bundle] = [
        Bundle.main,
        // Extension lives at `CladeFS.app/Contents/Extensions/CladeFSExtension.appex`
        Bundle(url: Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()),
    ].compactMap { $0 }
    return candidates.lazy.compactMap { $0.path(forResource: "unkernel-fs-hardened", ofType: nil) }.first
}

@objc
final class CladeFSUnaryFileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations {
    private var loadedVolume: CladeFSBaseVolume?
    private var securityScopedURL: URL?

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
            // CladeFS mounts XFS only: its superblock magic "XFSB" at offset 0.
            var buf = [UInt8](repeating: 0, count: 4096)
            let ok = buf.withUnsafeMutableBytes { raw -> Bool in
                (try? blockRes.read(into: raw, startingAt: 0, length: 4096)) != nil
            }
            if ok && buf.starts(with: Array("XFSB".utf8)) {
                replyHandler(.usable(name: "LinuxVolume", containerID: containerID), nil)
            } else {
                replyHandler(.notRecognized, nil)
            }
            return
        }
        replyHandler(.notRecognized, nil)
    }

    func loadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler: @escaping (FSVolume?, (any Error)?) -> Void
    ) {
        logger.notice("loadResource options=\(options.taskOptions.joined(separator: " "), privacy: .public)")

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

    guard let kernel = locateBundledFusedGuest() else {
        throw NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(ENOENT),
            userInfo: [NSLocalizedDescriptionKey: "Missing bundled unkernel-fs-hardened"]
        )
    }

    var errBuf = [CChar](repeating: 0, count: 1024)
    var errCode: Int32 = EIO
    var handle: OpaquePointer?

    kernel.withCString { kPtr in
        var cfg = CladefsMountConfig(
            kernel_path: kPtr,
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
            handle = cladefs_fskit_mount_target(targetStr, &cfg, &errBuf, errBuf.count)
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
