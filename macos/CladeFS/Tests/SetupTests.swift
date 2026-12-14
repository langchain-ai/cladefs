// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#if SETUP_TESTS
import AppKit
import Foundation
import FSKit

/// Run inside the real bundle with isolated CLI doubles. The formatter below only receives file URLs.
@main
struct SetupTests {
    @MainActor
    static func main() async throws {
        _ = NSApplication.shared
        let menu = NSMenu()
        CladeFSAppDelegate().menuNeedsUpdate(menu)
        let items = menu.items.map(\.title)
        if #available(macOS 27, *) {
            precondition(items.prefix(2) == ["New Disk Image…", "Mount Linux Disk Image…"])
        } else {
            precondition(!items.contains("New Disk Image…"))
        }
        for term in ["CladeFS", "Cell", "Service"] {
            precondition(!items.contains { $0.contains(term) })
        }

        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try! fm.removeItem(at: root) }
        if CommandLine.arguments.contains("--packages") || CommandLine.arguments.contains("--images") {
            try checkPackages(in: root.appendingPathComponent("packages"))
        }
        if CommandLine.arguments.contains("--images") {
            try checkImages(in: root)
        }
        if CommandLine.arguments.contains("--live") {
            guard #available(macOS 27, *) else { throw SetupError("Live mounts require macOS 27.") }
            try await checkLiveMount(in: root)
        }
        for provider in StorageProvider.allCases {
            try check(provider, root: root.appendingPathComponent(provider.tool))
        }
        print("Local menu, provider setup, retries and key-pinned formatting verified")
    }

    // The in-process tests bypass FSClient, app provisioning and the extension sandbox.
    @available(macOS 27, *)
    @MainActor
    static func checkLiveMount(in root: URL) async throws {
        let image = root.appendingPathComponent("GuestTest-\(UUID()).img")
        try DiskImageFormat.ntfs.create(at: image, sizeMiB: 64)
        let payload = Data("Written through FSKit".utf8)
        for readOnly in [false, true] {
            print("Mounting through FSClient (readOnly=\(readOnly))")
            fflush(stdout)
            let resource = FSPathURLResource(url: image, writable: !readOnly)
            let volume = try await CladeFSModel.mountVolume(resource, readOnly: readOnly)
            let file = volume.appendingPathComponent("roundtrip.txt")
            do {
                if readOnly {
                    let descriptor = open(file.path, O_WRONLY)
                    if descriptor >= 0 {
                        close(descriptor)
                        throw SetupError("Read-only mount allowed writes")
                    }
                    guard errno == EROFS else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                } else {
                    try payload.write(to: file, options: .withoutOverwriting)
                }
                guard try Data(contentsOf: file) == payload else { throw SetupError("FSKit contents differ") }
            } catch {
                try NSWorkspace.shared.unmountAndEjectDevice(at: volume)
                throw error
            }
            try NSWorkspace.shared.unmountAndEjectDevice(at: volume)
        }
        print("Verified live FSKit NTFS write and read-only remount")
    }

    static func checkPackages(in cache: URL) throws {
        let tools = try GuestTools(cache: cache)
        let offline = try GuestTools(cache: cache) { _ in throw SetupError("Unexpected network access") }
        let guest = try locateBundledUnkernelArtifacts().lisafsd
        for tool in GuestTools.Tool.allCases {
            for source in [tools, offline] {
                try source.withTree(tool: tool, guest: guest) { tree in
                    let executable = try Data(contentsOf: URL(fileURLWithPath: tree + "/tools/" + tool.rawValue))
                    precondition(executable.starts(with: [0x7f, 69, 76, 70]))
                }
            }
        }
        let package = GuestTools.catalog.first!
        let url = cache.appendingPathComponent(package.sha256)
        var bytes = try Data(contentsOf: url)
        bytes[0] ^= 1
        try bytes.write(to: url)
        do {
            _ = try offline.load(package)
            preconditionFailure("Accepted corrupted package")
        } catch is GuestTools.Failure {
            precondition(!FileManager.default.fileExists(atPath: url.path))
        }
        let badSource = try GuestTools(cache: cache) { _ in bytes }
        do {
            _ = try badSource.load(package)
            preconditionFailure("Published corrupted download")
        } catch is GuestTools.Failure {
            precondition(!FileManager.default.fileExists(atPath: url.path))
        }
        _ = try tools.load(package)
        print("Verified cold downloads, offline reuse and corrupt cache recovery")
    }

    static func checkImages(in root: URL) throws {
        let fm = FileManager.default
        let artifacts = try locateBundledUnkernelArtifacts()
        let kernel = artifacts.kernel
        let guest = artifacts.lisafsd
        let cache = root.appendingPathComponent("kernel.cache").path
        let packages = root.appendingPathComponent("packages")
        for format in DiskImageFormat.allCases {
            let image = root.appendingPathComponent("test \(format.rawValue).img")
            try format.create(at: image, sizeMiB: format.minimumMiB, cache: packages)
            let bytes = try fm.attributesOfItem(atPath: image.path)[.size] as! NSNumber
            precondition(bytes.uint64Value == format.minimumMiB << 20)
            func mount(readOnly: Bool) throws -> OpaquePointer {
                var error = [CChar](repeating: 0, count: 4096)
                let volume = try GuestTools.withMountGuest(image: image, guest: guest, cache: packages) { path in
                    kernel.withCString { k in
                        path.withCString { g in
                            cache.withCString { c in
                                var cfg = CladefsMountConfig(kernel_path: k, lisafsd_path: g, wasm_cache_path: c,
                                                             memory_mib: 256, read_only: readOnly)
                                return cladefs_fskit_mount_target(image.path, &cfg, &error, error.count)
                            }
                        }
                    }
                }
                guard let volume else { throw SetupError("\(format): \(String(cString: error))") }
                return volume
            }
            let volume = try mount(readOnly: false)
            var info = CladefsStatFs()
            let status = cladefs_fskit_statfs(volume, &info)
            let name = Array("test.txt".utf8)
            let payload = Array("Saved in the guest".utf8)
            var item = CladefsStat()
            var count = 0
            precondition(cladefs_fskit_create(volume, 2, name, name.count, 0o644, getuid(), getgid(), &item) == 0)
            precondition(cladefs_fskit_write(volume, item.item_id, 0, payload, payload.count, &count) == 0)
            precondition(count == payload.count)
            let closed = cladefs_fskit_unmount(volume)
            precondition(status == 0 && info.free_blocks > 0 && closed == 0)
            let reopened = try mount(readOnly: true)
            precondition(cladefs_fskit_lookup(reopened, 2, name, name.count, &item) == 0)
            var buffer = [UInt8](repeating: 0, count: payload.count)
            precondition(cladefs_fskit_read(reopened, item.item_id, 0, &buffer, payload.count, &count) == 0)
            precondition(count == payload.count && buffer == payload)
            precondition(cladefs_fskit_write(reopened, item.item_id, 0, payload, payload.count, &count) == EROFS)
            precondition(cladefs_fskit_unmount(reopened) == 0)
            print("Mounted \(format.rawValue)")
        }
        let existing = root.appendingPathComponent("existing.img")
        let original = Data("keep this".utf8)
        try original.write(to: existing)
        do {
            try DiskImageFormat.ext4.create(at: existing, sizeMiB: 512)
            preconditionFailure("replaced an existing file")
        } catch is SetupError {
            let contents = try Data(contentsOf: existing)
            precondition(contents == original)
        }
    }

    static func check(_ provider: StorageProvider, root: URL) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        let config = root.appendingPathComponent("cladefsd.toml")
        try Data().write(to: config)
        let local = try BucketSetup.hasBucket(in: root)
        precondition(!local)
        let script = root.appendingPathComponent("cli")
        let fixture = #"""
        #!/bin/sh
        set -eu
        echo "$*" >> "$ROOT/calls"
        case "$*" in
          "config get-value project") echo demo ;;
          "storage buckets create gs://cladefs-"*" --project=demo --location=US --uniform-bucket-level-access --public-access-prevention --quiet") ;;
          "configure export-credentials --format process") echo '{"AccessKeyId":"test-id","SecretAccessKey":"test-key"}' ;;
          "configure get region") echo eu-west-1 ;;
          "s3api create-bucket --bucket cladefs-"*" --region eu-west-1 --create-bucket-configuration LocationConstraint=eu-west-1") ;;
          "accounts list --per-page 2") echo '[{"name":"example","id":"11111111111111111111111111111111"}]' ;;
          "accounts tokens permission-groups list --name Workers R2 Storage Bucket Item Write") echo '[{"name":"Workers R2 Storage Bucket Item Write","id":"write"}]' ;;
          "r2 buckets create --name cladefs-"*) ;;
          "accounts tokens create --name cladefs-"*)
            test "$CLOUDFLARE_ACCOUNT_ID" = 11111111111111111111111111111111
            case "$*" in *"com.cloudflare.edge.r2.bucket.${CLOUDFLARE_ACCOUNT_ID}_default_$5"*) ;; *) exit 2 ;; esac
            echo '{"id":"test-id","value":"test-value"}' ;;
          "format "*)
            if ! test -f "$ROOT/retry"; then touch "$ROOT/retry"; exit 1; fi ;;
          *) exit 3 ;;
        esac
        """#
        try Data(fixture.utf8).write(to: script)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)
        var setup = BucketSetup(directory: root, sockets: root.appendingPathComponent("sockets"))
        setup.command = { name in
            precondition(name == provider.tool || name == "cladefs-setup")
            return SetupCommand(executable: script, environment: ["ROOT": root.path,
                "GOOGLE_APPLICATION_CREDENTIALS": script.path, "PATH": "/usr/bin:/bin"])
        }
        do {
            _ = try setup.prepare(provider)
            preconditionFailure("published configuration after a failed format")
        } catch let error as SetupError {
            precondition(error.message.contains("format"), error.message)
        }
        let unchanged = try Data(contentsOf: config)
        precondition(unchanged.isEmpty)
        let pending = try setup.unfinished()!
        let stage = try setup.prepare(provider)
        let calls = try String(contentsOf: root.appendingPathComponent("calls"), encoding: .utf8)
        let creations = calls.split(separator: "\n").filter {
            $0.contains("create-bucket --bucket") || $0.contains("buckets create")
        }
        precondition(creations.count == 1 && creations[0].contains(pending.name))
        let env = try String(contentsOf: stage.appendingPathComponent("secrets/cladefsd.env"), encoding: .utf8)
        switch provider {
        case .aws: precondition(env.contains("AWS_REGION=eu-west-1") && env.contains("AWS_SECRET_ACCESS_KEY=test-key"))
        case .google: precondition(env.contains("GOOGLE_APPLICATION_CREDENTIALS=\(script.path)"))
        case .cloudflare: precondition(env.contains("r2.cloudflarestorage.com") && !env.contains("test-value"))
        }
        let staged = stage.appendingPathComponent("cladefsd.toml")
        let toml = try String(contentsOf: staged, encoding: .utf8)
        precondition(toml.contains(pending.url))
        let bucket = root.appendingPathComponent("bucket", isDirectory: true)
        try fm.createDirectory(at: bucket, withIntermediateDirectories: false)
        let offline = toml.replacingOccurrences(of: pending.url, with: bucket.absoluteString)
        try Data(offline.utf8).write(to: staged)
        let configured = try BucketSetup.hasBucket(in: stage)
        precondition(configured)
        try Data(offline.utf8).write(to: config)
        do {
            _ = try setup.prepare(provider)
            preconditionFailure("replaced an existing store")
        } catch let error as SetupError {
            precondition(error.message.contains("already configured"))
        }
        let helper = try SetupCommand("cladefs-setup", environment: [:])
        for _ in 0..<2 { try helper.run(["format", stage.path], "Local format failed") }
        for file in ["identity", "formats", "buckets"] {
            precondition(fm.fileExists(atPath: bucket.appendingPathComponent(file).path))
        }
    }
}
#endif
