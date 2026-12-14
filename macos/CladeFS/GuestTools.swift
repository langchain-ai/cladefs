// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import CryptoKit
import Foundation
import zlib

struct GuestTools {
    enum Tool: String, CaseIterable {
        case ext4 = "mke2fs"
        case xfs = "mkfs.xfs"
        case exfat = "mkfs.exfat"
        case ntfs = "mkntfs"
        case ntfsDriver = "ntfs-3g"

        var programs: Set<String> {
            self == .ntfs ? [rawValue, Tool.ntfsDriver.rawValue] : [rawValue]
        }

        var packages: [Package] {
            catalog.filter { package in package.files.contains { !$0.tools.isDisjoint(with: programs) } }
        }
    }

    struct File {
        let path: String
        let bytes: Range<Int>
        let tools: Set<String>
    }

    struct Package {
        let url: String
        let size: Int
        let expanded: Int
        let sha256: String
        let files: [File]

        func verify(_ data: Data) throws {
            guard data.count == size,
                  SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == sha256 else {
                throw Failure("Couldn’t verify \(URL(string: url)!.lastPathComponent). Retry to download it again.")
            }
        }

        // APK v2 concatenates gzip members. Both bounds and file offsets come from
        // the signed app. No archive paths, permissions or package scripts are used.
        func unpack(_ data: Data) throws -> Data {
            var output = Data(count: expanded + 1)
            var stream = z_stream()
            guard inflateInit2_(&stream, 31, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
                throw Failure("Couldn’t initialize gzip.")
            }
            defer { inflateEnd(&stream) }
            try data.withUnsafeBytes { (src: UnsafeRawBufferPointer) in
                try output.withUnsafeMutableBytes { (dst: UnsafeMutableRawBufferPointer) in
                    stream.next_in = UnsafeMutablePointer(mutating: src.bindMemory(to: Bytef.self).baseAddress!)
                    stream.avail_in = UInt32(size)
                    stream.next_out = dst.bindMemory(to: Bytef.self).baseAddress!
                    stream.avail_out = UInt32(dst.count)
                    repeat {
                        guard inflateReset(&stream) == Z_OK, inflate(&stream, Z_FINISH) == Z_STREAM_END else {
                            throw Failure("Invalid compressed package at \(url).")
                        }
                    } while stream.avail_in > 0
                    guard stream.avail_out == 1 else { throw Failure("Unexpected package length.") }
                }
            }
            return output
        }
    }

    struct Failure: LocalizedError {
        let message: String
        init(_ message: String) { self.message = message }
        var errorDescription: String? { message }
    }

    let cache: URL
    let fetch: (Package) throws -> Data

    init(cache: URL? = nil, fetch: @escaping (Package) throws -> Data = { try Download().run($0) }) throws {
        if let cache {
            self.cache = cache
        } else {
            guard let group = Bundle.main.object(forInfoDictionaryKey: "CladeFSAppGroup") as? String,
                  let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
                throw Failure("Couldn’t access the shared Linux tools cache.")
            }
            self.cache = root.appendingPathComponent("Library/Caches/GuestTools")
        }
        self.fetch = fetch
        try FileManager.default.createDirectory(at: self.cache, withIntermediateDirectories: true)
    }

    func load(_ package: Package) throws -> Data {
        let url = cache.appendingPathComponent(package.sha256)
        let file: FileHandle
        do {
            file = try FileHandle(forReadingFrom: url)
        } catch CocoaError.fileNoSuchFile, CocoaError.fileReadNoSuchFile {
            let data = try fetch(package)
            try package.verify(data)
            try data.write(to: url, options: .atomic)
            return data
        }
        let data = try file.read(upToCount: package.size + 1) ?? Data()
        try file.close()
        do {
            try package.verify(data)
        } catch {
            try FileManager.default.removeItem(at: url)
            throw error
        }
        return data
    }

    func withTree<T>(tool: Tool, guest: String, _ body: (String) throws -> T) throws -> T {
        let fm = FileManager.default
        let tree = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: tree, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer {
            do { try fm.removeItem(at: tree) }
            catch { NSLog("Couldn’t remove guest tools: %@", error.localizedDescription) }
        }
        for dir in ["lib", "etc", "tools"] {
            try fm.createDirectory(at: tree.appendingPathComponent(dir), withIntermediateDirectories: false)
        }
        try fm.copyItem(atPath: guest, toPath: tree.appendingPathComponent("init").path)
        for package in tool.packages {
            let files = package.files.filter { !$0.tools.isDisjoint(with: tool.programs) }
            let payload = try package.unpack(load(package))
            for file in files {
                try payload.subdata(in: file.bytes).write(to: tree.appendingPathComponent(file.path), options: .withoutOverwriting)
            }
        }
        try Data(tool.rawValue.utf8).write(to: tree.appendingPathComponent("tools/request"))
        return try body(tree.path)
    }

    private static func needsNTFS(_ image: URL) throws -> Bool {
        guard try image.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else { return false }
        let file = try FileHandle(forReadingFrom: image)
        let header = try file.read(upToCount: 11)
        try file.close()
        return header?.dropFirst(3).elementsEqual("NTFS    ".utf8) == true
    }

    // Keep the first download outside FSKit's activation deadline. Direct mounts
    // can also resolve the driver in the extension without launching the app.
    static func prepareMount(_ image: URL) throws {
        guard try needsNTFS(image) else { return }
        let tools = try GuestTools()
        for package in Tool.ntfsDriver.packages {
            _ = try tools.load(package)
        }
    }

    static func withMountGuest<T>(image: URL, guest: String, cache: URL? = nil, _ body: (String) throws -> T) throws -> T {
        guard try needsNTFS(image) else { return try body(guest) }
        return try GuestTools(cache: cache).withTree(tool: .ntfsDriver, guest: guest, body)
    }

    // FSKit activation and image creation run synchronously on worker threads.
    // A dedicated serial delegate queue bounds the response before buffering it.
    private final class Download: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private let done = DispatchSemaphore(value: 0)
        private var data = Data()
        private var limit = 0
        private var failure: Error?

        func run(_ package: Package) throws -> Data {
            limit = package.size
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForResource = 30
            let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
            defer { session.invalidateAndCancel() }
            session.dataTask(with: URL(string: package.url)!).resume()
            done.wait()
            if let failure { throw Failure("Couldn’t download \(package.url). \(failure.localizedDescription)") }
            return data
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
            guard (dataTask.response as? HTTPURLResponse)?.statusCode == 200,
                  chunk.count <= limit - data.count else {
                failure = Failure("Unexpected package response.")
                dataTask.cancel()
                return
            }
            data.append(chunk)
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            failure = failure ?? error
            done.signal()
        }
    }
}
