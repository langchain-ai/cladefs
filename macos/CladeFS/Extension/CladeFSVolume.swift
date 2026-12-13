// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import Darwin
import Foundation
import FSKit

private func posixError(_ code: Int32) -> NSError {
    NSError(domain: NSPOSIXErrorDomain, code: Int(code), userInfo: nil)
}

/// FSKit item wrapper carrying our Rust `item_id` (matching `FSItem.Identifier`).
final class CladeFSItem: FSItem {
    let itemID: UInt64
    var itemType: UInt32

    init(itemID: UInt64, itemType: UInt32 = 0) {
        self.itemID = itemID
        self.itemType = itemType
        super.init()
    }
}

/// `FSVolume` implementation forwarding macOS VFS calls directly into `libcladefs_fskit`
/// (in-process V8 `unkernel` + `cladefs-lisafsd`).
final class CladeFSVolume: FSVolume,
    FSVolume.Operations,
    FSVolume.ReadWriteOperations,
    FSVolume.XattrOperations
{
    private let resource: FSResource
    private let loadOptions: [String]
    private var handle: OpaquePointer?
    private var securityScopedURL: URL?
    private let lock = NSLock()
    private var itemCache: [UInt64: CladeFSItem] = [:]
    private let ioQueue = DispatchQueue(
        label: "com.semistrict.cladefs.fskit.io",
        qos: .userInitiated,
        attributes: .concurrent
    )

    init(
        volumeID: FSVolume.Identifier,
        volumeName: FSFileName,
        resource: FSResource,
        loadOptions: [String]
    ) {
        self.resource = resource
        self.loadOptions = loadOptions
        super.init(volumeID: volumeID, volumeName: volumeName)
    }

    func closeIfNeeded() {
        // Barrier waits for all in-flight concurrent ioQueue FFI operations before destroying `handle`.
        ioQueue.sync(flags: .barrier) {
            lock.lock()
            let h = handle
            handle = nil
            let scoped = securityScopedURL
            securityScopedURL = nil
            itemCache.removeAll()
            lock.unlock()
            if let h {
                _ = cladefs_fskit_unmount(h)
            }
            if let scoped {
                scoped.stopAccessingSecurityScopedResource()
            }
        }
    }

    private func getHandle() throws -> OpaquePointer {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else {
            throw posixError(ENXIO)
        }
        return h
    }

    private func item(for id: UInt64, itemType: UInt32 = 0) -> CladeFSItem {
        lock.lock()
        defer { lock.unlock() }
        if let existing = itemCache[id] {
            if itemType != 0 {
                existing.itemType = itemType
            }
            return existing
        }
        let created = CladeFSItem(itemID: id, itemType: itemType)
        itemCache[id] = created
        return created
    }

    private func itemID(of item: FSItem) -> UInt64 {
        (item as? CladeFSItem)?.itemID ?? FSItem.Identifier.rootDirectory.rawValue
    }

    private func makeAttributes(from st: CladefsStat, parentID: UInt64? = nil) -> FSItem.Attributes {
        let attrs = FSItem.Attributes()
        attrs.fileID = FSItem.Identifier(rawValue: st.item_id) ?? .rootDirectory
        if let parentID {
            attrs.parentID = FSItem.Identifier(rawValue: parentID) ?? .rootDirectory
        }
        attrs.uid = st.uid
        attrs.gid = st.gid
        attrs.mode = st.mode
        attrs.flags = 0
        attrs.linkCount = st.nlink
        attrs.size = st.size
        attrs.allocSize = st.alloc_size
        attrs.type = Self.mapItemType(st.item_type)
        attrs.accessTime = timespec(tv_sec: Int(st.atime_sec), tv_nsec: Int(st.atime_nsec))
        attrs.modifyTime = timespec(tv_sec: Int(st.mtime_sec), tv_nsec: Int(st.mtime_nsec))
        attrs.changeTime = timespec(tv_sec: Int(st.ctime_sec), tv_nsec: Int(st.ctime_nsec))
        attrs.birthTime = timespec(tv_sec: Int(st.btime_sec), tv_nsec: Int(st.btime_nsec))
        return attrs
    }

    private static func mapItemType(_ raw: UInt32) -> FSItem.ItemType {
        switch raw {
        case UInt32(CLADEFS_ITEM_FILE): return .file
        case UInt32(CLADEFS_ITEM_DIR): return .directory
        case UInt32(CLADEFS_ITEM_SYMLINK): return .symlink
        default: return .unknown
        }
    }

    // MARK: - FSVolume.PathConfOperations

    var maximumLinkCount: Int { 32_000 }
    var maximumNameLength: Int { 255 }
    var restrictsOwnershipChanges: Bool { false }
    var truncatesLongNames: Bool { false }
    var maximumXattrSize: Int { 65_536 }
    var maximumFileSize: UInt64 { UInt64(Int64.max) }

    // MARK: - FSVolume.CommonOperations

    var supportedVolumeCapabilities: FSVolume.SupportedCapabilities {
        let caps = FSVolume.SupportedCapabilities()
        caps.supportsPersistentObjectIDs = true
        caps.supportsSymbolicLinks = true
        caps.supportsHardLinks = true
        caps.supportsSparseFiles = true
        caps.supportsZeroRuns = true
        caps.supportsFastStatFS = true
        caps.supports2TBFiles = true
        caps.supports64BitObjectIDs = true
        caps.caseFormat = .sensitive
        return caps
    }

    var volumeStatistics: FSStatFSResult {
        ioQueue.sync {
            let res = FSStatFSResult(fileSystemTypeName: "cladefs")
            var st = CladefsStatFs()
            if let h = try? self.getHandle(), cladefs_fskit_statfs(h, &st) == 0 {
                res.blockSize = Int(st.block_size)
                res.ioSize = 65_536
                res.totalBlocks = st.total_blocks
                res.freeBlocks = st.free_blocks
                res.availableBlocks = st.avail_blocks
                res.usedBlocks = st.total_blocks >= st.free_blocks ? (st.total_blocks - st.free_blocks) : 0
                res.totalBytes = st.total_blocks &* st.block_size
                res.freeBytes = st.free_blocks &* st.block_size
                res.availableBytes = st.avail_blocks &* st.block_size
                res.usedBytes = res.usedBlocks &* st.block_size
                res.totalFiles = st.total_files
                res.freeFiles = st.free_files
            }
            return res
        }
    }

    func mount(options: FSTaskOptions, replyHandler: @escaping ((any Error)?) -> Void) {
        replyHandler(nil)
    }

    func unmount(replyHandler: @escaping () -> Void) {
        ioQueue.async {
            if let h = try? self.getHandle() {
                _ = cladefs_fskit_sync(h)
            }
            replyHandler()
        }
    }

    func synchronize(flags: FSSyncFlags, replyHandler: @escaping ((any Error)?) -> Void) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let rc = cladefs_fskit_sync(h)
                replyHandler(rc == 0 ? nil : posixError(rc))
            } catch {
                replyHandler(error)
            }
        }
    }

    func reclaimItem(_ item: FSItem, replyHandler: @escaping ((any Error)?) -> Void) {
        let id = itemID(of: item)
        ioQueue.async {
            if id != FSItem.Identifier.rootDirectory.rawValue {
                self.lock.lock()
                let h = self.handle
                self.itemCache.removeValue(forKey: id)
                self.lock.unlock()
                if let h {
                    cladefs_fskit_reclaim(h, id)
                }
            }
            replyHandler(nil)
        }
    }

    // MARK: - FSVolume.Operations

    func activate(
        options: FSTaskOptions,
        replyHandler: @escaping (FSItem?, (any Error)?) -> Void
    ) {
        ioQueue.async(flags: .barrier) {
            self.lock.lock()
            let alreadyOpen = self.handle != nil
            self.lock.unlock()
            if !alreadyOpen {
                var scoped: URL?
                do {
                    let raw = try mountCladeFSResource(
                        resource: self.resource,
                        optionStrings: self.loadOptions + options.taskOptions,
                        outScopedURL: &scoped
                    )
                    self.lock.lock()
                    self.handle = raw
                    self.securityScopedURL = scoped
                    self.lock.unlock()
                } catch {
                    replyHandler(nil, error)
                    return
                }
            }
            let root = self.item(for: FSItem.Identifier.rootDirectory.rawValue, itemType: UInt32(CLADEFS_ITEM_DIR))
            replyHandler(root, nil)
        }
    }

    func deactivate(
        options: FSDeactivateOptions,
        replyHandler: @escaping ((any Error)?) -> Void
    ) {
        closeIfNeeded()
        replyHandler(nil)
    }

    func lookupItem(
        named name: FSFileName,
        inDirectory directory: FSItem,
        replyHandler: @escaping (FSItem?, FSFileName?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                var st = CladefsStat()
                let rc = name.data.withUnsafeBytes { raw -> Int32 in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
                    return cladefs_fskit_lookup(h, dirID, base, raw.count, &st)
                }
                if rc != 0 {
                    replyHandler(nil, nil, posixError(rc))
                    return
                }
                replyHandler(self.item(for: st.item_id, itemType: st.item_type), name, nil)
            } catch {
                replyHandler(nil, nil, error)
            }
        }
    }

    func createItem(
        named name: FSFileName,
        type: FSItem.ItemType,
        inDirectory directory: FSItem,
        attributes newAttributes: FSItem.SetAttributesRequest,
        replyHandler: @escaping (FSItem?, FSFileName?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                let mode = newAttributes.isValid(.mode) ? newAttributes.mode : (type == .directory ? 0o755 : 0o644)
                let uid = newAttributes.isValid(.uid) ? newAttributes.uid : UInt32.max
                let gid = newAttributes.isValid(.gid) ? newAttributes.gid : UInt32.max
                var st = CladefsStat()
                let rc: Int32 = name.data.withUnsafeBytes { raw in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
                    switch type {
                    case .file:
                        return cladefs_fskit_create(h, dirID, base, raw.count, mode, uid, gid, &st)
                    case .directory:
                        return cladefs_fskit_mkdir(h, dirID, base, raw.count, mode, uid, gid, &st)
                    default:
                        return ENOTSUP
                    }
                }
                if rc != 0 {
                    replyHandler(nil, nil, posixError(rc))
                    return
                }
                replyHandler(self.item(for: st.item_id, itemType: st.item_type), name, nil)
            } catch {
                replyHandler(nil, nil, error)
            }
        }
    }

    func createSymbolicLink(
        named name: FSFileName,
        inDirectory directory: FSItem,
        attributes newAttributes: FSItem.SetAttributesRequest,
        linkContents contents: FSFileName,
        replyHandler: @escaping (FSItem?, FSFileName?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                let uid = newAttributes.isValid(.uid) ? newAttributes.uid : UInt32.max
                let gid = newAttributes.isValid(.gid) ? newAttributes.gid : UInt32.max
                var st = CladefsStat()
                let rc: Int32 = name.data.withUnsafeBytes { nameRaw in
                    contents.data.withUnsafeBytes { targetRaw in
                        guard let nPtr = nameRaw.bindMemory(to: UInt8.self).baseAddress,
                              let tPtr = targetRaw.bindMemory(to: UInt8.self).baseAddress
                        else { return EINVAL }
                        return cladefs_fskit_symlink(h, dirID, nPtr, nameRaw.count, tPtr, targetRaw.count, uid, gid, &st)
                    }
                }
                if rc != 0 {
                    replyHandler(nil, nil, posixError(rc))
                    return
                }
                replyHandler(self.item(for: st.item_id, itemType: st.item_type), name, nil)
            } catch {
                replyHandler(nil, nil, error)
            }
        }
    }

    func createLink(
        to item: FSItem,
        named name: FSFileName,
        inDirectory directory: FSItem,
        replyHandler: @escaping (FSFileName?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                let targetID = self.itemID(of: item)
                var st = CladefsStat()
                let rc = name.data.withUnsafeBytes { raw -> Int32 in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
                    return cladefs_fskit_link(h, dirID, targetID, base, raw.count, &st)
                }
                replyHandler(rc == 0 ? name : nil, rc == 0 ? nil : posixError(rc))
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func renameItem(
        _ item: FSItem,
        inDirectory sourceDirectory: FSItem,
        named sourceName: FSFileName,
        to destinationName: FSFileName,
        inDirectory destinationDirectory: FSItem,
        overItem: FSItem?,
        replyHandler: @escaping (FSFileName?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let oldDir = self.itemID(of: sourceDirectory)
                let newDir = self.itemID(of: destinationDirectory)
                let rc: Int32 = sourceName.data.withUnsafeBytes { oldRaw in
                    destinationName.data.withUnsafeBytes { newRaw in
                        guard let oldPtr = oldRaw.bindMemory(to: UInt8.self).baseAddress,
                              let newPtr = newRaw.bindMemory(to: UInt8.self).baseAddress
                        else { return EINVAL }
                        return cladefs_fskit_rename(h, oldDir, oldPtr, oldRaw.count, newDir, newPtr, newRaw.count)
                    }
                }
                replyHandler(rc == 0 ? destinationName : nil, rc == 0 ? nil : posixError(rc))
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func removeItem(
        _ item: FSItem,
        named name: FSFileName,
        fromDirectory directory: FSItem,
        replyHandler: @escaping ((any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                let targetID = self.itemID(of: item)
                let knownType = (item as? CladeFSItem)?.itemType ?? 0
                let isDir: Bool
                if knownType != 0 {
                    isDir = knownType == UInt32(CLADEFS_ITEM_DIR)
                } else {
                    var st = CladefsStat()
                    isDir = cladefs_fskit_getattr(h, targetID, &st) == 0 && st.item_type == UInt32(CLADEFS_ITEM_DIR)
                }
                let rc = name.data.withUnsafeBytes { raw -> Int32 in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
                    return cladefs_fskit_unlink(h, dirID, base, raw.count, isDir)
                }
                replyHandler(rc == 0 ? nil : posixError(rc))
            } catch {
                replyHandler(error)
            }
        }
    }

    func getAttributes(
        _ desiredAttributes: FSItem.GetAttributesRequest,
        of item: FSItem,
        replyHandler: @escaping (FSItem.Attributes?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let id = self.itemID(of: item)
                var st = CladefsStat()
                let rc = cladefs_fskit_getattr(h, id, &st)
                if rc != 0 {
                    replyHandler(nil, posixError(rc))
                    return
                }
                replyHandler(self.makeAttributes(from: st), nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func setAttributes(
        _ newAttributes: FSItem.SetAttributesRequest,
        on item: FSItem,
        replyHandler: @escaping (FSItem.Attributes?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let id = self.itemID(of: item)
                var mask: UInt32 = 0
                var mode: UInt32 = 0
                var uid: UInt32 = 0
                var gid: UInt32 = 0
                var size: UInt64 = 0
                var atime = timespec(tv_sec: 0, tv_nsec: 0)
                var mtime = timespec(tv_sec: 0, tv_nsec: 0)
                if newAttributes.isValid(.mode) {
                    mask |= UInt32(CLADEFS_SETATTR_MODE)
                    mode = newAttributes.mode
                }
                if newAttributes.isValid(.uid) {
                    mask |= UInt32(CLADEFS_SETATTR_UID)
                    uid = newAttributes.uid
                }
                if newAttributes.isValid(.gid) {
                    mask |= UInt32(CLADEFS_SETATTR_GID)
                    gid = newAttributes.gid
                }
                if newAttributes.isValid(.size) {
                    mask |= UInt32(CLADEFS_SETATTR_SIZE)
                    size = newAttributes.size
                }
                if newAttributes.isValid(.accessTime) {
                    mask |= UInt32(CLADEFS_SETATTR_ATIME)
                    atime = newAttributes.accessTime
                }
                if newAttributes.isValid(.modifyTime) {
                    mask |= UInt32(CLADEFS_SETATTR_MTIME)
                    mtime = newAttributes.modifyTime
                }

                var req = CladefsSetAttr(
                    mask: mask,
                    mode: mode,
                    uid: uid,
                    gid: gid,
                    size: size,
                    atime_sec: Int64(atime.tv_sec),
                    atime_nsec: Int64(atime.tv_nsec),
                    mtime_sec: Int64(mtime.tv_sec),
                    mtime_nsec: Int64(mtime.tv_nsec)
                )
                var out = CladefsStat()
                let rc = cladefs_fskit_setattr(h, id, &req, &out)
                if rc != 0 {
                    replyHandler(nil, posixError(rc))
                    return
                }
                replyHandler(self.makeAttributes(from: out), nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func enumerateDirectory(
        _ directory: FSItem,
        startingAt cookie: FSDirectoryCookie,
        verifier: FSDirectoryVerifier,
        attributes: FSItem.GetAttributesRequest?,
        packer: FSDirectoryEntryPacker,
        replyHandler: @escaping (FSDirectoryVerifier, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                var list = CladefsDirentList(entries: nil, count: 0, opaque: nil)
                let rc = cladefs_fskit_readdir(h, dirID, &list)
                if rc != 0 {
                    replyHandler(verifier, posixError(rc))
                    return
                }
                defer { cladefs_fskit_free_dirents(&list) }

                let startCookie = cookie.rawValue
                if let base = list.entries {
                    for i in 0..<list.count {
                        let e = base[i]
                        if e.cookie <= startCookie {
                            continue
                        }
                        guard let namePtr = e.name_ptr else { continue }
                        let nameData = Data(bytes: namePtr, count: e.name_len)
                        let fsName = FSFileName(data: nameData)
                        let entryID = FSItem.Identifier(rawValue: e.item_id) ?? .invalid
                        let entryType = Self.mapItemType(e.item_type)
                        let nextCookie = FSDirectoryCookie(rawValue: e.cookie)
                        var entryAttrs: FSItem.Attributes?
                        if attributes != nil {
                            var st = CladefsStat()
                            if cladefs_fskit_stat_child(h, dirID, namePtr, e.name_len, &st) == 0 {
                                entryAttrs = self.makeAttributes(from: st, parentID: dirID)
                            }
                        }
                        let packed = packer.packEntry(
                            name: fsName,
                            itemType: entryType,
                            itemID: entryID,
                            nextCookie: nextCookie,
                            attributes: entryAttrs
                        )
                        if !packed {
                            break
                        }
                    }
                }
                replyHandler(FSDirectoryVerifier(rawValue: 1), nil)
            } catch {
                replyHandler(verifier, error)
            }
        }
    }

    func readSymbolicLink(
        _ item: FSItem,
        replyHandler: @escaping (FSFileName?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let id = self.itemID(of: item)
                var buf = CladefsByteBuf(ptr: nil, len: 0, cap: 0)
                let rc = cladefs_fskit_readlink(h, id, &buf)
                if rc != 0 {
                    replyHandler(nil, posixError(rc))
                    return
                }
                defer { cladefs_fskit_free_buf(&buf) }
                let data = buf.ptr.map { Data(bytes: $0, count: buf.len) } ?? Data()
                replyHandler(FSFileName(data: data), nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    // MARK: - FSVolume.ReadWriteOperations

    func read(
        from item: FSItem,
        at offset: off_t,
        length: Int,
        into buffer: FSMutableFileDataBuffer,
        replyHandler: @escaping (Int, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let id = self.itemID(of: item)
                var actuallyRead: Int = 0
                let rc: Int32 = buffer.withUnsafeMutableBytes { raw in
                    let want = min(length, raw.count)
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                    return cladefs_fskit_read(h, id, UInt64(max(0, offset)), base, want, &actuallyRead)
                }
                replyHandler(rc == 0 ? actuallyRead : 0, rc == 0 ? nil : posixError(rc))
            } catch {
                replyHandler(0, error)
            }
        }
    }

    func write(
        contents: Data,
        to item: FSItem,
        at offset: off_t,
        replyHandler: @escaping (Int, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let id = self.itemID(of: item)
                var written: Int = 0
                let rc: Int32 = contents.withUnsafeBytes { raw in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                    return cladefs_fskit_write(h, id, UInt64(max(0, offset)), base, raw.count, &written)
                }
                replyHandler(rc == 0 ? written : 0, rc == 0 ? nil : posixError(rc))
            } catch {
                replyHandler(0, error)
            }
        }
    }

    // MARK: - FSVolume.XattrOperations

    func getXattr(
        named name: FSFileName,
        of item: FSItem,
        replyHandler: @escaping (Data?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let id = self.itemID(of: item)
                var buf = CladefsByteBuf(ptr: nil, len: 0, cap: 0)
                let rc = name.data.withUnsafeBytes { raw -> Int32 in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
                    return cladefs_fskit_getxattr(h, id, base, raw.count, &buf)
                }
                if rc != 0 {
                    replyHandler(nil, posixError(rc))
                    return
                }
                defer { cladefs_fskit_free_buf(&buf) }
                let data = buf.ptr.map { Data(bytes: $0, count: buf.len) } ?? Data()
                replyHandler(data, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func setXattr(
        named name: FSFileName,
        to value: Data?,
        on item: FSItem,
        policy: FSVolume.SetXattrPolicy,
        replyHandler: @escaping ((any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let id = self.itemID(of: item)
                let rc: Int32
                if let value {
                    let flags: UInt32
                    switch policy {
                    case .mustCreate: flags = 1 // Linux XATTR_CREATE
                    case .mustReplace: flags = 2 // Linux XATTR_REPLACE
                    default: flags = 0
                    }
                    rc = name.data.withUnsafeBytes { nRaw in
                        value.withUnsafeBytes { vRaw in
                            guard let nPtr = nRaw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
                            let vPtr = vRaw.bindMemory(to: UInt8.self).baseAddress
                            return cladefs_fskit_setxattr(h, id, nPtr, nRaw.count, vPtr, vRaw.count, flags)
                        }
                    }
                } else {
                    rc = name.data.withUnsafeBytes { nRaw in
                        guard let nPtr = nRaw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
                        return cladefs_fskit_removexattr(h, id, nPtr, nRaw.count)
                    }
                }
                replyHandler(rc == 0 ? nil : posixError(rc))
            } catch {
                replyHandler(error)
            }
        }
    }

    func listXattrs(
        of item: FSItem,
        replyHandler: @escaping ([FSFileName]?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let id = self.itemID(of: item)
                var buf = CladefsByteBuf(ptr: nil, len: 0, cap: 0)
                let rc = cladefs_fskit_listxattr(h, id, &buf)
                if rc != 0 {
                    replyHandler(nil, posixError(rc))
                    return
                }
                defer { cladefs_fskit_free_buf(&buf) }
                guard let ptr = buf.ptr, buf.len > 0 else {
                    replyHandler([], nil)
                    return
                }
                let raw = Data(bytes: ptr, count: buf.len)
                let names = raw.split(separator: 0).map { FSFileName(data: Data($0)) }
                replyHandler(names, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }
}
