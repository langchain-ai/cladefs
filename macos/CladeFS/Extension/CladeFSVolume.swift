// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import Darwin
import Foundation
import FSKit
import OSLog

private let volLogger = Logger(subsystem: "com.semistrict.cladefs.filesystem", category: "volume")

private func posixError(_ code: Int32) -> NSError {
    NSError(domain: NSPOSIXErrorDomain, code: Int(code), userInfo: nil)
}

/// FSKit item wrapper carrying our Rust `item_id` (matching `FSItem.Identifier`).
final class CladeFSItem: FSItem {
    let itemID: UInt64
    var itemType: UInt32
    var parentID: UInt64

    init(
        itemID: UInt64,
        itemType: UInt32 = 0,
        parentID: UInt64 = FSItem.Identifier.rootDirectory.rawValue
    ) {
        self.itemID = itemID
        self.itemType = itemType
        self.parentID = parentID
        super.init()
    }
}

/// Shared lifecycle base for macOS 26 (`CladeFSVolume`) and macOS 27+ (`CladeFSVolumeV3`).
class CladeFSBaseVolume: FSVolume, FSVolume.PathConfOperations {
    fileprivate let resource: FSResource
    fileprivate let loadOptions: [String]
    fileprivate var handle: OpaquePointer?
    fileprivate var isReadOnlyVolume: Bool = false
    fileprivate var asyncSyncScheduled: Bool = false
    fileprivate var securityScopedURL: URL?
    fileprivate let lock = NSLock()
    fileprivate var itemCache: [UInt64: CladeFSItem] = [:]
    fileprivate let ioQueue = DispatchQueue(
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
            isReadOnlyVolume = false
            asyncSyncScheduled = false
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

    fileprivate func activateInner(options: FSTaskOptions) throws -> CladeFSItem {
        lock.lock()
        let alreadyOpen = handle != nil
        lock.unlock()
        if !alreadyOpen {
            var scoped: URL?
            let raw = try mountCladeFSResource(
                resource: resource,
                optionStrings: loadOptions + options.taskOptions,
                outScopedURL: &scoped
            )
            let ro = cladefs_fskit_is_read_only(raw)
            lock.lock()
            handle = raw
            isReadOnlyVolume = ro
            securityScopedURL = scoped
            lock.unlock()
        }
        return item(
            for: FSItem.Identifier.rootDirectory.rawValue,
            itemType: UInt32(CLADEFS_ITEM_DIR),
            parentID: FSItem.Identifier.parentOfRoot.rawValue
        )
    }

    fileprivate func getHandle() throws -> OpaquePointer {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else {
            throw posixError(ENXIO)
        }
        return h
    }

    fileprivate func item(
        for id: UInt64,
        itemType: UInt32 = 0,
        parentID: UInt64? = nil
    ) -> CladeFSItem {
        lock.lock()
        defer { lock.unlock() }
        if let existing = itemCache[id] {
            if itemType != 0 {
                existing.itemType = itemType
            }
            if let parentID {
                existing.parentID = parentID
            }
            return existing
        }
        let defaultParent = id == FSItem.Identifier.rootDirectory.rawValue
            ? FSItem.Identifier.parentOfRoot.rawValue
            : FSItem.Identifier.rootDirectory.rawValue
        let created = CladeFSItem(itemID: id, itemType: itemType, parentID: parentID ?? defaultParent)
        itemCache[id] = created
        return created
    }

    fileprivate func itemID(of item: FSItem) -> UInt64 {
        (item as? CladeFSItem)?.itemID ?? FSItem.Identifier.rootDirectory.rawValue
    }

    fileprivate func parentID(of item: FSItem) -> UInt64 {
        if let ci = item as? CladeFSItem {
            return ci.parentID
        }
        return FSItem.Identifier.parentOfRoot.rawValue
    }

    fileprivate func makeAttributes(from st: CladefsStat, parentID: UInt64? = nil) -> FSItem.Attributes {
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

    fileprivate static func mapItemType(_ raw: UInt32) -> FSItem.ItemType {
        switch raw {
        case UInt32(CLADEFS_ITEM_FILE): return .file
        case UInt32(CLADEFS_ITEM_DIR): return .directory
        case UInt32(CLADEFS_ITEM_SYMLINK): return .symlink
        default: return .unknown
        }
    }

    fileprivate func buildSetAttrRequest(_ newAttributes: FSItem.SetAttributesRequest) -> CladefsSetAttr {
        var mask: UInt32 = 0
        var mode: UInt32 = 0
        var uid: UInt32 = 0
        var gid: UInt32 = 0
        var size: UInt64 = 0
        var atime = timespec(tv_sec: 0, tv_nsec: 0)
        var mtime = timespec(tv_sec: 0, tv_nsec: 0)
        var consumed: FSItem.Attribute = []
        if newAttributes.isValid(.mode) {
            mask |= UInt32(CLADEFS_SETATTR_MODE)
            mode = newAttributes.mode
            consumed.insert(.mode)
        }
        if newAttributes.isValid(.uid) {
            mask |= UInt32(CLADEFS_SETATTR_UID)
            uid = newAttributes.uid
            consumed.insert(.uid)
        }
        if newAttributes.isValid(.gid) {
            mask |= UInt32(CLADEFS_SETATTR_GID)
            gid = newAttributes.gid
            consumed.insert(.gid)
        }
        if newAttributes.isValid(.size) {
            mask |= UInt32(CLADEFS_SETATTR_SIZE)
            size = newAttributes.size
            consumed.insert(.size)
        }
        if newAttributes.isValid(.accessTime) {
            mask |= UInt32(CLADEFS_SETATTR_ATIME)
            atime = newAttributes.accessTime
            consumed.insert(.accessTime)
        }
        if newAttributes.isValid(.modifyTime) {
            mask |= UInt32(CLADEFS_SETATTR_MTIME)
            mtime = newAttributes.modifyTime
            consumed.insert(.modifyTime)
        }
        newAttributes.consumedAttributes = consumed
        return CladefsSetAttr(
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
    }

    fileprivate func packDirectoryEntries(
        handle h: OpaquePointer,
        dirID: UInt64,
        startingAt cookie: FSDirectoryCookie,
        attributes: FSItem.GetAttributesRequest?,
        packer: FSDirectoryEntryPacker
    ) -> Int32 {
        var list = CladefsDirentList(entries: nil, count: 0, opaque: nil)
        let rc = cladefs_fskit_readdir(h, dirID, &list)
        if rc != 0 {
            return rc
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
                        entryAttrs = makeAttributes(from: st, parentID: dirID)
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
        return 0
    }

    // MARK: - FSVolume.PathConfOperations

    var maximumLinkCount: Int { 32_000 }
    var maximumNameLength: Int { 255 }
    var restrictsOwnershipChanges: Bool { false }
    var truncatesLongNames: Bool { false }
    var maximumXattrSize: Int { 65_536 }
    var maximumFileSize: UInt64 { UInt64(Int64.max) }

    // MARK: - FSVolume.CommonOperations

    @objc var supportedVolumeCapabilities: FSVolume.SupportedCapabilities {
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

    @objc var volumeStatistics: FSStatFSResult {
        ioQueue.sync {
            let res = FSStatFSResult(fileSystemTypeName: "cladefs")
            var st = CladefsStatFs()
            if let h = try? self.getHandle(), cladefs_fskit_statfs(h, &st) == 0 {
                res.blockSize = Int(st.block_size)
                // Advertise 1 MiB preferred I/O size to match our 2 MiB LISAFS framing and cut
                // sequential VFS->FSKit->LISAFS RPCs by 16x vs 64 KiB.
                res.ioSize = 1_048_576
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

    @objc(mountWithOptions:replyHandler:)
    func mount(options: FSTaskOptions, replyHandler: @escaping ((any Error)?) -> Void) {
        replyHandler(nil)
    }

    @objc(unmountWithReplyHandler:)
    func unmount(replyHandler: @escaping () -> Void) {
        ioQueue.async {
            if let h = try? self.getHandle() {
                _ = cladefs_fskit_sync(h)
            }
            replyHandler()
        }
    }

    @objc(synchronizeWithFlags:replyHandler:)
    func synchronize(flags: FSSyncFlags, replyHandler: @escaping ((any Error)?) -> Void) {
        // XNU passes upper system bits alongside `FSSyncFlags` (e.g. `0x10002` = `0x10000 | MNT_NOWAIT`
        // on `sync(2)` / periodic syncer / unlink hints, vs `0x10001` = `0x10000 | MNT_WAIT` on
        // `fsync(2)` and `1` on `unmount`). For `MNT_NOWAIT`-only calls, reply immediately so
        // metadata ops never stall, while kicking off a coalesced asynchronous flush on `ioQueue`
        // so `sync(2)` and periodic writeback still push dirty guest data and drain queued closes.
        let raw = flags.rawValue
        let isNoWaitOnly = (raw & FSSyncFlags.noWait.rawValue) != 0
            && (raw & (FSSyncFlags.wait.rawValue | FSSyncFlags.dWait.rawValue)) == 0
        if isNoWaitOnly {
            replyHandler(nil)
            lock.lock()
            let shouldSchedule = !asyncSyncScheduled && handle != nil
            if shouldSchedule {
                asyncSyncScheduled = true
            }
            lock.unlock()
            if shouldSchedule {
                ioQueue.async {
                    self.lock.lock()
                    self.asyncSyncScheduled = false
                    let h = self.handle
                    self.lock.unlock()
                    if let h {
                        _ = cladefs_fskit_sync(h)
                    }
                }
            }
            return
        }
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

    // MARK: - Shared FFI Operation Helpers

    fileprivate func ffiLookup(
        handle h: OpaquePointer,
        dirID: UInt64,
        name: FSFileName
    ) throws -> CladefsStat {
        var st = CladefsStat()
        let rc = name.data.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
            return cladefs_fskit_lookup(h, dirID, base, raw.count, &st)
        }
        if rc != 0 { throw posixError(rc) }
        return st
    }

    fileprivate func ffiCreateItem(
        handle h: OpaquePointer,
        dirID: UInt64,
        name: FSFileName,
        type: FSItem.ItemType,
        attributes newAttributes: FSItem.SetAttributesRequest
    ) throws -> CladefsStat {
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
        if rc != 0 { throw posixError(rc) }
        return st
    }

    fileprivate func ffiCreateSymlink(
        handle h: OpaquePointer,
        dirID: UInt64,
        name: FSFileName,
        attributes newAttributes: FSItem.SetAttributesRequest,
        contents: FSFileName
    ) throws -> CladefsStat {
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
        if rc != 0 { throw posixError(rc) }
        return st
    }

    fileprivate func ffiCreateLink(
        handle h: OpaquePointer,
        dirID: UInt64,
        targetID: UInt64,
        name: FSFileName
    ) throws -> CladefsStat {
        var st = CladefsStat()
        let rc = name.data.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
            return cladefs_fskit_link(h, dirID, targetID, base, raw.count, &st)
        }
        if rc != 0 { throw posixError(rc) }
        return st
    }

    fileprivate func ffiRenameItem(
        handle h: OpaquePointer,
        item: FSItem,
        oldDir: UInt64,
        sourceName: FSFileName,
        newDir: UInt64,
        destinationName: FSFileName,
        overItem: FSItem?
    ) throws {
        let movedID = itemID(of: item)
        let overID = overItem.map { itemID(of: $0) } ?? 0
        let rc: Int32 = sourceName.data.withUnsafeBytes { oldRaw in
            destinationName.data.withUnsafeBytes { newRaw in
                guard let oldPtr = oldRaw.bindMemory(to: UInt8.self).baseAddress,
                      let newPtr = newRaw.bindMemory(to: UInt8.self).baseAddress
                else { return EINVAL }
                return cladefs_fskit_rename(
                    h, oldDir, oldPtr, oldRaw.count, newDir, newPtr, newRaw.count, movedID, overID
                )
            }
        }
        if rc != 0 { throw posixError(rc) }
        if let ci = item as? CladeFSItem {
            lock.lock()
            ci.parentID = newDir
            lock.unlock()
        }
    }

    fileprivate func ffiRemoveItem(
        handle h: OpaquePointer,
        item: FSItem,
        name: FSFileName,
        dirID: UInt64
    ) throws -> CladefsStat {
        let targetID = itemID(of: item)
        var targetSt = CladefsStat()
        let haveTargetSt = cladefs_fskit_cached_stat(h, targetID, &targetSt) == 0
        let knownType = (item as? CladeFSItem)?.itemType ?? (haveTargetSt ? targetSt.item_type : 0)
        let isDir: Bool
        if knownType != 0 {
            isDir = knownType == UInt32(CLADEFS_ITEM_DIR)
        } else {
            isDir = cladefs_fskit_getattr(h, targetID, &targetSt) == 0
                && targetSt.item_type == UInt32(CLADEFS_ITEM_DIR)
        }
        let rc = name.data.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
            return cladefs_fskit_unlink(h, dirID, base, raw.count, isDir, targetID)
        }
        if rc != 0 { throw posixError(rc) }
        // Rust's `unlink_item` updated `targetID`'s cached nlink/ctime in place; read it back.
        if cladefs_fskit_cached_stat(h, targetID, &targetSt) != 0 {
            if isDir {
                targetSt.nlink = 0
            } else if targetSt.nlink > 0 {
                targetSt.nlink -= 1
            }
            if targetSt.item_id == 0 {
                targetSt.item_id = targetID
                targetSt.item_type = knownType != 0 ? knownType : UInt32(CLADEFS_ITEM_FILE)
            }
        }
        return targetSt
    }

    fileprivate func ffiGetAttributes(handle h: OpaquePointer, item: FSItem) throws -> CladefsStat {
        var st = CladefsStat()
        let rc = cladefs_fskit_getattr(h, itemID(of: item), &st)
        if rc != 0 { throw posixError(rc) }
        return st
    }

    fileprivate func ffiSetAttributes(
        handle h: OpaquePointer,
        item: FSItem,
        newAttributes: FSItem.SetAttributesRequest
    ) throws -> CladefsStat {
        var req = buildSetAttrRequest(newAttributes)
        var out = CladefsStat()
        let rc = cladefs_fskit_setattr(h, itemID(of: item), &req, &out)
        if rc != 0 { throw posixError(rc) }
        return out
    }

    fileprivate func ffiReadSymlink(handle h: OpaquePointer, item: FSItem) throws -> Data {
        var buf = CladefsByteBuf(ptr: nil, len: 0, cap: 0)
        let rc = cladefs_fskit_readlink(h, itemID(of: item), &buf)
        if rc != 0 { throw posixError(rc) }
        defer { cladefs_fskit_free_buf(&buf) }
        return buf.ptr.map { Data(bytes: $0, count: buf.len) } ?? Data()
    }

    fileprivate func ffiGetXattr(handle h: OpaquePointer, item: FSItem, name: FSFileName) throws -> Data {
        var buf = CladefsByteBuf(ptr: nil, len: 0, cap: 0)
        let rc = name.data.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return EINVAL }
            return cladefs_fskit_getxattr(h, itemID(of: item), base, raw.count, &buf)
        }
        if rc != 0 { throw posixError(rc) }
        defer { cladefs_fskit_free_buf(&buf) }
        return buf.ptr.map { Data(bytes: $0, count: buf.len) } ?? Data()
    }

    fileprivate func ffiSetXattr(
        handle h: OpaquePointer,
        item: FSItem,
        name: FSFileName,
        value: Data?,
        policy: FSVolume.SetXattrPolicy
    ) throws {
        let id = itemID(of: item)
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
        if rc != 0 { throw posixError(rc) }
    }

    fileprivate func ffiListXattrs(handle h: OpaquePointer, item: FSItem) throws -> [FSFileName] {
        var buf = CladefsByteBuf(ptr: nil, len: 0, cap: 0)
        let rc = cladefs_fskit_listxattr(h, itemID(of: item), &buf)
        if rc != 0 { throw posixError(rc) }
        defer { cladefs_fskit_free_buf(&buf) }
        guard let ptr = buf.ptr, buf.len > 0 else { return [] }
        let raw = Data(bytes: ptr, count: buf.len)
        return raw.split(separator: 0).map { FSFileName(data: Data($0)) }
    }
}

/// macOS 26 fallback volume implementing FSKit v1 (`FSVolume.Operations`).
final class CladeFSVolume: CladeFSBaseVolume,
    FSVolume.Operations,
    FSVolume.ReadWriteOperations,
    FSVolume.XattrOperations
{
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
            do {
                let root = try self.activateInner(options: options)
                replyHandler(root, nil)
            } catch {
                replyHandler(nil, error)
            }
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
                let st = try self.ffiLookup(handle: h, dirID: dirID, name: name)
                replyHandler(self.item(for: st.item_id, itemType: st.item_type, parentID: dirID), name, nil)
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
                let st = try self.ffiCreateItem(
                    handle: h, dirID: dirID, name: name, type: type, attributes: newAttributes
                )
                replyHandler(self.item(for: st.item_id, itemType: st.item_type, parentID: dirID), name, nil)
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
                let st = try self.ffiCreateSymlink(
                    handle: h, dirID: dirID, name: name, attributes: newAttributes, contents: contents
                )
                replyHandler(self.item(for: st.item_id, itemType: st.item_type, parentID: dirID), name, nil)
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
                _ = try self.ffiCreateLink(
                    handle: h, dirID: self.itemID(of: directory), targetID: self.itemID(of: item), name: name
                )
                replyHandler(name, nil)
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
                try self.ffiRenameItem(
                    handle: h,
                    item: item,
                    oldDir: self.itemID(of: sourceDirectory),
                    sourceName: sourceName,
                    newDir: self.itemID(of: destinationDirectory),
                    destinationName: destinationName,
                    overItem: overItem
                )
                replyHandler(destinationName, nil)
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
                _ = try self.ffiRemoveItem(handle: h, item: item, name: name, dirID: self.itemID(of: directory))
                replyHandler(nil)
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
                let st = try self.ffiGetAttributes(handle: h, item: item)
                replyHandler(self.makeAttributes(from: st, parentID: self.parentID(of: item)), nil)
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
                let out = try self.ffiSetAttributes(handle: h, item: item, newAttributes: newAttributes)
                replyHandler(self.makeAttributes(from: out, parentID: self.parentID(of: item)), nil)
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
                let rc = self.packDirectoryEntries(
                    handle: h,
                    dirID: dirID,
                    startingAt: cookie,
                    attributes: attributes,
                    packer: packer
                )
                if rc != 0 {
                    replyHandler(verifier, posixError(rc))
                    return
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
                let data = try self.ffiReadSymlink(handle: h, item: item)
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
                let data = try self.ffiGetXattr(handle: h, item: item, name: name)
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
                try self.ffiSetXattr(handle: h, item: item, name: name, value: value, policy: policy)
                replyHandler(nil)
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
                let names = try self.ffiListXattrs(handle: h, item: item)
                replyHandler(names, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }
}

/// macOS 27+ FSKit v3 volume implementing `FSVolume.Handler`, `FSVolume.ReadWriteHandler`,
/// `FSVolume.XattrHandler`, and `FSVolume.DataCacheHandler` for XNU Unified Buffer Cache (UBC)
/// write-back caching and inline attribute replies (eliminating follow-up `getAttributes` and
/// `volumeStatistics` XPC round-trips).
@available(macOS 27.0, *)
final class CladeFSVolumeV3: CladeFSBaseVolume,
    FSVolume.Handler,
    FSVolume.ReadWriteHandler,
    FSVolume.XattrHandler,
    FSVolume.DataCacheHandler
{
    private func cachedAttributes(
        handle h: OpaquePointer,
        item: FSItem,
        overrideNlink: UInt32? = nil
    ) -> FSItem.Attributes {
        let id = itemID(of: item)
        var st = CladefsStat()
        let rc = cladefs_fskit_cached_stat(h, id, &st)
        if rc != 0 {
            st.item_id = id
            st.item_type = (item as? CladeFSItem)?.itemType ?? UInt32(CLADEFS_ITEM_FILE)
        }
        if let nlink = overrideNlink {
            st.nlink = nlink
        }
        return makeAttributes(from: st, parentID: parentID(of: item))
    }

    private func grantedCoherency(for cacheMode: FSVolume.DataCacheMode) -> FSVolume.KernelCacheCoherencyType {
        switch cacheMode {
        case .none:
            return .noCache
        case .readWithCache:
            return .readCache
        case .readWriteWithCache:
            return isReadOnlyVolume ? .readCache : .writeBack
        @unknown default:
            return .noCache
        }
    }

    // MARK: - FSVolume.DataCacheHandler

    func open(
        _ item: FSItem,
        modes: FSVolume.OpenModes,
        cacheMode: FSVolume.DataCacheMode,
        context: FSContext,
        replyHandler: @escaping (FSOpenItemResult?, (any Error)?) -> Void
    ) {
        lock.lock()
        let alive = handle != nil
        let ro = isReadOnlyVolume
        lock.unlock()
        guard alive else {
            replyHandler(nil, posixError(ENXIO))
            return
        }
        if ro && modes.contains(.write) {
            replyHandler(nil, posixError(EROFS))
            return
        }
        let coherency = grantedCoherency(for: cacheMode)
        replyHandler(FSOpenItemResult(grantedCoherency: coherency), nil)
    }

    func upgrade(
        _ item: FSItem,
        cacheMode: FSVolume.DataCacheMode,
        context: FSContext,
        replyHandler: @escaping (FSUpgradeItemResult?, (any Error)?) -> Void
    ) {
        lock.lock()
        let alive = handle != nil
        lock.unlock()
        guard alive else {
            replyHandler(nil, posixError(ENXIO))
            return
        }
        let coherency = grantedCoherency(for: cacheMode)
        replyHandler(FSUpgradeItemResult(grantedCoherency: coherency), nil)
    }

    func close(
        _ item: FSItem,
        context: FSContext,
        replyHandler: @escaping () -> Void
    ) {
        // Guest data FDs stay cached across close/reopen and are released in batches on
        // `reclaimItem` / `sync` / `unmount`, avoiding an `ioQueue` hop and `MID_OPEN_AT` churn.
        replyHandler()
    }

    // MARK: - FSVolume.Handler

    func activateVolume(
        options: FSTaskOptions,
        replyHandler: @escaping (FSActivateResult?, (any Error)?) -> Void
    ) {
        ioQueue.async(flags: .barrier) {
            do {
                let root = try self.activateInner(options: options)
                guard let result = FSActivateResult(rootItem: root) else {
                    volLogger.error("FSActivateResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                volLogger.notice("activated FSKit v3 volume (DataCacheHandler enabled, readOnly=\(self.isReadOnlyVolume))")
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func deactivateVolume(
        options: FSDeactivateOptions,
        replyHandler: @escaping ((any Error)?) -> Void
    ) {
        closeIfNeeded()
        replyHandler(nil)
    }

    func reclaimItem(_ item: FSItem, replyHandler: @escaping ((any Error)?) -> Void) {
        let id = itemID(of: item)
        ioQueue.async {
            if id != FSItem.Identifier.rootDirectory.rawValue {
                var reclaimedHandle: OpaquePointer?
                self.lock.lock()
                let didReclaim = item.tryReclaim {
                    if self.itemCache[id] === item {
                        self.itemCache.removeValue(forKey: id)
                    }
                    reclaimedHandle = self.handle
                }
                self.lock.unlock()
                if didReclaim, let h = reclaimedHandle {
                    cladefs_fskit_reclaim(h, id)
                }
            }
            replyHandler(nil)
        }
    }

    func lookupItem(
        named name: FSFileName,
        in directory: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSLookupItemResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                let st = try self.ffiLookup(handle: h, dirID: dirID, name: name)
                let found = self.item(for: st.item_id, itemType: st.item_type, parentID: dirID)
                let attrs = self.makeAttributes(from: st, parentID: dirID)
                guard let result = FSLookupItemResult(foundItem: found, itemName: name, itemAttributes: attrs) else {
                    volLogger.error("FSLookupItemResult validation failed (wanted=\(FSLookupItemResult.requestedAttributes.wantedAttributes.rawValue))")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func createItem(
        named name: FSFileName,
        type: FSItem.ItemType,
        in directory: FSItem,
        attributes newAttributes: FSItem.SetAttributesRequest,
        context: FSContext,
        replyHandler: @escaping (FSCreateItemResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                let st = try self.ffiCreateItem(
                    handle: h, dirID: dirID, name: name, type: type, attributes: newAttributes
                )
                let created = self.item(for: st.item_id, itemType: st.item_type, parentID: dirID)
                let itemAttrs = self.makeAttributes(from: st, parentID: dirID)
                let dirAttrs = self.cachedAttributes(handle: h, item: directory)
                guard let result = FSCreateItemResult(
                    newItem: created,
                    newItemName: name,
                    newItemAttributes: itemAttrs,
                    directoryAttributes: dirAttrs,
                    freeSpace: .noUpdate
                ) else {
                    volLogger.error("FSCreateItemResult validation failed (wanted=\(FSCreateItemResult.requestedAttributes.wantedAttributes.rawValue))")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func createSymbolicLink(
        named name: FSFileName,
        in directory: FSItem,
        attributes newAttributes: FSItem.SetAttributesRequest,
        linkContents contents: FSFileName,
        context: FSContext,
        replyHandler: @escaping (FSCreateSymlinkResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                let st = try self.ffiCreateSymlink(
                    handle: h, dirID: dirID, name: name, attributes: newAttributes, contents: contents
                )
                let created = self.item(for: st.item_id, itemType: st.item_type, parentID: dirID)
                let itemAttrs = self.makeAttributes(from: st, parentID: dirID)
                let dirAttrs = self.cachedAttributes(handle: h, item: directory)
                guard let result = FSCreateSymlinkResult(
                    newItem: created,
                    newItemName: name,
                    newItemAttributes: itemAttrs,
                    directoryAttributes: dirAttrs,
                    freeSpace: .noUpdate
                ) else {
                    volLogger.error("FSCreateSymlinkResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func createLink(
        to item: FSItem,
        named name: FSFileName,
        in directory: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSCreateLinkResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                let st = try self.ffiCreateLink(
                    handle: h, dirID: dirID, targetID: self.itemID(of: item), name: name
                )
                let linkAttrs = self.makeAttributes(from: st, parentID: dirID)
                let dirAttrs = self.cachedAttributes(handle: h, item: directory)
                guard let result = FSCreateLinkResult(
                    linkName: name,
                    linkAttributes: linkAttrs,
                    directoryAttributes: dirAttrs,
                    freeSpace: .noUpdate
                ) else {
                    volLogger.error("FSCreateLinkResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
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
        context: FSContext,
        replyHandler: @escaping (FSRenameItemResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let oldDir = self.itemID(of: sourceDirectory)
                let newDir = self.itemID(of: destinationDirectory)
                try self.ffiRenameItem(
                    handle: h,
                    item: item,
                    oldDir: oldDir,
                    sourceName: sourceName,
                    newDir: newDir,
                    destinationName: destinationName,
                    overItem: overItem
                )
                let renamedAttrs = self.cachedAttributes(handle: h, item: item)
                let srcAttrs = self.cachedAttributes(handle: h, item: sourceDirectory)
                let dstAttrs = oldDir == newDir ? srcAttrs : self.cachedAttributes(handle: h, item: destinationDirectory)
                var overAttrs: FSItem.Attributes?
                if let over = overItem {
                    var ovSt = CladefsStat()
                    let ovID = self.itemID(of: over)
                    if cladefs_fskit_cached_stat(h, ovID, &ovSt) == 0 {
                        // Rust's `rename_item` already decremented `ovSt.nlink` in the cache.
                        overAttrs = self.makeAttributes(from: ovSt, parentID: newDir)
                    }
                }
                guard let result = FSRenameItemResult(
                    newName: destinationName,
                    renamedItemAttributes: renamedAttrs,
                    sourceDirectoryAttributes: srcAttrs,
                    destinationDirectoryAttributes: dstAttrs,
                    overItemAttributes: overAttrs,
                    freeSpace: .noUpdate
                ) else {
                    volLogger.error("FSRenameItemResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func removeItem(
        _ item: FSItem,
        named name: FSFileName,
        from directory: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSRemoveItemResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                let targetSt = try self.ffiRemoveItem(handle: h, item: item, name: name, dirID: dirID)
                let itemAttrs = self.makeAttributes(from: targetSt, parentID: dirID)
                let dirAttrs = self.cachedAttributes(handle: h, item: directory)
                guard let result = FSRemoveItemResult(
                    itemAttributes: itemAttrs,
                    directoryAttributes: dirAttrs,
                    freeSpace: .noUpdate
                ) else {
                    volLogger.error("FSRemoveItemResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func getAttributes(
        _ desiredAttributes: FSItem.GetAttributesRequest,
        of item: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSGetAttributesResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let st = try self.ffiGetAttributes(handle: h, item: item)
                let attrs = self.makeAttributes(from: st, parentID: self.parentID(of: item))
                guard let result = FSGetAttributesResult(attributes: attrs) else {
                    volLogger.error("FSGetAttributesResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func setAttributes(
        _ newAttributes: FSItem.SetAttributesRequest,
        on item: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSSetAttributesResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let out = try self.ffiSetAttributes(handle: h, item: item, newAttributes: newAttributes)
                let attrs = self.makeAttributes(from: out, parentID: self.parentID(of: item))
                guard let result = FSSetAttributesResult(attributes: attrs, freeSpace: .noUpdate) else {
                    volLogger.error("FSSetAttributesResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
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
        context: FSContext,
        replyHandler: @escaping (FSEnumerateDirectoryResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let dirID = self.itemID(of: directory)
                let rc = self.packDirectoryEntries(
                    handle: h,
                    dirID: dirID,
                    startingAt: cookie,
                    attributes: attributes,
                    packer: packer
                )
                if rc != 0 {
                    replyHandler(nil, posixError(rc))
                    return
                }
                guard let result = FSEnumerateDirectoryResult(verifier: 1) else {
                    volLogger.error("FSEnumerateDirectoryResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func readSymbolicLink(
        _ item: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSReadSymlinkResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let data = try self.ffiReadSymlink(handle: h, item: item)
                let attrs = self.cachedAttributes(handle: h, item: item)
                guard let result = FSReadSymlinkResult(
                    contents: FSFileName(data: data),
                    symlinkAttributes: attrs
                ) else {
                    volLogger.error("FSReadSymlinkResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    // MARK: - FSVolume.ReadWriteHandler

    func read(
        from item: FSItem,
        at offset: off_t,
        length: Int,
        into buffer: FSMutableFileDataBuffer,
        replyHandler: @escaping (FSReadFileResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let id = self.itemID(of: item)
                var actuallyRead: Int = 0
                var st = CladefsStat()
                let rc: Int32 = buffer.withUnsafeMutableBytes { raw in
                    let want = min(length, raw.count)
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                    return cladefs_fskit_read_stat(
                        h, id, UInt64(max(0, offset)), base, want, &actuallyRead, &st
                    )
                }
                if rc != 0 {
                    replyHandler(nil, posixError(rc))
                    return
                }
                let attrs = self.makeAttributes(from: st, parentID: self.parentID(of: item))
                guard let result = FSReadFileResult(bytesRead: actuallyRead, itemAttributes: attrs) else {
                    volLogger.error("FSReadFileResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func write(
        contents: Data,
        to item: FSItem,
        at offset: off_t,
        replyHandler: @escaping (FSWriteFileResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let id = self.itemID(of: item)
                var written: Int = 0
                var st = CladefsStat()
                let rc: Int32 = contents.withUnsafeBytes { raw in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                    return cladefs_fskit_write_stat(
                        h, id, UInt64(max(0, offset)), base, raw.count, &written, &st
                    )
                }
                if rc != 0 {
                    replyHandler(nil, posixError(rc))
                    return
                }
                let attrs = self.makeAttributes(from: st, parentID: self.parentID(of: item))
                guard let result = FSWriteFileResult(
                    bytesWritten: written,
                    itemAttributes: attrs,
                    freeSpace: .noUpdate
                ) else {
                    volLogger.error("FSWriteFileResult validation failed")
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    // MARK: - FSVolume.XattrHandler

    func getXattr(
        named name: FSFileName,
        of item: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSGetXattrResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let data = try self.ffiGetXattr(handle: h, item: item, name: name)
                guard let result = FSGetXattrResult(xattrValue: data) else {
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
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
        context: FSContext,
        replyHandler: @escaping (FSSetXattrResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                try self.ffiSetXattr(handle: h, item: item, name: name, value: value, policy: policy)
                guard let result = FSSetXattrResult(freeSpace: .noUpdate) else {
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }

    func listXattrs(
        of item: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSListXattrsResult?, (any Error)?) -> Void
    ) {
        ioQueue.async {
            do {
                let h = try self.getHandle()
                let names = try self.ffiListXattrs(handle: h, item: item)
                guard let result = FSListXattrsResult(xattrNames: names) else {
                    replyHandler(nil, posixError(EIO))
                    return
                }
                replyHandler(result, nil)
            } catch {
                replyHandler(nil, error)
            }
        }
    }
}
