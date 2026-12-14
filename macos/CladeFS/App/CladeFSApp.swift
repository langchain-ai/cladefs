// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import AppKit
import Darwin
import FSKit
import ServiceManagement
import SwiftUI

/// Renders the Cell Mitosis monochrome mark as a crisp template `NSImage` for the macOS menu bar.
private func makeMenuBarIcon() -> NSImage {
    let size = NSSize(width: 18, height: 18)
    let img = NSImage(size: size, flipped: false) { rect in
        let scale = rect.width / 256.0
        guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
        ctx.saveGState()
        // Flip to SVG top-down coordinates.
        ctx.translateBy(x: 0, y: rect.height)
        ctx.scaleBy(x: scale, y: -scale)

        func hexPath(_ pts: [(CGFloat, CGFloat)]) -> CGMutablePath {
            let p = CGMutablePath()
            p.move(to: CGPoint(x: pts[0].0, y: pts[0].1))
            for pt in pts.dropFirst() {
                p.addLine(to: CGPoint(x: pt.0, y: pt.1))
            }
            p.closeSubpath()
            return p
        }

        let leftHex = hexPath([
            (96, 46), (161.8, 84), (161.8, 160), (96, 198), (30.2, 160), (30.2, 84),
        ])
        let rightHex = hexPath([
            (160, 58), (225.8, 96), (225.8, 172), (160, 210), (94.2, 172), (94.2, 96),
        ])

        NSColor.black.setStroke()
        NSColor.black.setFill()
        ctx.setLineWidth(20)
        ctx.setLineJoin(.round)

        ctx.addPath(leftHex)
        ctx.strokePath()

        ctx.addPath(rightHex)
        ctx.strokePath()

        ctx.fillEllipse(in: CGRect(x: 128 - 17, y: 128 - 17, width: 34, height: 34))
        ctx.restoreGState()
        return true
    }
    img.isTemplate = true
    return img
}

struct ActiveMount: Identifiable, Equatable {
    let id: String
    let mountPoint: String
    let source: String
    let readOnly: Bool

    var displayName: String {
        let name = URL(fileURLWithPath: mountPoint).lastPathComponent
        return name.isEmpty ? mountPoint : name
    }
}

private func listActiveCladefsMounts() -> [ActiveMount] {
    var mntBuf: UnsafeMutablePointer<statfs>?
    let count = getmntinfo_r_np(&mntBuf, MNT_NOWAIT)
    guard count > 0, let base = mntBuf else { return [] }
    defer { free(base) }

    var out: [ActiveMount] = []
    for i in 0..<Int(count) {
        var entry = base[i]
        let fsType = withUnsafeBytes(of: &entry.f_fstypename) { raw in
            String(cString: raw.bindMemory(to: CChar.self).baseAddress!)
        }
        let mntOn = withUnsafeBytes(of: &entry.f_mntonname) { raw in
            String(cString: raw.bindMemory(to: CChar.self).baseAddress!)
        }
        let mntFrom = withUnsafeBytes(of: &entry.f_mntfromname) { raw in
            String(cString: raw.bindMemory(to: CChar.self).baseAddress!)
        }
        if fsType == "cladefs" {
            out.append(ActiveMount(
                id: mntOn,
                mountPoint: mntOn,
                source: mntFrom,
                readOnly: (entry.f_flags & UInt32(MNT_RDONLY)) != 0
            ))
        }
    }
    return out.sorted { $0.mountPoint < $1.mountPoint }
}

/// Resolves the invoking user's real home directory (`~/.cladefs` lives here).
private func realUserHomeDirectory() -> URL {
    if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir {
        let path = String(cString: dir)
        if !path.isEmpty {
            return URL(fileURLWithPath: path, isDirectory: true)
        }
    }
    return FileManager.default.homeDirectoryForCurrentUser
}

/// Returns the shared App Group container directory (`~/Library/Group Containers/<TeamID>.cladefs`)
/// where the in-process `cladefsd` binds its Unix sockets (`c.sock`, `v.sock`, `t/`) so the App
/// Sandboxed `CladeFSExtension.appex` can `connect()` natively without TCC errors.
private func daemonSocketDirectory() -> URL {
    let groupID = (Bundle.main.object(forInfoDictionaryKey: "CladeFSAppGroup") as? String)?
        .trimmingCharacters(in: .whitespacesAndNewlines)
    let resolvedGroup = (groupID?.isEmpty == false) ? groupID! : "D9G32AG3E5.cladefs"
    if let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: resolvedGroup) {
        return container
    }
    return realUserHomeDirectory()
        .appendingPathComponent("Library/Group Containers", isDirectory: true)
        .appendingPathComponent(resolvedGroup, isDirectory: true)
}

private func withOptionalCString<R>(_ value: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
    guard let value, !value.isEmpty else {
        return body(nil)
    }
    return value.withCString { body($0) }
}

/// Locates `unkernel.wasm` and `cladefs-lisafsd` bundled inside the embedded FSKit extension (or
/// host app resources) so `CladeFS.app` can format & grow newly created XFS cells in-process.
func locateBundledUnkernelArtifacts() throws -> (kernel: String, lisafsd: String, cache: String) {
    #if SETUP_TESTS
    let extensions = Bundle.main.bundleURL.deletingLastPathComponent()
    #else
    let extensions = Bundle.main.bundleURL.appendingPathComponent("Contents/Extensions")
    #endif
    let appexURL = extensions.appendingPathComponent("CladeFSExtension.appex", isDirectory: true)
    let candidates: [Bundle] = [Bundle(url: appexURL), Bundle.main].compactMap { $0 }
    var kernelPath: String?
    var lisafsdPath: String?
    for b in candidates {
        if kernelPath == nil, let p = b.path(forResource: "unkernel-fs-hardened", ofType: nil) {
            kernelPath = p
        }
        if kernelPath == nil, let p = b.path(forResource: "unkernel", ofType: "wasm") {
            kernelPath = p
        }
        if lisafsdPath == nil, let p = b.path(forResource: "cladefs-lisafsd", ofType: nil) {
            lisafsdPath = p
        }
    }
    guard let kernel = kernelPath, let lisafsd = lisafsdPath else {
        throw NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(ENOENT),
            userInfo: [NSLocalizedDescriptionKey: "Missing bundled unkernel-fs-hardened/unkernel.wasm or cladefs-lisafsd in CladeFS.app"]
        )
    }
    let cacheDir = realUserHomeDirectory()
        .appendingPathComponent("Library/Caches/com.semistrict.cladefs", isDirectory: true)
    try FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)
    let cachePath = cacheDir.appendingPathComponent("unkernel.wasm.v8cache").path
    return (kernel, lisafsd, cachePath)
}

/// Manages the lifetime of the in-process `CladefsDaemon` C handle with fine-grained reference
/// counting (`NSCondition`) so long-running `start()` and `createXfsCell()` calls run unlocked
/// off the main thread while `status()` and `hasEverBooted` stay non-blocking and `stop()` waits
/// for every in-flight operation before draining and freeing the handle.
final class DaemonController: @unchecked Sendable {
    private let cond = NSCondition()
    private var handle: OpaquePointer?
    private var inFlight: Int = 0
    private var starting: Bool = false
    private var stopping: Bool = false
    private var everBooted: Bool = false

    struct Snapshot: Sendable {
        let running: Bool
        let bucketURL: String
        let partCacheBytes: UInt64
    }

    var hasEverBooted: Bool {
        cond.lock()
        defer { cond.unlock() }
        return everBooted
    }

    private func borrowHandle() -> OpaquePointer? {
        cond.lock()
        defer { cond.unlock() }
        guard !stopping, let h = handle else { return nil }
        inFlight += 1
        return h
    }

    private func releaseHandle() {
        cond.lock()
        inFlight -= 1
        if inFlight == 0 {
            cond.broadcast()
        }
        cond.unlock()
    }

    func start(configDir: String, socketDir: String, logPath: String) -> Result<Snapshot, NSError> {
        cond.lock()
        if let existing = handle, !stopping {
            inFlight += 1
            cond.unlock()
            defer { releaseHandle() }
            return .success(readStatus(existing))
        }
        if starting || stopping {
            cond.unlock()
            return .failure(NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EBUSY),
                userInfo: [NSLocalizedDescriptionKey: "CladeFS service is transitioning state"]
            ))
        }
        starting = true
        cond.unlock()

        var errBuf = [CChar](repeating: 0, count: 1024)
        let started = configDir.withCString { cfgPtr in
            socketDir.withCString { sockPtr in
                logPath.withCString { logPtr in
                    cladefs_daemon_start(cfgPtr, sockPtr, logPtr, &errBuf, errBuf.count)
                }
            }
        }

        guard let started else {
            cond.lock()
            starting = false
            cond.broadcast()
            cond.unlock()
            let msg = String(cString: errBuf)
            return .failure(NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(EIO),
                userInfo: [NSLocalizedDescriptionKey: msg.isEmpty ? "Failed to start cladefsd" : msg]
            ))
        }

        cond.lock()
        if stopping {
            // App quit while daemon was booting: drain immediately without publishing the handle.
            starting = false
            cond.broadcast()
            cond.unlock()
            var stopErr = [CChar](repeating: 0, count: 512)
            _ = cladefs_daemon_stop(started, 5, &stopErr, stopErr.count)
            return .failure(NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(ECANCELED),
                userInfo: [NSLocalizedDescriptionKey: "CladeFS service stopped during startup"]
            ))
        }
        handle = started
        everBooted = true
        starting = false
        inFlight += 1
        cond.broadcast()
        cond.unlock()

        defer { releaseHandle() }
        return .success(readStatus(started))
    }

    func status() -> Snapshot? {
        guard let h = borrowHandle() else { return nil }
        defer { releaseHandle() }
        return readStatus(h)
    }

    func createXfsCell(
        capacityBytes: UInt64,
        kernelPath: String,
        lisafsdPath: String,
        wasmCachePath: String
    ) -> Result<String, NSError> {
        guard let h = borrowHandle() else {
            return .failure(NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(ENOTCONN),
                userInfo: [NSLocalizedDescriptionKey: "CladeFS service is not running"]
            ))
        }
        defer { releaseHandle() }

        var cellBuf = [CChar](repeating: 0, count: 128)
        var errBuf = [CChar](repeating: 0, count: 1024)
        let rc: Int32 = kernelPath.withCString { kPtr in
            lisafsdPath.withCString { lPtr in
                wasmCachePath.withCString { cPtr in
                    cladefs_daemon_create_xfs_cell(
                        h,
                        0,
                        capacityBytes,
                        kPtr,
                        lPtr,
                        cPtr,
                        &cellBuf,
                        cellBuf.count,
                        &errBuf,
                        errBuf.count
                    )
                }
            }
        }
        if rc != 0 {
            let msg = String(cString: errBuf)
            return .failure(NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(rc),
                userInfo: [NSLocalizedDescriptionKey: msg.isEmpty ? "Failed to create XFS cell" : msg]
            ))
        }
        return .success(String(cString: cellBuf))
    }

    @discardableResult
    func stop(timeoutSecs: UInt64 = 10) -> Result<Void, NSError> {
        cond.lock()
        stopping = true
        while inFlight > 0 || starting {
            cond.wait()
        }
        let h = handle
        handle = nil
        cond.unlock()

        guard let h else { return .success(()) }
        var errBuf = [CChar](repeating: 0, count: 512)
        let rc = cladefs_daemon_stop(h, timeoutSecs, &errBuf, errBuf.count)
        if rc != 0 {
            let msg = String(cString: errBuf)
            return .failure(NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(rc),
                userInfo: [NSLocalizedDescriptionKey: msg.isEmpty ? "CladeFS daemon did not drain cleanly" : msg]
            ))
        }
        return .success(())
    }

    private func readStatus(_ h: OpaquePointer) -> Snapshot {
        var st = CladefsDaemonStatus(serving: false, part_cache_bytes: 0)
        var bucketBuf = [CChar](repeating: 0, count: 512)
        _ = cladefs_daemon_status(h, &st, &bucketBuf, bucketBuf.count)
        return Snapshot(
            running: st.serving,
            bucketURL: String(cString: bucketBuf),
            partCacheBytes: st.part_cache_bytes
        )
    }
}

@MainActor
final class CladeFSAppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private lazy var model = CladeFSModel.shared
    private var statusItem: NSStatusItem?
    private let extensionItem = NSMenuItem()

    func applicationDidFinishLaunching(_ notification: Notification) {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        item.button?.image = makeMenuBarIcon()
        item.button?.setAccessibilityLabel("Mount Linux FS")
        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.delegate = self
        item.menu = menu
        statusItem = item
        model.startServiceOnLaunch()
        refreshExtension()
    }

    func applicationWillTerminate(_ notification: Notification) {
        model.stopServiceSync()
    }

    private func refreshExtension() {
        Task {
            do {
                let extensions = try await FSClient.shared.installedExtensions
                let mine = extensions.first { $0.bundleIdentifier == CladeFSModel.extensionBundleID }
                let ready = mine?.isEnabled == true
                extensionItem.title = ready ? "FSKit Ready" : "Enable FSKit Extension…"
                extensionItem.subtitle = mine == nil ? "Extension not registered" : nil
                extensionItem.isEnabled = !ready
            } catch {
                extensionItem.title = "Check FSKit Extension…"
                extensionItem.subtitle = error.localizedDescription
                extensionItem.isEnabled = true
            }
        }
    }

    private func addServiceStatus(to menu: NSMenu) {
        guard model.serviceState.hasStore else { return }
        let status = menu.addItem(withTitle: "", action: nil, keyEquivalent: "")
        status.isEnabled = false
        let color: NSColor
        switch model.serviceState {
        case .running(let bucket, let bytes):
            color = .systemGreen
            status.title = "CladeFS Running"
            let size = ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
            status.subtitle = "\(bucket) · \(size) cache"
        case .starting:
            color = .systemBlue
            status.title = "CladeFS Starting…"
        case .failed(let message):
            color = .systemOrange
            status.title = "CladeFS Service Error"
            status.subtitle = message
        case .notConfigured, .checking, .invalid:
            return
        }
        status.image = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: nil)?
            .withSymbolConfiguration(.init(paletteColors: [color]))
        if #available(macOS 27.0, *) { status.preferredImageVisibility = .visible }
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        model.syncServiceStatus()
        menu.removeAllItems()
        addServiceStatus(to: menu)
        if #available(macOS 27, *) {
            menu.command("New Disk Image…", key: "n", model.openNewImageWindow)
        }
        let mountTitle = model.serviceState.hasStore ? "Mount Image or Cell…" : "Mount Linux Disk Image…"
        menu.command(mountTitle, key: "o", model.openMountWindow)
        if extensionItem.title.isEmpty {
            extensionItem.title = "Checking FSKit…"
            extensionItem.isEnabled = false
        }
        extensionItem.target = model
        extensionItem.action = #selector(CladeFSModel.openExtensionSettings)
        menu.addItem(extensionItem)
        refreshExtension()

        menu.addItem(.separator())
        menu.addItem(.sectionHeader(title: "Active Mounts"))
        let mounts = listActiveCladefsMounts()
        if mounts.isEmpty {
            menu.addItem(withTitle: "No Active Mounts", action: nil, keyEquivalent: "").isEnabled = false
        }
        for mount in mounts {
            let row = menu.addItem(withTitle: mount.displayName, action: nil, keyEquivalent: "")
            row.image = NSImage(systemSymbolName: "externaldrive", accessibilityDescription: nil)
            if #available(macOS 27.0, *) { row.preferredImageVisibility = .visible }
            row.toolTip = mount.mountPoint
            let actions = NSMenu(title: mount.displayName)
            actions.command("Open in Finder") { [model] in model.openInFinder(mount.mountPoint) }
            actions.command("Copy Mount Path") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(mount.mountPoint, forType: .string)
            }
            actions.addItem(.separator())
            actions.command("Unmount") { [model] in model.unmount(mount) }
            row.submenu = actions
        }

        menu.addItem(.separator())
        if model.serviceState.hasStore {
            if case .running = model.serviceState {
                menu.command("New Cell…", key: "n", model.openNewXfsCellWindow)
                    .keyEquivalentModifierMask = [.command, .shift]
                menu.command("Restart Service", model.restartApp)
            }
            menu.command("View Service Log", model.openDaemonLog)
            menu.addItem(.separator())
        }
        let login = SMAppService.mainApp.status
        let enabled = login == .enabled || login == .requiresApproval
        menu.command("Launch at Login") { [model] in model.setLaunchAtLogin(!enabled) }
            .state = enabled ? .on : .off
        if login == .requiresApproval {
            menu.command("Approve in System Settings…", SMAppService.openSystemSettingsLoginItems)
        }
        menu.command("Settings…", key: ",", model.openConfigureWindow)
        menu.command(model.serviceState.hasStore ? "Quit CladeFS" : "Quit Mount Linux FS", key: "q") { NSApp.terminate(nil) }
    }
}

private extension NSMenu {
    @discardableResult
    func command(_ title: String, key: String = "", _ perform: @escaping @MainActor () -> Void) -> NSMenuItem {
        let item = addItem(withTitle: title, action: #selector(runCommand), keyEquivalent: key)
        item.target = self
        item.representedObject = perform
        return item
    }

    @objc func runCommand(_ sender: NSMenuItem) {
        guard let perform = sender.representedObject as? @MainActor () -> Void else { return }
        // Finish menu tracking before activating a window or starting a modal session.
        DispatchQueue.main.async { perform() }
    }
}

#if !SETUP_TESTS
@main
#endif
struct CladeFSApp: App {
    @NSApplicationDelegateAdaptor(CladeFSAppDelegate.self) private var appDelegate

    var body: some Scene {
        Settings { EmptyView() }
            .commands {
                CommandGroup(replacing: .appSettings) {
                    Button("Settings…", action: CladeFSModel.shared.openConfigureWindow)
                        .keyboardShortcut(",")
                }
            }
    }
}

enum ServiceState: Equatable {
    case checking
    case invalid(String)
    case notConfigured
    case starting
    case running(bucketURL: String, partCacheBytes: UInt64)
    case failed(String)

    var hasStore: Bool {
        switch self {
        case .starting, .running, .failed: return true
        case .checking, .invalid, .notConfigured: return false
        }
    }
}

@MainActor
final class CladeFSModel: NSObject, NSWindowDelegate, ObservableObject {
    static let shared = CladeFSModel()

    private(set) var lastCellURL = ""
    @Published private(set) var serviceState: ServiceState = .notConfigured
    @Published var provisioning: StorageProvider?
    @Published var setupFailure: String?

    static let extensionBundleID = "com.semistrict.cladefs.filesystem"
    private static let autoLoginAttemptedKey = "cladefs.didAutoRegisterLoginItem.v2"

    private let daemonController = DaemonController()

    var configDirURL: URL {
        realUserHomeDirectory().appendingPathComponent(".cladefs", isDirectory: true)
    }

    var configFileURL: URL {
        configDirURL.appendingPathComponent("cladefsd.toml")
    }

    var socketDirURL: URL {
        daemonSocketDirectory()
    }

    var daemonLogURL: URL {
        realUserHomeDirectory().appendingPathComponent("Library/Logs/CladeFS/cladefsd.log")
    }

    private override init() { super.init() }

    func startServiceOnLaunch() {
        guard serviceState != .checking && serviceState != .starting else { return }
        if case .running = serviceState { return }
        guard FileManager.default.fileExists(atPath: configFileURL.path) else {
            serviceState = .notConfigured
            return
        }
        serviceState = .checking
        let dir = configDirURL
        Task {
            do {
                let configured = try await Task.detached {
                    try BucketSetup.hasBucket(in: dir)
                }.value
                if configured {
                    startConfiguredService()
                } else {
                    serviceState = .notConfigured
                }
            } catch {
                serviceState = .invalid(error.localizedDescription)
            }
        }
    }

    private func startConfiguredService() {
        serviceState = .starting
        ensureLaunchAtLoginOnFirstRun()
        let cfgDir = configDirURL.path
        let sockDir = socketDirURL.path
        let logPath = daemonLogURL.path
        let controller = daemonController

        DispatchQueue.global(qos: .userInitiated).async {
            let result = controller.start(configDir: cfgDir, socketDir: sockDir, logPath: logPath)
            Task { @MainActor in
                switch result {
                case .success(let snap):
                    self.serviceState = .running(
                        bucketURL: snap.bucketURL,
                        partCacheBytes: snap.partCacheBytes
                    )
                case .failure(let err):
                    self.serviceState = .failed(err.localizedDescription)
                }
            }
        }
    }

    nonisolated func stopServiceSync() {
        if case .failure(let err) = daemonController.stop(timeoutSecs: 10) {
            fputs("CladeFS: daemon drain warning on exit: \(err.localizedDescription)\n", stderr)
        }
    }

    func syncServiceStatus() {
        if let snap = daemonController.status() {
            if snap.running {
                serviceState = .running(
                    bucketURL: snap.bucketURL,
                    partCacheBytes: snap.partCacheBytes
                )
            } else {
                serviceState = .failed("CladeFS service stopped serving.")
            }
            return
        }
    }

    /// Saves `~/.cladefs/cladefsd.toml` + `0600` `~/.cladefs/secrets/cladefsd.env` in-process,
    /// then either boots immediately (if not yet booted) or cleanly drains & relaunches
    /// `CladeFS.app` so the single-daemon memory governor starts fresh with the new config.
    func saveConfigAndApply(
        bucketURL: String,
        endpointURL: String,
        region: String,
        accessKeyID: String,
        secretAccessKey: String,
        kmsURL: String,
        masterKeyFile: String
    ) throws {
        try Self.writeConfig(in: configDirURL, sockets: socketDirURL, bucketURL: bucketURL,
                             endpointURL: endpointURL, region: region, accessKeyID: accessKeyID,
                             secretAccessKey: secretAccessKey, kmsURL: kmsURL, masterKeyFile: masterKeyFile)
        applyConfigChange()
    }

    nonisolated static func writeConfig(
        in directory: URL, sockets: URL, bucketURL: String,
        endpointURL: String, region: String, accessKeyID: String, secretAccessKey: String,
        kmsURL: String, masterKeyFile: String
    ) throws {
        let cfgDir = directory.path
        let sockDir = sockets.path
        var errBuf = [CChar](repeating: 0, count: 1024)
        let rc: Int32 = cfgDir.withCString { cfgPtr in
            sockDir.withCString { sockPtr in
                bucketURL.withCString { bucketPtr in
                    withOptionalCString(endpointURL) { endpointPtr in
                        withOptionalCString(region) { regionPtr in
                            withOptionalCString(accessKeyID) { akPtr in
                                withOptionalCString(secretAccessKey) { skPtr in
                                    withOptionalCString(kmsURL) { kmsPtr in
                                        withOptionalCString(masterKeyFile) { mkPtr in
                                            var params = CladefsDaemonSaveConfig(
                                                bucket_url: bucketPtr,
                                                endpoint_url: endpointPtr,
                                                region: regionPtr,
                                                access_key_id: akPtr,
                                                secret_access_key: skPtr,
                                                kms_url: kmsPtr,
                                                master_key_file: mkPtr
                                            )
                                            return cladefs_daemon_save_config(
                                                cfgPtr,
                                                sockPtr,
                                                &params,
                                                &errBuf,
                                                errBuf.count
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        guard rc == 0 else {
            let msg = String(cString: errBuf)
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(rc),
                userInfo: [NSLocalizedDescriptionKey: msg.isEmpty ? "Failed to save configuration" : msg]
            )
        }
    }

    func importConfigFolder(_ url: URL) throws {
        let srcPath = url.path
        let dstPath = configDirURL.path
        let sockPath = socketDirURL.path
        var errBuf = [CChar](repeating: 0, count: 1024)
        let rc: Int32 = srcPath.withCString { srcPtr in
            dstPath.withCString { dstPtr in
                sockPath.withCString { sockPtr in
                    cladefs_daemon_import_config(srcPtr, dstPtr, sockPtr, &errBuf, errBuf.count)
                }
            }
        }
        guard rc == 0 else {
            let msg = String(cString: errBuf)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(rc),
                          userInfo: [NSLocalizedDescriptionKey: msg.isEmpty ? "Config import failed" : msg])
        }
        applyConfigChange()
    }

    private func applyConfigChange() {
        if daemonController.hasEverBooted {
            restartApp()
        } else {
            startServiceOnLaunch()
        }
    }

    /// Cleanly drains the in-process daemon, waits for this process to exit, and relaunches
    /// `CladeFS.app` so `cladefsd`'s single process-wide memory governor starts fresh without ever
    /// overlapping locks, disks, or sockets with the exiting process.
    func restartApp() {
        let bundlePath = Bundle.main.bundleURL.path
        let pid = ProcessInfo.processInfo.processIdentifier
        let controller = daemonController
        serviceState = .starting
        DispatchQueue.global(qos: .userInitiated).async {
            if case .failure(let err) = controller.stop(timeoutSecs: 10) {
                Task { @MainActor in
                    self.serviceState = .failed("Drain failed before restart: \(err.localizedDescription)")
                }
                return
            }
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/sh")
            proc.arguments = [
                "-c",
                "while kill -0 \"$1\" 2>/dev/null; do sleep 0.05; done; exec /usr/bin/open -n \"$2\"",
                "cladefs-relaunch",
                String(pid),
                bundlePath,
            ]
            do {
                try proc.run()
            } catch {
                Task { @MainActor in
                    self.serviceState = .failed("Failed to relaunch CladeFS.app: \(error.localizedDescription)")
                }
                return
            }
            Task { @MainActor in
                NSApp.terminate(nil)
            }
        }
    }

    private enum Dialog: String {
        case settings = "Settings"
        case configure = "Object Store"
        case newImage = "New Disk Image"
        case image = "Mount Linux Disk Image"
        case create = "New XFS Cell"
        case mount = "Mount Image or Cell"
    }

    private var windows: [Dialog: NSWindow] = [:]

    private func show<Content: View>(_ dialog: Dialog, content: (WindowActions) -> Content) {
        let window = windows[dialog] ?? makeWindow(dialog, content: content)
        // A status item can be invoked while another app owns the active Space.
        // Raise only this window, without leaving it floating above other apps.
        if NSApp.isHidden { NSApp.unhide(nil) }
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
    }

    private func makeWindow<Content: View>(_ dialog: Dialog, content: (WindowActions) -> Content) -> NSWindow {
        let actions = WindowActions()
        let hosting = NSHostingController(rootView: content(actions))
        let window = NSWindow(contentViewController: hosting)
        window.setContentSize(hosting.view.fittingSize)
        actions.window = window
        window.title = dialog.rawValue
        window.styleMask = [.titled, .closable]
        window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
        window.isReleasedWhenClosed = false
        window.delegate = self
        windows[dialog] = window
        window.center()
        return window
    }

    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow else { return }
        windows = windows.filter { $0.value !== window }
    }

    func openConfigureWindow() {
        if windows[.configure] != nil || serviceState.hasStore {
            openStoreWindow()
        } else {
            show(.settings) { StorageSettingsView(model: self, actions: $0) }
        }
    }

    func openStoreWindow() {
        show(.configure) { ConfigureServiceView(model: self, actions: $0) }
    }

    func openNewXfsCellWindow() {
        show(.create) { CreateXfsCellView(model: self, actions: $0) }
    }

    func openNewImageWindow() {
        show(.newImage) { NewDiskImageView(model: self, actions: $0) }
    }

    func openMountWindow() {
        let cells = serviceState.hasStore
        show(cells ? .mount : .image) { MountTargetView(model: self, actions: $0, cells: cells) }
    }

    func createXfsCell(capacityBytes: UInt64, mountImmediately: Bool) async throws -> String {
        let artifacts = try locateBundledUnkernelArtifacts()
        let controller = daemonController
        let cellID: String = try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let res = controller.createXfsCell(
                    capacityBytes: capacityBytes,
                    kernelPath: artifacts.kernel,
                    lisafsdPath: artifacts.lisafsd,
                    wasmCachePath: artifacts.cache
                )
                cont.resume(with: res)
            }
        }
        let cellURL = "cladefs://cell/\(cellID)"
        lastCellURL = cellURL
        syncServiceStatus()
        if mountImmediately {
            do {
                try await mountTarget(cellURL, readOnly: false)
            } catch {
                showError("Created \(cellURL), but mounting failed. Retry with Mount Image or Cell…", error)
            }
        }
        return cellID
    }

    private func showError(_ title: String, _ error: Error) {
        NSApp.activate()
        let alert = NSAlert(error: error)
        alert.messageText = title
        alert.informativeText = error.localizedDescription
        alert.runModal()
    }

    func openDaemonLog() {
        NSWorkspace.shared.open(daemonLogURL, configuration: .init()) { _, error in
            if let error {
                Task { @MainActor in self.showError("Couldn’t open the service log", error) }
            }
        }
    }

    private func ensureLaunchAtLoginOnFirstRun() {
        let service = SMAppService.mainApp
        if !UserDefaults.standard.bool(forKey: Self.autoLoginAttemptedKey) {
            if service.status == .notRegistered || service.status == .notFound {
                do {
                    try service.register()
                    UserDefaults.standard.set(true, forKey: Self.autoLoginAttemptedKey)
                } catch {
                    showError("Couldn’t update Launch at Login", error)
                }
            } else {
                UserDefaults.standard.set(true, forKey: Self.autoLoginAttemptedKey)
            }
        }
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        UserDefaults.standard.set(true, forKey: Self.autoLoginAttemptedKey)
        let service = SMAppService.mainApp
        do {
            if enabled {
                try service.register()
            } else {
                try service.unregister()
            }
        } catch {
            showError("Couldn’t update Launch at Login", error)
        }
    }

    @objc func openExtensionSettings() {
        if #available(macOS 27.0, *) {
            _ = FSClient.shared.openFileSystemExtensionsSettings()
        } else if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    func mountTarget(_ rawTarget: String, readOnly: Bool) async throws {
        let trimmed = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        let resource: FSResource
        if trimmed.contains("://"), let url = URL(string: trimmed) {
            if url.isFileURL {
                resource = FSPathURLResource(url: url, writable: !readOnly)
            } else {
                guard serviceState.hasStore else {
                    throw SetupError("Choose a local disk image or configure an object store in Settings.")
                }
                resource = FSGenericURLResource(url: url)
            }
        } else {
            let url = URL(fileURLWithPath: trimmed)
            resource = FSPathURLResource(url: url, writable: !readOnly)
        }

        if #available(macOS 27.0, *) {
            let mountURL = try await Self.mountVolume(resource, readOnly: readOnly)
            openInFinder(mountURL.path)
        } else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTSUP), userInfo: [
                NSLocalizedDescriptionKey: "Mounting from CladeFS requires macOS 27. Use mount -F -t cladefs /dev/diskN /tmp/mnt."
            ])
        }
    }

    // FSClient parses these as mount arguments using FSActivateOptionSyntax.
    // The undeclared --rdonly flag crashes the macOS 27 option parser.
    @available(macOS 27.0, *)
    static func mountVolume(_ resource: FSResource, readOnly: Bool) async throws -> URL {
        if let local = resource as? FSPathURLResource {
            let image = local.url
            try await Task.detached(priority: .userInitiated) {
                try GuestTools.prepareMount(image)
            }.value
        }
        return try await withCheckedThrowingContinuation { cont in
            FSClient.shared.mountSingleVolume(
                resource: resource,
                bundleID: Self.extensionBundleID,
                options: readOnly ? ["-o", "ro"] : []
            ) { url, err in
                if let err {
                    cont.resume(throwing: err)
                } else if let url {
                    cont.resume(returning: url)
                } else {
                    cont.resume(throwing: NSError(domain: NSPOSIXErrorDomain, code: Int(EIO)))
                }
            }
        }
    }

    func openInFinder(_ path: String) {
        let url = URL(fileURLWithPath: path)
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                _ = try FileManager.default.contentsOfDirectory(atPath: path)
                Task { @MainActor in NSWorkspace.shared.open(url) }
            } catch {
                Task { @MainActor in
                    self.showError("Check Mount Linux FS access in Privacy & Security → Files & Folders", error)
                }
            }
        }
    }

    func unmount(_ mount: ActiveMount) {
        let url = URL(fileURLWithPath: mount.mountPoint)
        do {
            try NSWorkspace.shared.unmountAndEjectDevice(at: url)
        } catch {
            showError("Couldn’t unmount \(mount.displayName)", error)
        }
    }
}

struct ConfigureServiceView: View {
    let model: CladeFSModel
    let actions: WindowActions

    @State private var bucketURL: String = ""
    @State private var endpointURL: String = ""
    @State private var region: String = ""
    @State private var accessKeyID: String = ""
    @State private var secretAccessKey: String = ""
    @State private var kmsURL: String = ""
    @State private var masterKeyFile: String = ""
    @State private var errorMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Connect to an existing formatted bucket or import its configuration folder.")
                .font(.caption)
                .foregroundStyle(.secondary)

            Form {
                TextField("Bucket URL", text: $bucketURL, prompt: Text("s3://my-bucket"))
                TextField("Endpoint URL (optional)", text: $endpointURL, prompt: Text("https://… (R2 / S3-compatible)"))
                TextField("Region (optional)", text: $region, prompt: Text("auto or us-east-1"))
                TextField("Access Key ID (optional)", text: $accessKeyID, prompt: Text("Leave blank for AWS chain"))
                SecureField("Secret Access Key (optional)", text: $secretAccessKey)
                TextField("KMS URL (optional)", text: $kmsURL, prompt: Text("aws-kms://… or leave blank"))
                HStack {
                    TextField("Master Key File (optional)", text: $masterKeyFile)
                    Button("Browse…") {
                        actions.browse { masterKeyFile = $0.path }
                    }
                }
            }
            .formStyle(.grouped)
            .frame(height: 330)

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                Button("Import Folder…") {
                    actions.browse(files: false, directories: true, prompt: "Import") { url in
                        do {
                            try model.importConfigFolder(url)
                            actions.close()
                        } catch {
                            errorMessage = error.localizedDescription
                        }
                    }
                }
                Spacer()
                Button("Cancel") {
                    actions.close()
                }
                .keyboardShortcut(.cancelAction)
                Button("Save & Start") {
                    do {
                        try model.saveConfigAndApply(
                            bucketURL: bucketURL,
                            endpointURL: endpointURL,
                            region: region,
                            accessKeyID: accessKeyID,
                            secretAccessKey: secretAccessKey,
                            kmsURL: kmsURL,
                            masterKeyFile: masterKeyFile
                        )
                        actions.close()
                    } catch {
                        errorMessage = error.localizedDescription
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(bucketURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(16)
        .frame(width: 520)
    }
}

struct CreateXfsCellView: View {
    let model: CladeFSModel
    let actions: WindowActions

    private static let presetSizesGiB: [Int] = [1, 4, 10, 32]
    @State private var selectedPresetGiB: Int = 4
    @State private var customSizeText: String = ""
    @State private var mountImmediately: Bool = true
    @State private var isCreating: Bool = false
    @State private var errorMessage: String?

    private var resolvedBytes: UInt64? {
        let custom = customSizeText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !custom.isEmpty {
            guard let gib = Double(custom), gib.isFinite, gib >= 0.3, gib <= 64 else {
                return nil
            }
            let mib = UInt64((gib * 1024.0).rounded())
            return min(max(mib, 300), 64 * 1024) * 1024 * 1024
        }
        return UInt64(selectedPresetGiB) * 1024 * 1024 * 1024
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Allocates a persistent sparse disk cell in your CladeFS bucket and formats it with XFS v5.")
                .font(.caption)
                .foregroundStyle(.secondary)

            Form {
                Picker("Size", selection: $selectedPresetGiB) {
                    ForEach(Self.presetSizesGiB, id: \.self) { gib in
                        Text("\(gib) GiB").tag(gib)
                    }
                }
                .pickerStyle(.segmented)
                .disabled(!customSizeText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isCreating)

                TextField("Custom size (GiB)", text: $customSizeText, prompt: Text("0.3–64"))
                    .disabled(isCreating)

                Toggle("Mount immediately in Finder", isOn: $mountImmediately)
                    .disabled(isCreating)
            }
            .formStyle(.grouped)
            .frame(height: 165)

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                if isCreating {
                    ProgressView()
                    Text("Formatting & growing XFS…")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Cancel") {
                    actions.close()
                }
                .keyboardShortcut(.cancelAction)
                .disabled(isCreating)

                Button(mountImmediately ? "Create & Mount" : "Create") {
                    guard let bytes = resolvedBytes else {
                        errorMessage = "Enter a valid size between 0.3 and 64 GiB."
                        return
                    }
                    errorMessage = nil
                    isCreating = true
                    Task {
                        do {
                            _ = try await model.createXfsCell(
                                capacityBytes: bytes,
                                mountImmediately: mountImmediately
                            )
                            isCreating = false
                            actions.close()
                        } catch {
                            isCreating = false
                            errorMessage = error.localizedDescription
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(isCreating || resolvedBytes == nil)
            }
        }
        .padding(16)
        .frame(width: 490)
    }
}

/// Each form targets its own window even if another form becomes key during an async operation.
@MainActor
final class WindowActions {
    weak var window: NSWindow?

    func close() { window?.close() }

    func browse(files: Bool = true, directories: Bool = false, prompt: String = "Select",
                selected: @escaping (URL) -> Void) {
        guard let window else { return }
        let panel = NSOpenPanel()
        panel.canChooseFiles = files
        panel.canChooseDirectories = directories
        panel.prompt = prompt
        panel.beginSheetModal(for: window) { response in
            if response == .OK, let url = panel.url { selected(url) }
        }
    }
}

struct MountTargetView: View {
    let model: CladeFSModel
    let actions: WindowActions
    let cells: Bool
    @State private var target: String
    @State private var readOnly = false
    @State private var mounting = false
    @State private var errorMessage: String?

    init(model: CladeFSModel, actions: WindowActions, cells: Bool) {
        self.cells = cells
        self.model = model
        self.actions = actions
        _target = State(initialValue: cells ? model.lastCellURL : "")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Form {
                HStack {
                    TextField(cells ? "Path or URL" : "Disk image", text: $target,
                              prompt: Text(cells ? "disk.img or cladefs://…" : "/path/to/disk.img"))
                    Button("Browse…") {
                        actions.browse(directories: cells) { target = $0.path }
                    }
                }
                Toggle("Read-only", isOn: $readOnly)
            }
            .formStyle(.grouped)
            .frame(height: 120)
            .disabled(mounting)
            Text("NTFS images use a Linux driver downloaded on first use.")
                .foregroundStyle(.secondary)
            if let errorMessage {
                Text(errorMessage).foregroundStyle(.red).textSelection(.enabled)
            }
            HStack {
                if mounting { ProgressView("Mounting…") }
                Spacer()
                Button("Cancel", action: actions.close)
                    .keyboardShortcut(.cancelAction)
                    .disabled(mounting)
                Button("Mount") {
                    mounting = true
                    errorMessage = nil
                    Task {
                        defer { mounting = false }
                        do {
                            try await model.mountTarget(target, readOnly: readOnly)
                            actions.close()
                        } catch {
                            errorMessage = error.localizedDescription
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(mounting || target.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 490)
    }
}
