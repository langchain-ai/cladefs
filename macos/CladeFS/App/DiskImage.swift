// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import AppKit
import SwiftUI

enum DiskImageFormat: String, CaseIterable {
    case ext4
    case xfs = "XFS"
    case fat32 = "FAT32"
    case exfat = "exFAT"
    case ntfs = "NTFS"

    var minimumMiB: UInt64 {
        switch self {
        case .ext4, .fat32, .exfat, .ntfs: 64
        case .xfs: 300
        }
    }

    var requirements: String {
        if self == .fat32 { return "Uses the macOS FAT32 formatter." }
        return "Downloads verified Linux tools on first use, then works offline."
    }

    func create(at destination: URL, sizeMiB: UInt64, cache: URL? = nil) throws {
        guard (minimumMiB...1_048_576).contains(sizeMiB) else {
            throw SetupError("Choose a size between \(minimumMiB) MiB and 1 TiB.")
        }
        let fm = FileManager.default
        guard !fm.fileExists(atPath: destination.path) else {
            throw SetupError("An item with this name already exists. Choose a new name.")
        }
        // Format only a fresh sparse file. Publishing with RENAME_EXCL protects a file that
        // appeared while the formatter was running, even after the Save sheet closed.
        let work = destination.deletingLastPathComponent().appendingPathComponent(".mkfs-\(UUID())")
        try fm.createDirectory(at: work, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer {
            do { try fm.removeItem(at: work) }
            catch { NSLog("Couldn’t remove temporary image directory: %@", error.localizedDescription) }
        }
        let image = work.appendingPathComponent("disk.img")
        try Data().write(to: image, options: .withoutOverwriting)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: image.path)
        let file = try FileHandle(forWritingTo: image)
        try file.truncate(atOffset: sizeMiB << 20)
        try file.close()

        switch self {
        case .fat32:
            let tool = SetupCommand(executable: URL(fileURLWithPath: "/sbin/newfs_msdos"),
                                    environment: ProcessInfo.processInfo.environment)
            try tool.run(["-F", "32", "-S", "512", "-s", String(sizeMiB * 2048),
                          "-o", "0", "-u", "63", "-h", "255", image.path], "Couldn’t format the FAT32 image.")
        case .ext4: try formatInGuest(image, .ext4, cache)
        case .xfs: try formatInGuest(image, .xfs, cache)
        case .exfat: try formatInGuest(image, .exfat, cache)
        case .ntfs: try formatInGuest(image, .ntfs, cache)
        }
        guard renamex_np(image.path, destination.path, UInt32(RENAME_EXCL)) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [NSFilePathErrorKey: destination.path])
        }
    }

    // The guest mounts the new filesystem after mkfs. Publish only after its
    // clean shutdown has committed all writes to the temporary image.
    private func formatInGuest(_ image: URL, _ tool: GuestTools.Tool, _ cache: URL?) throws {
        let paths = try locateBundledUnkernelArtifacts()
        try GuestTools(cache: cache).withTree(tool: tool, guest: paths.lisafsd) { tree in
            var error = [CChar](repeating: 0, count: 4096)
            let volume = paths.kernel.withCString { k in
                tree.withCString { g in
                    paths.cache.withCString { c in
                        var cfg = CladefsMountConfig(kernel_path: k, lisafsd_path: g, wasm_cache_path: c,
                                                    memory_mib: 256, read_only: false)
                        return cladefs_fskit_mount_target(image.path, &cfg, &error, error.count)
                    }
                }
            }
            guard let volume else { throw SetupError("Couldn’t format \(rawValue). \(String(cString: error))") }
            guard cladefs_fskit_unmount(volume) == 0 else {
                throw SetupError("Couldn’t finish writing the \(rawValue) image.")
            }
        }
    }
}

struct NewDiskImageView: View {
    let model: CladeFSModel
    let actions: WindowActions
    @State private var format: DiskImageFormat = .ext4
    @State private var amount = "4"
    @State private var unit: UInt64 = 1024
    @State private var mount = true
    @State private var busy = false
    @State private var errorMessage: String?
    @State private var saved: URL?

    private var sizeMiB: UInt64? {
        guard let size = UInt64(amount), size <= 1_048_576 / unit,
              size * unit >= format.minimumMiB else { return nil }
        return size * unit
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Form {
                Picker("Format", selection: $format) {
                    ForEach(DiskImageFormat.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                HStack {
                    TextField("Size", text: $amount)
                    Picker("Unit", selection: $unit) {
                        Text("MiB").tag(UInt64(1))
                        Text("GiB").tag(UInt64(1024))
                    }.labelsHidden().fixedSize()
                }
                Toggle("Mount in Finder after creating", isOn: $mount)
            }
            .formStyle(.grouped)
            .frame(height: 166)
            .disabled(busy || saved != nil)
            Text(sizeMiB == nil ? "Enter a whole number between \(format.minimumMiB) MiB and 1 TiB." : format.requirements)
                .foregroundStyle(.secondary)
            if let errorMessage { Text(errorMessage).foregroundStyle(.red).textSelection(.enabled) }
            HStack {
                if busy { ProgressView("Creating image…") }
                Spacer()
                if let saved {
                    Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([saved]) }
                    Button("Done", action: actions.close).keyboardShortcut(.defaultAction)
                } else {
                    Button("Cancel", action: actions.close).keyboardShortcut(.cancelAction).disabled(busy)
                    Button("Create…", action: chooseDestination)
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(busy || sizeMiB == nil)
                }
            }
        }
        .padding(20)
        .frame(width: 440)
        .fixedSize(horizontal: false, vertical: true)
    }

    private func chooseDestination() {
        guard let window = actions.window, let sizeMiB else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Untitled.img"
        panel.canCreateDirectories = true
        panel.prompt = "Create"
        panel.beginSheetModal(for: window) { response in
            guard response == .OK, let url = panel.url else { return }
            busy = true
            errorMessage = nil
            let selected = format
            window.standardWindowButton(.closeButton)?.isEnabled = false
            Task {
                defer {
                    window.standardWindowButton(.closeButton)?.isEnabled = true
                    busy = false
                }
                do {
                    try await Task.detached(priority: .userInitiated) {
                        try selected.create(at: url, sizeMiB: sizeMiB)
                    }.value
                    saved = url
                    if mount {
                        try await model.mountTarget(url.absoluteString, readOnly: false)
                    } else {
                        NSWorkspace.shared.activateFileViewerSelecting([url])
                    }
                    actions.close()
                } catch {
                    errorMessage = saved == nil ? error.localizedDescription :
                        "Saved \(url.lastPathComponent), but mounting failed. \(error.localizedDescription)"
                }
            }
        }
    }
}
