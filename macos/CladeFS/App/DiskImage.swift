// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import AppKit
import SwiftUI

/// A new XFS disk image: the embedded XFS seed grown in the fused guest to the image's size
/// (`cladefs_fskit_make_xfs`), never `mkfs`. CladeFS makes and mounts XFS only.
enum XfsImage {
    /// The seed's size (`XFS_SEED_MIN_BYTES`).
    static let minimumMiB: UInt64 = 300
    /// The largest XFS the seed grows to (`XFS_SEED_MAX_BYTES`, 64 GiB).
    static let maximumMiB: UInt64 = 64 * 1024

    static func create(at destination: URL, sizeMiB: UInt64) throws {
        guard (minimumMiB...maximumMiB).contains(sizeMiB) else {
            throw SetupError("Choose a size between \(minimumMiB) MiB and \(maximumMiB / 1024) GiB.")
        }
        let fm = FileManager.default
        guard !fm.fileExists(atPath: destination.path) else {
            throw SetupError("An item with this name already exists. Choose a new name.")
        }
        // Make the XFS only on a fresh sparse file. Publishing with RENAME_EXCL protects a file
        // that appeared while the guest was growing it, even after the Save sheet closed.
        let work = destination.deletingLastPathComponent().appendingPathComponent(".mkxfs-\(UUID())")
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

        // Returns once the grown XFS is unmounted and flushed to the temporary image.
        let kernel = try locateBundledFusedGuest()
        var error = [CChar](repeating: 0, count: 4096)
        let rc = image.path.withCString { i in
            kernel.withCString { k in cladefs_fskit_make_xfs(i, k, &error, error.count) }
        }
        guard rc == 0 else { throw SetupError("Couldn’t make the XFS image. \(String(cString: error))") }
        guard renamex_np(image.path, destination.path, UInt32(RENAME_EXCL)) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [NSFilePathErrorKey: destination.path])
        }
    }
}

struct NewDiskImageView: View {
    let model: CladeFSModel
    let actions: WindowActions
    @State private var amount = "4"
    @State private var unit: UInt64 = 1024
    @State private var mount = true
    @State private var busy = false
    @State private var errorMessage: String?
    @State private var saved: URL?

    private var sizeMiB: UInt64? {
        guard let size = UInt64(amount), size <= XfsImage.maximumMiB / unit,
              size * unit >= XfsImage.minimumMiB else { return nil }
        return size * unit
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Form {
                LabeledContent("Format", value: "XFS")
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
            Text(sizeMiB == nil ? "Enter a whole number between \(XfsImage.minimumMiB) MiB and \(XfsImage.maximumMiB / 1024) GiB." : "Grows CladeFS’s built-in XFS to the size you choose.")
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
            window.standardWindowButton(.closeButton)?.isEnabled = false
            Task {
                defer {
                    window.standardWindowButton(.closeButton)?.isEnabled = true
                    busy = false
                }
                do {
                    try await Task.detached(priority: .userInitiated) {
                        try XfsImage.create(at: url, sizeMiB: sizeMiB)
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
