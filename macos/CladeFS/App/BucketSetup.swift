// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import CryptoKit
import Foundation
import SwiftUI

struct SetupError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

enum StorageProvider: String, CaseIterable, Codable {
    case google = "Google Cloud Storage"
    case aws = "Amazon S3"
    case cloudflare = "Cloudflare R2"

    var tool: String {
        switch self {
        case .google: "gcloud"
        case .aws: "aws"
        case .cloudflare: "cf"
        }
    }
}

/// Launch tools directly, outside any project directory. Provider output can include credentials,
/// so only the operation name and exit status are suitable for diagnostics.
struct SetupCommand {
    let executable: URL
    var environment: [String: String]

    init(executable: URL, environment: [String: String]) {
        self.executable = executable
        self.environment = environment
    }

    init(_ name: String, environment: [String: String] = ProcessInfo.processInfo.environment) throws {
        var env = environment
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let paths = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin",
                     "\(home)/google-cloud-sdk/bin", "\(home)/.local/bin", "\(home)/Library/pnpm"]
        env["PATH"] = paths.joined(separator: ":")
        env["AWS_PAGER"] = ""
        env["AWS_CLI_AUTO_PROMPT"] = "off"
        env["CI"] = "true"
        // The SDK virtualenv can load an incompatible ssl module after a Homebrew upgrade.
        let python = "/opt/homebrew/bin/python3.14"
        if name == "gcloud", env["CLOUDSDK_PYTHON"] == nil, FileManager.default.isExecutableFile(atPath: python) {
            env["CLOUDSDK_PYTHON"] = python
        }
        self.environment = env
        if name == "cladefs-setup" {
            guard let url = Bundle.main.url(forAuxiliaryExecutable: name) else {
                throw SetupError("The object store setup helper is missing. Reinstall the app.")
            }
            executable = url
        } else {
            guard let path = paths.map({ "\($0)/\(name)" }).first(where: FileManager.default.isExecutableFile) else {
                throw SetupError("Install \(name) and sign in before creating a bucket.")
            }
            executable = URL(fileURLWithPath: path)
        }
    }

    @discardableResult
    func run(_ args: [String], _ failure: String) throws -> Data {
        let process = Process()
        process.executableURL = executable
        process.arguments = args
        process.environment = environment
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        process.standardInput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        let output = Pipe()
        process.standardOutput = output
        try process.run()
        let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 180, execute: timeout)
        defer { timeout.cancel() }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw SetupError("\(failure) (\(executable.lastPathComponent) exited with \(process.terminationStatus))")
        }
        return data
    }

    func json<T: Decodable>(_ args: [String], _ failure: String) throws -> T {
        let data = try run(args, failure)
        do { return try JSONDecoder().decode(T.self, from: data) }
        catch { throw SetupError("\(failure) Unexpected output from \(executable.lastPathComponent).") }
    }
}

struct BucketSetup {
    let directory: URL
    let sockets: URL

    var command: (String) throws -> SetupCommand = { try SetupCommand($0) }

    private var staging: URL { directory.appendingPathComponent(".bucket-setup", isDirectory: true) }
    private var pending: URL { staging.appendingPathComponent("bucket.json") }
    private var stagedConfig: URL { staging.appendingPathComponent("cladefsd.toml") }
    private let fm = FileManager.default

    struct Bucket: Codable {
        let provider: StorageProvider
        let name: String
        let account: String
        let region: String

        var url: String { (provider == .google ? "gs://" : "s3://") + name }
    }

    struct Credentials {
        var endpoint = ""
        var accessKey = ""
        var secret = ""
        var googlePath = ""
    }

    static func hasBucket(in directory: URL) throws -> Bool {
        let data = try SetupCommand("cladefs-setup").run(["probe", directory.path],
            "Couldn’t read the object store configuration. Check the configuration file and its permissions.")
        switch String(decoding: data, as: UTF8.self) {
        case "configured\n": return true
        case "local\n": return false
        default: throw SetupError("Unknown configuration status.")
        }
    }

    func unfinished() throws -> Bucket? {
        guard fm.fileExists(atPath: pending.path) else { return nil }
        return try JSONDecoder().decode(Bucket.self, from: Data(contentsOf: pending))
    }

    func prepare(_ provider: StorageProvider) throws -> URL {
        let helper = try command("cladefs-setup")
        try checkDestination()
        return try prepareNewBucket(provider, helper: helper)
    }

    func checkDestination() throws {
        let config = directory.appendingPathComponent("cladefsd.toml")
        if fm.fileExists(atPath: config.path), try Self.hasBucket(in: directory) {
            throw SetupError("An object store is already configured. Reopen the app to use it.")
        }
    }

    private func prepareNewBucket(_ provider: StorageProvider, helper: SetupCommand) throws -> URL {
        let previous = try unfinished()
        guard previous == nil || previous?.provider == provider else {
            throw SetupError("Finish setting up the existing bucket first.")
        }
        try fm.createDirectory(at: staging, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        if previous == nil, !(try fm.contentsOfDirectory(atPath: staging.path)).isEmpty {
            throw SetupError("The setup folder is not empty. Check its contents before creating a bucket.")
        }
        if previous == nil || !fm.fileExists(atPath: stagedConfig.path) {
            let tool = try command(provider.tool)
            let name = previous?.name ?? "cladefs-" + UUID().uuidString.lowercased()
            let (bucket, credentials) = try provision(provider, name: name, previous: previous, tool: tool)
            try stage(bucket, credentials)
        }
        guard let bucket = try unfinished() else { throw SetupError("Missing setup record.") }
        try helper.run(["format", staging.path],
                       "Couldn’t format \(bucket.name). Check object access and retry with the same bucket.")
        return staging
    }

    private func create(_ bucket: Bucket, with tool: SetupCommand, args: [String]) throws {
        try tool.run(args, "Couldn’t create \(bucket.name). Check the active account, permissions and billing.")
        // A format retry must use the same bucket and key. Never delete a partially formatted store.
        try JSONEncoder().encode(bucket).write(to: pending, options: .withoutOverwriting)
    }

    private func provision(_ provider: StorageProvider, name: String, previous: Bucket?,
                           tool: SetupCommand) throws -> (Bucket, Credentials) {
        switch provider {
        case .google:
            let adc = tool.environment["GOOGLE_APPLICATION_CREDENTIALS"] ??
                fm.homeDirectoryForCurrentUser.appendingPathComponent(".config/gcloud/application_default_credentials.json").path
            guard fm.isReadableFile(atPath: adc), !adc.contains(where: \.isNewline) else {
                throw SetupError("Run gcloud auth application-default login, then try again.")
            }
            let project = try tool.run(["config", "get-value", "project"], "Select a gcloud project.")
            let id = String(decoding: project, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !id.isEmpty, id != "(unset)" else { throw SetupError("Set the active gcloud project first.") }
            let bucket = previous ?? Bucket(provider: provider, name: name, account: id, region: "US")
            if previous == nil {
                try create(bucket, with: tool, args: ["storage", "buckets", "create", bucket.url,
                    "--project=\(id)", "--location=\(bucket.region)", "--uniform-bucket-level-access",
                    "--public-access-prevention", "--quiet"])
            }
            return (bucket, Credentials(googlePath: adc))
        case .aws:
            struct Keys: Decodable {
                let AccessKeyId: String
                let SecretAccessKey: String
                let SessionToken: String?
            }
            let keys: Keys = try tool.json(["configure", "export-credentials", "--format", "process"],
                                           "Configure a default AWS CLI profile.")
            guard keys.SessionToken == nil, !keys.AccessKeyId.isEmpty, !keys.SecretAccessKey.isEmpty else {
                throw SetupError("This AWS profile uses temporary credentials. Choose a persistent profile for the service.")
            }
            let region: String
            if let previous { region = previous.region }
            else if let value = tool.environment["AWS_REGION"] ?? tool.environment["AWS_DEFAULT_REGION"] {
                region = value
            } else {
                let result = try tool.run(["configure", "get", "region"], "Set the AWS CLI region first.")
                region = String(decoding: result, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            let bucket = Bucket(provider: provider, name: name, account: "", region: region)
            if previous == nil {
                var args = ["s3api", "create-bucket", "--bucket", name, "--region", region]
                if region != "us-east-1" {
                    args += ["--create-bucket-configuration", "LocationConstraint=\(region)"]
                }
                try create(bucket, with: tool, args: args)
            }
            return (bucket, Credentials(accessKey: keys.AccessKeyId, secret: keys.SecretAccessKey))
        case .cloudflare:
            return try provisionR2(name, previous: previous, tool: tool)
        }
    }

    private func provisionR2(_ name: String, previous: Bucket?, tool: SetupCommand) throws -> (Bucket, Credentials) {
        struct Record: Decodable { let id: String; let name: String }
        struct Token: Decodable { let id: String; let value: String }
        var cf = tool
        let account: String
        if let id = previous?.account ?? cf.environment["CLOUDFLARE_ACCOUNT_ID"] {
            account = id
        } else {
            let accounts: [Record] = try cf.json(["accounts", "list", "--per-page", "2"], "Sign in with cf auth login.")
            guard accounts.count == 1, let first = accounts.first else {
                throw SetupError("Select one Cloudflare account with CLOUDFLARE_ACCOUNT_ID.")
            }
            account = first.id
        }
        guard account.count == 32, account.allSatisfy(\.isHexDigit) else {
            throw SetupError("Invalid Cloudflare account ID.")
        }
        cf.environment["CLOUDFLARE_ACCOUNT_ID"] = account
        let permission = "Workers R2 Storage Bucket Item Write"
        let groups: [Record] = try cf.json(["accounts", "tokens", "permission-groups", "list", "--name", permission],
                                           "Allow account token management in Cloudflare.")
        guard let group = groups.first(where: { $0.name == permission }) else {
            throw SetupError("Cloudflare did not offer bucket-scoped read and write access.")
        }
        let bucket = Bucket(provider: .cloudflare, name: name, account: account, region: "auto")
        if previous == nil {
            try create(bucket, with: cf, args: ["r2", "buckets", "create", "--name", name])
        }
        let policy: [String: Any] = [
            "effect": "allow", "permission_groups": [["id": group.id]],
            "resources": ["com.cloudflare.edge.r2.bucket.\(account)_default_\(name)": "*"]
        ]
        let policies = try JSONSerialization.data(withJSONObject: [policy])
        let token: Token = try cf.json(["accounts", "tokens", "create", "--name", name,
                                         "--policies", String(decoding: policies, as: UTF8.self)],
                                        "Couldn’t authorize access to \(name). Check account token permissions.")
        let secret = SHA256.hash(data: Data(token.value.utf8)).map { String(format: "%02x", $0) }.joined()
        return (bucket, Credentials(endpoint: "https://\(account).r2.cloudflarestorage.com",
                                    accessKey: token.id, secret: secret))
    }

    private func stage(_ bucket: Bucket, _ credentials: Credentials) throws {
        let key = staging.appendingPathComponent("master-\(bucket.name)")
        if !fm.fileExists(atPath: key.path) {
            let bytes = Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
            try bytes.write(to: key, options: .withoutOverwriting)
            try fm.setAttributes([.posixPermissions: 0o400], ofItemAtPath: key.path)
        }
        if !credentials.googlePath.isEmpty {
            let secrets = staging.appendingPathComponent("secrets")
            try fm.createDirectory(at: secrets, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let env = secrets.appendingPathComponent("cladefsd.env")
            try Data("GOOGLE_APPLICATION_CREDENTIALS=\(credentials.googlePath)\n".utf8).write(to: env)
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: env.path)
        }
        try CladeFSModel.writeConfig(in: staging, sockets: sockets, bucketURL: bucket.url,
            endpointURL: credentials.endpoint, region: bucket.provider == .google ? "" : bucket.region,
            accessKeyID: credentials.accessKey,
            secretAccessKey: credentials.secret, kmsURL: "", masterKeyFile: key.path)
    }
}

struct StorageSettingsView: View {
    @ObservedObject var model: CladeFSModel
    let actions: WindowActions
    @State private var pending: BucketSetup.Bucket?
    @State private var error: String?

    private var setup: BucketSetup { BucketSetup(directory: model.configDirURL, sockets: model.socketDirURL) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Object Storage").font(.headline)
            Text("Local disk images work without an account. To create persistent disks in the cloud, choose a provider below.")
            if model.serviceState.hasStore {
                Button("Manage Object Store…") {
                    actions.close()
                    model.openStoreWindow()
                }
            } else if case .invalid(let message) = model.serviceState {
                Text(message).foregroundStyle(.red)
            } else if model.serviceState == .checking {
                ProgressView("Checking storage…")
            } else if let provider = model.provisioning {
                ProgressView("Setting up \(provider.rawValue)…")
            } else if let pending {
                Text("Finish setting up \(pending.name) on \(pending.provider.rawValue).").textSelection(.enabled)
                Button("Resume Setup") { provision(pending.provider) }
            } else {
                Text("One click creates a private bucket in your active CLI account. Storage charges may apply.")
                    .foregroundStyle(.secondary)
                ForEach(StorageProvider.allCases, id: \.self) { provider in
                    Button { provision(provider) } label: {
                        HStack {
                            Text("Create with \(provider.rawValue)")
                            Spacer()
                            Text(provider.tool).foregroundStyle(.secondary)
                        }.padding(5)
                    }
                }
                Text("Google uses the US multi-region, S3 uses your CLI region, and R2 uses automatic placement. S3 saves the active profile’s persistent keys locally. R2 creates a bucket-specific token.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if let message = error ?? model.setupFailure {
                Text(message).foregroundStyle(.red).textSelection(.enabled)
            }
            Divider()
            HStack {
                Button("Connect Existing Bucket…") {
                    actions.close()
                    model.openStoreWindow()
                }.disabled(model.provisioning != nil || model.serviceState == .checking)
                Spacer()
                Button("Done", action: actions.close).keyboardShortcut(.cancelAction)
            }
        }
        .padding(22)
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)
        .onAppear { readPending() }
        .onChange(of: model.provisioning) { _, _ in readPending() }
        .onChange(of: model.serviceState) { _, state in if state.hasStore { actions.close() } }
    }

    private func readPending() {
        do { pending = try setup.unfinished() }
        catch { self.error = error.localizedDescription }
    }

    private func provision(_ provider: StorageProvider) {
        guard model.provisioning == nil, model.serviceState == .notConfigured else { return }
        model.provisioning = provider
        model.setupFailure = nil
        let setup = self.setup
        Task {
            defer { model.provisioning = nil }
            do {
                let staged = try await Task.detached { try setup.prepare(provider) }.value
                try await Task.detached { try setup.checkDestination() }.value
                try model.importConfigFolder(staged)
                actions.close()
                do {
                    try FileManager.default.removeItem(at: staged)
                } catch {
                    NSAlert(error: error).runModal()
                }
                let alert = NSAlert()
                alert.messageText = "Back up your encryption key"
                alert.informativeText = "Save a secure backup of ~/.cladefs/secrets. Without the master key you can’t recover your cloud disks."
                alert.addButton(withTitle: "Show in Finder")
                alert.addButton(withTitle: "Done")
                if alert.runModal() == .alertFirstButtonReturn {
                    NSWorkspace.shared.open(model.configDirURL.appendingPathComponent("secrets"))
                }
            } catch {
                model.setupFailure = error.localizedDescription
            }
        }
    }
}
