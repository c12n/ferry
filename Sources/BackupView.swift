import SwiftUI
import UniformTypeIdentifiers

extension UTType {
    /// A Ferry backup file, encrypted or plain. Declared in the app's Info.plist as
    /// an exported type (see project.yml).
    static let ferryBackup = UTType(exportedAs: "com.c12n.tether.backup")
}

/// A document wrapper for the exporter: the backup's bytes, nothing more.
struct BackupDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.ferryBackup, .json, .data] }
    var data: Data

    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

/// Backup and restore. The full backup holds the server key and the devices' keys,
/// so the export the screen offers first is encrypted with a password the person
/// chooses (see Backup.swift: PBKDF2 and AES-GCM; Ferry never sees a copy anywhere
/// else). A plain export holds settings and device names only, and restoring it
/// restores only settings. Restoring a full backup replaces the setup wholesale:
/// there is no merge, because two setups can't share one server key's devices.
struct BackupView: View {
    @ObservedObject var model: Model
    @State private var password = ""
    @State private var passwordAgain = ""
    @State private var exportDocument: BackupDocument?
    @State private var exportEncrypted = true
    @State private var showExporter = false
    @State private var showImporter = false
    @State private var restoreFile: RestoreFile?
    @State private var message: String?

    var body: some View {
        List {
            Section {
                SecureField("Backup password", text: $password)
                    .textContentType(.newPassword)
                    .accessibilityIdentifier("backup.password")
                SecureField("Password again", text: $passwordAgain)
                    .textContentType(.newPassword)
                Button("Export encrypted backup") { prepareExport(encrypted: true) }
                    // Exact bytes, not canonical equality: a precomposed and a
                    // combining-accent spelling look the same and derive
                    // different keys.
                    .disabled(password.count < 8 || !password.utf8.elementsEqual(passwordAgain.utf8)
                              || !model.canExportKeys)
                    .accessibilityIdentifier("backup.exportEncrypted")
                Button("Export settings only, no keys") { prepareExport(encrypted: false) }
                    .accessibilityIdentifier("backup.exportPlain")
            } header: {
                Text("Export")
            } footer: {
                Text(model.canExportKeys
                     ? "The encrypted backup holds everything: the server key, your devices and their keys, settings and the denied list. It is protected with your password (at least 8 characters). There is no way back in without it. The settings-only export holds settings only and is not encrypted."
                     : "Ferry can't read its saved keys yet, so a backup with keys can't be made. Unlock this iPhone once, then come back. The settings-only export still works.")
            }

            Section {
                Button("Restore from a backup file") { showImporter = true }
                    .accessibilityIdentifier("backup.import")
            } header: {
                Text("Restore")
            } footer: {
                Text("Restoring replaces the current setup and settings. Before anything is applied, Ferry shows what changes and which devices stop connecting. You can also open a backup from Files, Mail or AirDrop and it lands here.")
            }
        }
        .navigationTitle("Backup and restore")
        .navigationBarTitleDisplayMode(.inline)
        .fileExporter(isPresented: $showExporter, document: exportDocument,
                      contentType: .ferryBackup,
                      defaultFilename: exportEncrypted ? "Ferry-backup.ferrybackup" : "Ferry-settings.ferrybackup") { result in
            // A failed export used to say nothing, leaving the person believing
            // they had a backup. Cancelling is not a failure.
            if case .failure(let error) = result, (error as? CocoaError)?.code != .userCancelled {
                message = "The backup couldn't be saved: \(error.localizedDescription)"
            }
            exportDocument = nil
        }
        .fileImporter(isPresented: $showImporter, allowedContentTypes: [.ferryBackup, .json, .data]) { result in
            switch result {
            case .success(let url):
                // The read can wait for a file provider, so it runs off the main actor.
                // A new selection replaces the old file outright, so an earlier
                // encrypted file can't stay armed behind a newer plain one.
                restoreFile = nil
                Task { @MainActor in
                    restoreFile = await Task.detached { RestoreFile.read(url) }.value
                }
            case .failure(let error):
                if (error as? CocoaError)?.code != .userCancelled {
                    message = "That file couldn't be opened: \(error.localizedDescription)"
                }
            }
        }
        .sheet(item: $restoreFile) { file in
            RestoreSheet(model: model, file: file)
        }
        .alert("Backup", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {
            Button("OK", role: .cancel) { message = nil }
        } message: {
            Text(message ?? "")
        }
    }

    private func prepareExport(encrypted: Bool) {
        // Key derivation is deliberately slow; it runs off the main actor so
        // sampling and enforcement don't stall behind it.
        let backup = model.makeBackup(includesKeys: encrypted)
        let password = password
        Task { @MainActor in
            do {
                let data = try await Task.detached {
                    let json = try JSONEncoder().encode(backup)
                    return encrypted ? try BackupCrypto.seal(json, password: password) : json
                }.value
                exportDocument = BackupDocument(data: data)
                exportEncrypted = encrypted
                showExporter = true
                self.password = ""
                passwordAgain = ""
            } catch {
                message = (error as? BackupError)?.description ?? error.localizedDescription
            }
        }
    }
}

/// One backup, from the picker or opened from another app, before it is
/// restored: its password if it's encrypted, then what restoring it changes and
/// which devices stop connecting. Nothing is applied until Restore is confirmed,
/// and cancelling leaves everything untouched. The confirmation names the
/// cut-off devices it was shown; if they changed since, it asks again instead
/// of restoring over a warning nobody saw.
struct RestoreSheet: View {
    @ObservedObject var model: Model
    let file: RestoreFile
    @Environment(\.dismiss) private var dismiss

    @State private var password = ""
    /// The decrypted, validated backup. Nil while it's still locked or unread.
    @State private var backup: FerryBackup?
    /// How the file arrived: only the encrypted envelope may replace keys.
    @State private var wasEncrypted = false
    @State private var unlocking = false
    @State private var problem: String?
    @State private var confirming = false
    /// The cut-off devices the confirmation was shown for.
    @State private var warned: [FerryBackup.CutOff] = []

    var body: some View {
        NavigationStack {
            List {
                if let backup {
                    preview(backup)
                } else if let problem {
                    Section {
                        Label(problem, systemImage: "exclamationmark.triangle")
                            .accessibilityIdentifier("restore.problem")
                    }
                } else {
                    Section {
                        SecureField("Backup password", text: $password)
                            .textContentType(.password)
                            .accessibilityIdentifier("restore.password")
                        Button(unlocking ? "Unlocking…" : "Unlock backup") { unlock() }
                            .disabled(password.isEmpty || unlocking)
                            .accessibilityIdentifier("restore.unlock")
                    } header: {
                        Text("This backup is encrypted")
                    } footer: {
                        Text(file.name)
                    }
                }
            }
            .navigationTitle("Restore backup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .accessibilityIdentifier("restore.cancel")
                }
            }
            .onAppear { open() }
            .onDisappear { password = "" }
        }
    }

    @ViewBuilder
    private func preview(_ backup: FerryBackup) -> some View {
        let cutOff = model.cutOff(by: backup)
        let dropped = model.droppedDevices(in: backup)
        let changes = model.settingsChanges(in: backup)
        let settingsOnly = backup.serverPrivateKey == nil

        Section {
            LabeledContent("Made", value: Format.dateTime(backup.createdAt))
            LabeledContent("By", value: "Ferry \(backup.appVersion)")
            LabeledContent("File", value: file.name)
        } header: {
            Text("This backup")
        }

        if settingsOnly {
            Section {
            } footer: {
                Text("This backup has no keys, so only its settings are restored. Your devices and keys stay as they are.")
            }
        } else {
            Section {
                if backup.peers.isEmpty {
                    Text("No devices").foregroundStyle(.secondary)
                }
                ForEach(backup.peers, id: \.publicKey) { entry in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(entry.name)
                        Text(deviceNote(entry))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                }
            } header: {
                Text("Devices in the backup")
            }
        }

        Section {
            if changes.isEmpty {
                Text("No settings change").foregroundStyle(.secondary)
            }
            ForEach(changes.filter { !$0.notice }, id: \.title) { changeRow($0) }
            if changes.contains(where: \.notice) {
                Text("Notify me when").font(.headline)
                ForEach(changes.filter(\.notice), id: \.title) { changeRow($0) }
            }
        } header: {
            Text("Settings that change")
        }

        if !cutOff.isEmpty {
            Section {
                ForEach(cutOff, id: \.publicKey) { device in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(device.name)
                        Text(device.reason.text)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("restore.cutOff")
                }
            } header: {
                Text("Stops connecting")
            }
        }

        if !dropped.isEmpty {
            Section {
                ForEach(dropped, id: \.self) { Text($0) }
            } header: {
                Text("Not brought back")
            } footer: {
                Text("Denied, or a guest pass that has ended. A restore doesn't bring these back.")
            }
        }

        if let problem {
            Section {
                Label(problem, systemImage: "exclamationmark.triangle")
                    .accessibilityIdentifier("restore.problem")
            }
        }

        Section {
            Button("Restore", role: .destructive) {
                warned = cutOff
                confirming = true
            }
            .accessibilityIdentifier("restore.apply")
        }
        .confirmationDialog("Restore this backup?", isPresented: $confirming, titleVisibility: .visible) {
            Button("Restore", role: .destructive) { apply(backup) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(FerryBackup.confirmation(cutOff: warned, settingsOnly: settingsOnly))
        }
    }

    private func changeRow(_ change: FerryBackup.SettingsChange) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(change.title)
            Text(change.shown)
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(change.spoken)
        .accessibilityIdentifier("restore.change")
    }

    /// A backup device's address and what comes with it, under its name.
    private func deviceNote(_ entry: FerryBackup.PeerEntry) -> String {
        var notes = [entry.address]
        if entry.approval == WireGuardSetup.Approval.pending.rawValue { notes.append("Waiting for approval") }
        if let pausedUntil = entry.pausedUntil {
            notes.append(pausedUntil == .distantFuture ? "Paused" : "Paused until \(Format.dateTime(pausedUntil))")
        }
        if let cap = entry.capBytes { notes.append("Data cap \(Format.bytes(cap)) a day") }
        if entry.guestConsumed { notes.append("Guest pass") }
        if let expiresAt = entry.expiresAt { notes.append("Ends \(Format.dateTime(expiresAt))") }
        return notes.joined(separator: " · ")
    }

    /// Read the file: an encrypted one waits for its password, a plain one goes
    /// straight to the preview. Either way it's validated before anything shows.
    private func open() {
        guard backup == nil, problem == nil else { return }
        switch file.contents {
        case .failure(let error):
            problem = error.description
        case .success(let data):
            wasEncrypted = BackupCrypto.isEncrypted(data)
            if !wasEncrypted { decode(data, encrypted: false) }
        }
    }

    private func unlock() {
        guard case .success(let data) = file.contents, !unlocking else { return }
        unlocking = true
        let password = password
        // Derivation and validation off the main actor: a slow unlock used
        // to freeze sampling and the stop paths behind it.
        Task { @MainActor in
            do {
                let decoded = try await Task.detached {
                    try JSONDecoder().decode(FerryBackup.self,
                                             from: BackupCrypto.open(data, password: password))
                        .validated(encrypted: true)
                }.value
                backup = decoded
                problem = nil
                self.password = ""
            } catch let error as BackupError {
                problem = error.description
            } catch {
                problem = "That file isn't a Ferry backup."
            }
            unlocking = false
        }
    }

    private func decode(_ json: Data, encrypted: Bool) {
        Task { @MainActor in
            do {
                backup = try await Task.detached {
                    try JSONDecoder().decode(FerryBackup.self, from: json).validated(encrypted: encrypted)
                }.value
                problem = nil
            } catch let error as BackupError {
                problem = error.description
            } catch {
                problem = "That file isn't a Ferry backup."
            }
        }
    }

    private func apply(_ backup: FerryBackup) {
        // The devices may have changed under the sheet (a new pairing, a removal).
        // If the warning would name different devices now, show the preview again
        // rather than restore over a warning nobody saw.
        guard model.cutOff(by: backup) == warned else {
            problem = "Your devices changed while this was open. Check the preview again, then restore."
            return
        }
        do {
            try model.restoreBackup(backup, encrypted: wasEncrypted)
            AccessibilityNotification.Announcement("Backup restored").post()
            dismiss()
        } catch {
            problem = (error as? BackupError)?.description ?? error.localizedDescription
        }
    }
}
