/*
 * HID-HOP - Vault backup, restore, and taking over a copy that came with the
 * phone (docs/vault-backup.md)
 */

import HIDHopVault
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Typing a code

/// A recovery code typed in. A secure field: iOS gives it the system
/// keyboard only, and it is not shown on screen or in recordings.
struct CodeField: View {
    let title: String
    @Binding var code: String

    var body: some View {
        HStack {
            SecureField(title, text: $code)
                .font(.system(.body, design: .monospaced))
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
            if !code.isEmpty {
                let valid = RecoveryCode.parse(code) != nil
                Image(systemName: valid ? "checkmark.circle.fill" : "circle.dashed")
                    .foregroundStyle(valid ? Color.green : Color.secondary)
                    .accessibilityLabel(valid ? "A complete code" : "Not a complete code yet")
            }
        }
        .privacySensitive()
    }
}

/// A screen where a code is typed is covered while the app is not in front,
/// so the app switcher's picture never holds it, and what was typed is
/// dropped when the app goes to the background.
struct HidesCodes: ViewModifier {
    @Environment(\.scenePhase) private var phase
    let clear: () -> Void

    func body(content: Content) -> some View {
        content
            .overlay {
                if phase != .active {
                    Rectangle().fill(Color(.systemBackground)).ignoresSafeArea()
                        .overlay(Image(systemName: "lock.fill").font(.largeTitle).foregroundStyle(.secondary))
                }
            }
            .onChange(of: phase) { _, now in if now == .background { clear() } }
    }
}

// MARK: - Making a backup

struct VaultBackupView: View {
    @EnvironmentObject var vault: VaultSession
    @State private var codes = [""]
    @State private var picking = false
    @State private var result: VaultSession.BackupResult?
    @State private var upload: VaultSession.UploadState?

    private var typed: [String] { codes.filter { !$0.isEmpty } }
    private var ready: Bool { !typed.isEmpty && typed.allSatisfy { RecoveryCode.parse($0) != nil } }

    var body: some View {
        Form {
            Section {
                let backups = vault.backupsOfThisVault
                if backups.contains(where: { vault.restorable($0) }) {
                    Label("A backup made on this phone opens with a code on the vault's list now.", systemImage: "checkmark.shield.fill")
                        .foregroundStyle(.green)
                } else {
                    Label(backups.isEmpty ? "No backup made on this phone yet." : "No backup made on this phone opens with a code on the vault's list now.",
                          systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                }
            } footer: {
                Text("A backup is one file with every login and attached file, encrypted. Only a recovery code typed when it is made opens it. Make one after importing, after changing codes, and every so often.")
            }

            Section {
                ForEach(codes.indices, id: \.self) { i in
                    CodeField(title: i == 0 ? "Recovery code" : "Another recovery code", code: $codes[i])
                }
                if codes.count < 3 {
                    Button { codes.append("") } label: { Label("Seal it with another code too", systemImage: "plus") }
                }
            } header: {
                Text("Codes that will open this backup")
            } footer: {
                Text("Type each code you keep, so that any of them can restore it. Codes are not stored, and a code not typed here will not open this backup.")
            }

            Section {
                Button { picking = true } label: {
                    Label("Choose a folder and make the backup", systemImage: "externaldrive.badge.plus")
                }
                .disabled(!ready)
            } footer: {
                Text("Pick a folder in iCloud Drive, or on a drive you keep somewhere else. A backup kept On My iPhone is lost with the phone.")
            }

            if let result {
                Section {
                    Label(result.text, systemImage: result.ok ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(result.ok ? Color.green : Color.red)
                    if result.ok, let upload {
                        Text(uploadText(upload)).font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }

            Section {
                if vault.backupsOfThisVault.isEmpty {
                    Text("None yet.").foregroundStyle(.secondary)
                }
                ForEach(vault.backupsOfThisVault, id: \.backupID) { record in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(record.madeAt.formatted(date: .abbreviated, time: .shortened))
                        Text("Sealed with \(record.codeNames.joined(separator: ", ")). Key number \(record.epoch).")
                            .font(.caption).foregroundStyle(.secondary)
                        if !vault.restorable(record) {
                            Text("No code on the vault's list now opens it.").font(.caption).foregroundStyle(.orange)
                        }
                    }
                }
            } header: {
                Text("Backups made on this phone")
            } footer: {
                Text("Whether each file is still where it was put, this app cannot see. A backup keeps opening with the codes that sealed it, even after they are removed from the list.")
            }
        }
        .navigationTitle("Back up the vault")
        .navigationBarTitleDisplayMode(.inline)
        .fileImporter(isPresented: $picking, allowedContentTypes: [.folder]) { picked in
            guard case .success(let folder) = picked else { return }
            let sealWith = typed
            vault.makeBackup(codes: sealWith, into: folder) { made in
                codes = [""]
                result = made
                upload = nil
                if made.ok, let file = made.file { watchUpload(file, in: folder) }
            }
        }
        .modifier(HidesCodes { codes = [""] })
        .onDisappear { codes = [""] }
    }

    private func watchUpload(_ file: URL, in folder: URL) {
        upload = vault.uploadState(of: file, in: folder)
        guard upload == .uploading else { return }
        Task { @MainActor in
            for _ in 0..<60 {
                try? await Task.sleep(for: .seconds(3))
                let now = vault.uploadState(of: file, in: folder)
                upload = now
                if now != .uploading { break }
            }
        }
    }

    private func uploadText(_ state: VaultSession.UploadState) -> String {
        switch state {
        case .uploaded: return "iCloud Drive reports that the file has been uploaded."
        case .uploading: return "iCloud Drive has not uploaded it yet. Keep the phone online; this changes when it has."
        case .notInICloud: return "This app cannot see whether that folder is kept off this phone. If it is On My iPhone, the backup is lost with the phone."
        }
    }
}

/// Shown at the top of the vault when a backup is due.
struct BackupPrompt: View {
    @EnvironmentObject var vault: VaultSession
    let open: () -> Void
    let later: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Make a backup", systemImage: "externaldrive.badge.exclamationmark").font(.subheadline.weight(.bold))
            Text(vault.backupsOfThisVault.isEmpty
                 ? "This vault is only on this phone. A backup sealed with your recovery code keeps it if the phone is lost."
                 : "What opens the vault changed since the last backup. A new one keeps the backup in step with it.")
                .font(.footnote).foregroundStyle(.secondary)
            HStack {
                Button("Back up now", action: open).buttonStyle(.borderedProminent).tint(.hopPurple)
                Button("Not now", action: later).buttonStyle(.bordered)
            }
            .font(.subheadline.weight(.semibold))
        }
        .padding(.vertical, 4)
    }
}

// MARK: - Restoring

struct VaultRestoreView: View {
    @EnvironmentObject var vault: VaultSession
    @Environment(\.dismiss) private var dismiss
    @State private var picking = false
    @State private var data: Data?
    @State private var fileName = ""
    @State private var code = ""
    @State private var checked: VaultSession.CheckedBackup?
    @State private var problem: String?
    @State private var moreCodes: [String] = []
    @State private var keep: Set<String> = []
    @State private var accepted = false

    var body: some View {
        NavigationStack {
            Form {
                if vault.state == .locked {
                    Section {
                        Text("The vault files on this phone came with it, and this phone has no record of them. Restoring moves them aside, unchanged. Nothing is deleted.")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                Section("Backup file") {
                    Button { picking = true } label: {
                        Label(data == nil ? "Choose the backup file" : fileName, systemImage: "doc.badge.arrow.up")
                    }
                }
                if data != nil {
                    Section {
                        CodeField(title: "A code that sealed it", code: $code)
                        Button("Check the backup") { check() }.disabled(RecoveryCode.parse(code) == nil)
                    } footer: {
                        if let problem { Text(problem).foregroundStyle(.red) }
                        else { Text("Checking opens the whole file in memory and writes nothing.") }
                    }
                }
                if let checked { sections(checked) }
            }
            .navigationTitle("Restore a backup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
            .fileImporter(isPresented: $picking, allowedContentTypes: [.item]) { read($0) }
        }
        .modifier(HidesCodes {
            code = ""
            moreCodes = []
            checked = nil
        })
    }

    @ViewBuilder
    private func sections(_ checked: VaultSession.CheckedBackup) -> some View {
        let s = checked.summary
        Section {
            LabeledContent("Made", value: s.madeAt.formatted(date: .long, time: .shortened))
            LabeledContent("On", value: s.phoneName)
            LabeledContent("Key number", value: "\(s.epoch)")
            LabeledContent("Logins", value: "\(s.logins)")
            LabeledContent("Attached files", value: "\(s.files)")
            LabeledContent("Sealed with", value: s.sealedBy.map(\.name).joined(separator: ", "))
        } header: {
            Text("What it holds")
        } footer: {
            Text("Every login and file in it was opened and checked. Names and dates are as the file gives them.")
        }

        if let warning = checked.warning {
            Section {
                Label(warning == .olderThanThisPhone
                      ? "This backup is older than the vault this phone last had. Logins saved after it was made are not in it."
                      : "This backup is of a different vault from the one this phone last had.",
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                Toggle("Restore it anyway", isOn: $accepted)
            }
        }

        let others = s.openers.filter { $0.memberID != s.openedBy.memberID }
        if !others.isEmpty {
            Section {
                ForEach(others, id: \.memberID) { entry in
                    if entry.kind == KeyWrap.dongle {
                        LabeledContent(entry.name, value: "Not kept")
                    } else {
                        Toggle(isOn: Binding(get: { keep.contains(entry.memberID) },
                                             set: { if $0 { keep.insert(entry.memberID) } else { keep.remove(entry.memberID) } })) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(entry.name)
                                Text(entry.kind == KeyWrap.device ? "A phone" : entry.kind == KeyWrap.recovery ? "A recovery code" : "Kind: \(entry.kind)")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            } header: {
                Text("Also on the backup's list")
            } footer: {
                Text("This phone and the code you typed open the restored vault. Anything here stops opening it unless you tick it. A dongle cannot be added yet, so none is kept.")
            }
        }

        Section {
            ForEach(moreCodes.indices, id: \.self) { i in
                CodeField(title: "Another recovery code", code: $moreCodes[i])
            }
            Button { moreCodes.append("") } label: { Label("Keep another code by typing it", systemImage: "plus") }
        } footer: {
            Text("A code typed here keeps opening the restored vault.")
        }

        Section {
            Button {
                vault.restore(checked, code: code, moreCodes: moreCodes.filter { !$0.isEmpty }, alsoKeep: keep,
                              warningAccepted: accepted) { ok in if ok { dismiss() } }
            } label: {
                Label("Restore with Face ID", systemImage: "faceid").font(.headline)
            }
            .disabled(checked.warning != nil && !accepted
                      || RecoveryCode.parse(code) == nil
                      || moreCodes.contains { !$0.isEmpty && RecoveryCode.parse($0) == nil })
        } footer: {
            Text("The restored vault gets a new key. Older backups keep opening with the codes that sealed them, so make a new backup afterwards.")
        }
    }

    private func read(_ picked: Result<URL, Error>) {
        guard case .success(let url) = picked else { return }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        checked = nil
        problem = nil
        // VaultKit's own limit: a file it would refuse is not read into
        // memory at all.
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        guard size <= VaultBackup.maxFileBytes else {
            data = nil
            problem = "This file is too large for this phone to check in memory."
            return
        }
        guard let bytes = try? Data(contentsOf: url) else {
            data = nil
            problem = "The file could not be read."
            return
        }
        data = bytes
        fileName = url.lastPathComponent
    }

    private func check() {
        guard let data else { return }
        do {
            checked = try vault.checkBackup(data, code: code)
            problem = nil
            keep = []
            accepted = false
        } catch {
            checked = nil
            problem = vault.explainBackup(error)
        }
    }
}

// MARK: - A copy that came with the phone

/// After a recovery code opened vault files this phone has no record of.
/// Nothing has been written; nothing on the copy's list is kept.
struct AdoptCopyView: View {
    @EnvironmentObject var vault: VaultSession
    let code: String
    let done: () -> Void
    @State private var moreCodes: [String] = []
    @State private var restoring = false

    var body: some View {
        Form {
            Section {
                Text("This phone has no record of this vault. Its files came with the phone, from a backup of this phone or another one. Your code opens them, but nothing can prove they are the vault you last used.")
                    .font(.subheadline)
                LabeledContent("Logins", value: "\(vault.copyLogins)")
            }

            let entries = vault.entriesNotCarriedOver(typed: code)
            if !entries.isEmpty {
                Section {
                    ForEach(entries, id: \.memberID) { entry in
                        LabeledContent(entry.name, value: entry.kind == KeyWrap.device ? "A phone" : entry.kind == KeyWrap.recovery ? "A code" : entry.kind)
                    }
                } header: {
                    Text("Not carried over")
                } footer: {
                    Text("Using the vault here gives it a new key, held by this phone and the codes you type. Everything on this list stops opening it. Add another phone again from that phone.")
                }
            }

            Section {
                ForEach(moreCodes.indices, id: \.self) { i in
                    CodeField(title: "Another recovery code", code: $moreCodes[i])
                }
                Button { moreCodes.append("") } label: { Label("Keep another code by typing it", systemImage: "plus") }
            } footer: {
                Text("The code you typed keeps opening the vault. Any other code is kept only if you type it here.")
            }

            Section {
                Button {
                    vault.adopt(recoveryCode: code, moreCodes: moreCodes.filter { !$0.isEmpty }) { ok in if ok { done() } }
                } label: {
                    Label("Use this vault on this phone", systemImage: "faceid").font(.headline)
                }
                .disabled(moreCodes.contains { !$0.isEmpty && RecoveryCode.parse($0) == nil })
                if vault.canRestoreHere {
                    Button("Restore a backup instead") { restoring = true }
                }
            } footer: {
                Text("If you have a backup made with HID-HOP, restoring it is the safer way: its seal shows it was made with your code.")
            }
        }
        .navigationTitle("Vault files on this phone")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $restoring) { VaultRestoreView() }
    }
}
