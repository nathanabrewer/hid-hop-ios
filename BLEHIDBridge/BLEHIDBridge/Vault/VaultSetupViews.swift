/*
 * HID-HOP - Vault setup: recovery code, import, settings, pairing a browser
 */

import HIDHopVault
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Recovery code

struct RecoveryCodeSheet: View {
    @EnvironmentObject var vault: VaultSession
    @Environment(\.dismiss) private var dismiss
    let box: RecoveryCodeBox
    @State private var saved = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    Image(systemName: "lifepreserver.fill").font(.system(size: 46)).foregroundStyle(Color.hopCyan).padding(.top, 20)
                    Text("Save your recovery code").font(.system(.title2, design: .rounded).weight(.bold))
                    Text("Face ID opens the vault on this phone. If Face ID is ever set up again, or you restore this app onto another phone, this code is the only other way in. It also opens the backups you seal with it. It is shown once and is not stored.")
                        .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    VStack(spacing: 4) {
                        Text(box.name).font(.headline)
                        Text("Made \(box.madeAt.formatted(date: .long, time: .omitted))").font(.subheadline).foregroundStyle(.secondary)
                    }
                    Text(box.code)
                        .font(.system(.title3, design: .monospaced).weight(.semibold))
                        .multilineTextAlignment(.center)
                        .padding(16)
                        .frame(maxWidth: .infinity)
                        .background(RoundedRectangle(cornerRadius: 14).fill(Color(.secondarySystemBackground)))
                        .textSelection(.enabled)
                    Text("Write down the code, its name and the date, or print them, and keep them somewhere other than this phone and away from your backups.")
                        .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    Toggle("I have saved the code", isOn: $saved).padding(.top, 6)
                    Button { dismiss() } label: { Text("Done").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 6) }
                        .buttonStyle(.borderedProminent).tint(.hopPurple).disabled(!saved)
                }
                .padding(24)
            }
        }
        .interactiveDismissDisabled()
    }
}

struct RecoveryUnlockSheet: View {
    @EnvironmentObject var vault: VaultSession
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    @State private var failed = false
    @State private var adopting = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    CodeField(title: "HH1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX", code: $code)
                } header: {
                    Text("Recovery code")
                } footer: {
                    if failed { Text("That code does not open this vault. Check each character.").foregroundStyle(.red) }
                    else { Text("Opening with the code also makes Face ID work for the vault again.") }
                }
                Section {
                    Button("Open the vault") {
                        switch vault.unlock(recoveryCode: code) {
                        case .opened: dismiss()
                        case .needsAdoption: adopting = true
                        case .failed: failed = true
                        }
                    }
                    .disabled(RecoveryCode.parse(code) == nil)
                }
            }
            .navigationTitle("Recovery")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
            .navigationDestination(isPresented: $adopting) { AdoptCopyView(code: code) { dismiss() } }
        }
        .modifier(HidesCodes {
            code = ""
            adopting = false
        })
        // Leaving the adoption screen by any way but adopting drops the open copy.
        .onChange(of: adopting) { _, now in if !now { vault.cancelAdoption() } }
        .onChange(of: vault.state) { _, now in if now == .unlocked { dismiss() } }
        .onDisappear { vault.cancelAdoption() }
    }
}

// MARK: - Import

struct VaultImportView: View {
    @EnvironmentObject var vault: VaultSession
    @Environment(\.dismiss) private var dismiss

    private enum Phase {
        case start
        case reading
        case preview(ImportBatch, URL)
        case importing
        case done(VaultStore.ImportOutcome, deleted: Bool)
        case failed(String)
    }

    @State private var phase: Phase = .start
    @State private var picking = false

    var body: some View {
        NavigationStack {
            Form {
                switch phase {
                case .start:
                    Section {
                        Label("In 1Password on your computer: File, Export, then choose the 1PUX format.", systemImage: "1.circle.fill")
                        Label("Send the file to this phone with AirDrop, or save it to Files.", systemImage: "2.circle.fill")
                        Label("Choose it here. Everything is encrypted into the vault as it is read.", systemImage: "3.circle.fill")
                    } header: {
                        Text("From 1Password")
                    } footer: {
                        Text("A 1PUX export carries every vault, item type, custom field, one-time code, tag and attached file. A CSV from 1Password, Chrome, Bitwarden or LastPass works too, with logins only.")
                    }
                    Section { Button { picking = true } label: { Label("Choose the export file", systemImage: "folder") } }
                case .reading:
                    Section { HStack { ProgressView(); Text("Reading the export").padding(.leading, 8) } }
                case .preview(let batch, _):
                    Section("Found in the file") {
                        LabeledContent("Items", value: "\(batch.items.count)")
                        ForEach(batch.vaultCounts, id: \.name) { LabeledContent($0.name, value: "\($0.count)") }
                        if !batch.attachments.isEmpty { LabeledContent("Attached files", value: "\(batch.attachments.count)") }
                    }
                    Section("By type") {
                        ForEach(batch.categoryCounts, id: \.category) { LabeledContent($0.category.displayName, value: "\($0.count)") }
                    }
                    warnings(batch.warnings)
                    Section {
                        Button { run() } label: { Label("Import \(batch.items.count) items", systemImage: "square.and.arrow.down") }
                            .font(.headline)
                    } footer: {
                        Text("Items imported before are updated in place, not duplicated.")
                    }
                case .importing:
                    Section { HStack { ProgressView(); Text("Encrypting into the vault").padding(.leading, 8) } }
                case .done(let outcome, let deleted):
                    Section("Imported") {
                        LabeledContent("New items", value: "\(outcome.added)")
                        LabeledContent("Updated items", value: "\(outcome.updated)")
                        if outcome.attachments > 0 { LabeledContent("Files", value: "\(outcome.attachments)") }
                    }
                    warnings(outcome.warnings)
                    Section {
                        Button("Done") { dismiss() }.font(.headline)
                    } footer: {
                        Text(deleted ? "The copy of the export that was handed to this app has been deleted. Delete any other copy too: the export file is not encrypted."
                             : "Now delete the export file, here and on your computer: it is not encrypted.")
                    }
                case .failed(let why):
                    Section { Label(why, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red) }
                    Section { Button("Choose another file") { picking = true } }
                }
            }
            .navigationTitle("Import")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() } } }
            .fileImporter(isPresented: $picking, allowedContentTypes: [.item]) { result in
                if case .success(let url) = result { read(url) }
            }
            .onAppear {
                if let url = vault.pendingImportURL {
                    vault.pendingImportURL = nil
                    read(url)
                }
            }
        }
    }

    @ViewBuilder
    private func warnings(_ list: [String]) -> some View {
        if !list.isEmpty {
            Section("Worth a look") { ForEach(list, id: \.self) { Text($0).font(.footnote) } }
        }
    }

    private func read(_ url: URL) {
        phase = .reading
        DispatchQueue.global(qos: .userInitiated).async {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let result = Result { try OnePasswordImporter.read(fileURL: url) }
            DispatchQueue.main.async {
                switch result {
                case .success(let batch) where batch.items.isEmpty: phase = .failed("There are no items in that file.")
                case .success(let batch): phase = .preview(batch, url)
                case .failure(ImportError.notAnExport(let why)): phase = .failed(why)
                case .failure: phase = .failed("That file could not be read as a 1Password export or a CSV.")
                }
            }
        }
    }

    private func run() {
        guard case .preview(let batch, let url) = phase else { return }
        phase = .importing
        // Let the progress row draw before the work starts.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let outcome = vault.apply(batch) else { phase = .failed("The vault could not be written."); return }
            // A file handed over by AirDrop or "Open in" was copied into this
            // app's own folder; that plaintext copy is ours to remove.
            var deleted = false
            let home = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].deletingLastPathComponent().path
            if url.standardizedFileURL.path.hasPrefix(home) || url.path.contains("/tmp/") {
                deleted = (try? FileManager.default.removeItem(at: url)) != nil
            }
            phase = .done(outcome, deleted: deleted)
        }
    }
}

// MARK: - Settings

struct VaultSettingsView: View {
    @EnvironmentObject var vault: VaultSession
    @Environment(\.dismiss) private var dismiss
    @Binding var showImport: Bool
    @State private var pairing = false
    @State private var confirmDelete = false

    var body: some View {
        Form {
            Section {
                Label(vault.autoFillEnabled ? "HID-HOP fills logins in Safari and apps on this phone" : "Not switched on yet",
                      systemImage: vault.autoFillEnabled ? "checkmark.seal.fill" : "circle.dashed")
                    .foregroundStyle(vault.autoFillEnabled ? .green : .secondary)
                NavigationLink { PhoneSetupView() } label: { Label("Set up this phone", systemImage: "checklist") }
                Toggle("Suggest logins above the keyboard", isOn: $vault.suggestOnKeyboard)
            } header: {
                Text("AutoFill on this phone")
            } footer: {
                Text("With AutoFill on, tapping a login field in Safari or an app offers this vault's logins, and Face ID fills them. To suggest a login above the keyboard, iOS keeps a list of your sites and usernames, never passwords. Switch suggestions off and iOS keeps nothing; your logins are then under the key button on the keyboard.")
            }

            Section {
                ForEach(vault.pairings) { p in
                    HStack {
                        Image(systemName: p.confirmed ? "checkmark.seal.fill" : "hourglass")
                            .foregroundStyle(p.confirmed ? Color.green : Color.orange)
                        VStack(alignment: .leading) {
                            Text(p.name)
                            Text(p.confirmed ? "Paired \(p.createdAt.formatted(date: .abbreviated, time: .omitted))" : "Waiting for the browser")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .swipeActions { Button("Remove", role: .destructive) { vault.removePairing(p.id) } }
                }
                Button { pairing = true } label: { Label("Pair a browser", systemImage: "plus") }
            } header: {
                Text("Browsers")
            } footer: {
                Text("A paired browser tells this phone when a login field has focus on a site that is in the vault, so the right login is on top. It sends a keyed fingerprint, never the address. You approve each sign-in here with a tap.")
            }

            Section {
                Toggle("Tab from username to password", isOn: $vault.tabToPassword)
                Toggle("Press Enter to sign in", isOn: $vault.pressEnter)
                Toggle("Start sign-ins without a tap", isOn: $vault.automaticFill)
            } header: {
                Text("When a paired browser asks")
            } footer: {
                Text("One tap on a login covers its username, password and code for 30 seconds.\n\nEnter: pressed once after the last field of a step. It waits for the browser to report, after the typing, that the field has content and that its form is a plain sign-in form whose button is in view: nothing left to fill, nothing else in it, and a button that does not say delete, pay, send or the like. It is not pressed on a lone password box, after Tab, or when no browser is following.\n\nWithout a tap: for logins you mark for it, with this app open and unlocked, the phone types as soon as you click the field, on the exact saved https address. The risk is real: the key that makes the browser's messages believable is kept in the browser's files on the computer, and any program there that can read them could ask for those logins. Off is the safe setting.")
            }

            Section("Locking") {
                Picker("Lock after leaving the app", selection: $vault.lockAfterMinutes) {
                    Text("At once").tag(0)
                    Text("1 minute").tag(1)
                    Text("5 minutes").tag(5)
                    Text("15 minutes").tag(15)
                }
                Button { vault.lock(); dismiss() } label: { Label("Lock now", systemImage: "lock.fill") }
            }

            Section {
                Button {
                    showImport = true
                    dismiss()
                } label: { Label("Import from 1Password or CSV", systemImage: "square.and.arrow.down") }
                NavigationLink { VaultAccessView() } label: { Label("What opens this vault", systemImage: "key.viewfinder") }
            } footer: {
                Text("Face ID on this phone and recovery codes. You decide what is on the list.")
            }

            Section {
                NavigationLink { VaultBackupView() } label: { Label("Back up the vault", systemImage: "externaldrive.badge.checkmark") }
                if vault.keyChangeFileDamaged {
                    Label(VaultSession.damagedWayOut, systemImage: "exclamationmark.triangle.fill")
                        .font(.footnote).foregroundStyle(.orange)
                }
                if vault.backupAsked {
                    Label("What opens the vault changed since the last backup. Make a new one.", systemImage: "exclamationmark.circle")
                        .font(.footnote).foregroundStyle(.orange)
                }
                ForEach(vault.setAside, id: \.url) { copy in
                    Text(vault.describe(copy) + " Kept beside the vault, unchanged.").font(.footnote).foregroundStyle(.secondary)
                }
                // Only what a finished restore set aside is offered for
                // removal; anything else set aside stays.
                if vault.restoreLeftCopies {
                    if vault.setAsideRemovable {
                        Button(role: .destructive) { vault.removeSetAside() } label: {
                            Label("Remove what the restore set aside", systemImage: "trash")
                        }
                    } else {
                        Text("What the restore set aside can be removed after you next open the vault with Face ID.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("Backup")
            } footer: {
                Text("A backup is a file only the recovery codes you type when making it can open.")
            }

            Section {
                Button(role: .destructive) { confirmDelete = true } label: { Label("Delete the vault", systemImage: "trash") }
            }
        }
        .navigationTitle("Vault settings")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        .sheet(isPresented: $pairing) { PairBrowserSheet() }
        .confirmationDialog("Delete the vault and all \(vault.items.count) items on this phone? This cannot be undone.",
                            isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete everything", role: .destructive) {
                vault.deleteVault()
                dismiss()
            }
        }
    }
}

struct PairBrowserSheet: View {
    @EnvironmentObject var vault: VaultSession
    @EnvironmentObject var ble: BLEManager
    @Environment(\.dismiss) private var dismiss
    @State private var name = "Chrome on my Mac"
    @State private var pairingID: UUID?

    private var paired: Bool { vault.pairings.first { $0.id == pairingID }?.confirmed == true }

    var body: some View {
        NavigationStack {
            Form {
                Section("On the computer") {
                    Label("Plug the dongle into the computer.", systemImage: "1.circle.fill")
                    Label("Click the HID-HOP icon in the browser's toolbar, then \"Pair with my phone\".", systemImage: "2.circle.fill")
                    Label("Click \"Start pairing\" on that page and leave it in front.", systemImage: "3.circle.fill")
                }
                Section {
                    TextField("Name for this browser", text: $name)
                    if paired {
                        Label("Paired", systemImage: "checkmark.seal.fill").foregroundStyle(.green).font(.headline)
                    } else if let id = pairingID, vault.pairings.contains(where: { $0.id == id }) {
                        HStack { ProgressView(); Text("Typing. Waiting for the browser to answer").padding(.leading, 8) }
                    }
                    Button {
                        pairingID = vault.pairBrowser(named: name.trimmingCharacters(in: .whitespaces))
                    } label: {
                        Label(pairingID == nil ? "Type the pairing key" : "Type a new key", systemImage: "keyboard")
                    }
                    .disabled(!vault.canType || vault.typing != nil)
                } header: {
                    Text("On this phone")
                } footer: {
                    Text(vault.canType
                         ? "The phone makes a new key and the dongle types it to that page: 72 characters, about two seconds. The browser has 15 seconds to answer under the key through the same dongle. Then this page shows Paired, and the dongle types a short confirmation so the browser's page shows it too. A key that goes anywhere else is thrown away."
                         : "Connect the dongle first.")
                }
            }
            .navigationTitle("Pair a browser")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(paired ? "Done" : "Close") {
                        // A key the browser never answered is of no use: drop it.
                        if let id = pairingID, !paired { vault.removePairing(id) }
                        dismiss()
                    }
                }
            }
        }
    }
}

// MARK: - What opens the vault

/// The vault's access list: every key that can open it, and nothing else can.
/// Adding to it or taking from it asks for Face ID. Taking something off
/// changes the vault's key, so it is a real removal and not a hidden entry.
struct VaultAccessView: View {
    @EnvironmentObject var vault: VaultSession
    @State private var naming = false
    @State private var name = ""
    @State private var newCode: RecoveryCodeBox?
    @State private var removing: KeyWrap?
    @State private var replacing = false

    private func entries(_ kind: String) -> [KeyWrap] { vault.openers.filter { $0.kind == kind } }

    var body: some View {
        let codes = entries(KeyWrap.recovery), dongles = entries(KeyWrap.dongle)
        Form {
            Section {
                Text("Each thing on this list can open the vault by itself. Nothing that is not on it can. Changing the list asks for Face ID.")
                    .font(.subheadline).foregroundStyle(.secondary)
            }

            Section("This phone") {
                ForEach(entries(KeyWrap.device), id: \.memberID) { entry in
                    row(entry, icon: "faceid", detail: entry.memberID == vault.thisPhoneID ? "Face ID, with a key that cannot leave this phone" : "Another device")
                        .swipeActions {
                            if entry.memberID != vault.thisPhoneID { Button("Remove", role: .destructive) { removing = entry } }
                        }
                }
            }

            Section {
                if codes.isEmpty {
                    Label("None. If this phone is lost, or Face ID is set up again, nothing else opens the vault.", systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline).foregroundStyle(.orange)
                }
                ForEach(codes, id: \.memberID) { entry in
                    row(entry, icon: "lifepreserver", detail: "Added \(entry.addedAt.formatted(date: .abbreviated, time: .omitted))")
                        .swipeActions {
                            // The only spare way in is replaced, never just removed.
                            if codes.count + dongles.count > 1 { Button("Remove", role: .destructive) { removing = entry } }
                            else { Button("Replace") { replacing = true }.tint(.orange) }
                        }
                }
                Button { naming = true } label: { Label("Add a recovery code", systemImage: "plus") }
            } header: {
                Text("Recovery codes")
            } footer: {
                Text("Each code opens the vault by itself, so each one should be somewhere only the right person can reach. Name it for where it is kept. Swipe a code to remove it, or to replace it when it is the only one.")
            }

            Section {
                ForEach(dongles, id: \.memberID) { entry in
                    row(entry, icon: "key.horizontal.fill", detail: entry.slot.map { "Key slot \($0 + 1)" } ?? "Dongle key")
                        .swipeActions { Button("Remove", role: .destructive) { removing = entry } }
                }
                if dongles.isEmpty {
                    Text("Not available yet.").foregroundStyle(.secondary)
                }
            } header: {
                Text("HID-HOP stick")
            } footer: {
                Text("No stick can be added yet. A stick goes on this list only when its key is made and held inside a secure element, and this phone can check that. That is not built: today a HID-HOP stick keeps its keys in ordinary memory, where they could be read out.")
            }

            // Anything on the list is shown, whatever it calls itself: an entry
            // this screen did not list would still open the vault.
            let others = vault.openers.filter { ![KeyWrap.device, KeyWrap.recovery, KeyWrap.dongle].contains($0.kind) }
            if !others.isEmpty {
                Section {
                    ForEach(others, id: \.memberID) { entry in
                        row(entry, icon: "questionmark.diamond.fill", detail: "Kind: \(entry.kind)")
                            .swipeActions { Button("Remove", role: .destructive) { removing = entry } }
                    }
                } header: {
                    Text("Not recognised")
                } footer: {
                    Text("This version of the app did not make these and does not know what they are. Each can open the vault. Remove any you did not expect.")
                }
            }
        }
        .navigationTitle("What opens this vault")
        .confirmationDialog("Replace the recovery code?", isPresented: $replacing, titleVisibility: .visible) {
            Button("Add a new code") { vault.addRecoveryCode(named: "") { newCode = RecoveryCodeBox(code: $0, name: $1) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Replacing takes three steps. A new code is added now and shown once. Then make a backup sealed with the new code. Only then remove the old code here. Keep the old sheet until that backup exists.")
        }
        .navigationBarTitleDisplayMode(.inline)
        .alert("Name this recovery code", isPresented: $naming) {
            TextField("Where it will be kept", text: $name)
            Button("Create") {
                vault.addRecoveryCode(named: name) { newCode = RecoveryCodeBox(code: $0, name: $1) }
                name = ""
            }
            Button("Cancel", role: .cancel) { name = "" }
        } message: {
            Text("For example: In the safe.")
        }
        .sheet(item: $newCode) { RecoveryCodeSheet(box: $0) }
        .confirmationDialog("Remove it from the list?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            titleVisibility: .visible, presenting: removing) { entry in
            Button("Remove \(entry.name)", role: .destructive) { vault.removeOpener(entry) }
            Button("Cancel", role: .cancel) { removing = nil }
        } message: { entry in
            Text(removalMessage(entry))
        }
    }

    private func removalMessage(_ entry: KeyWrap) -> String {
        var text = "The vault gets a new key, and this stops opening it. A backup it sealed, or a copy of the vault's files from before now, can still be opened with it."
        let remaining = vault.openers.filter { $0.memberID != entry.memberID }
        if entry.kind == KeyWrap.recovery, !vault.backupsOfThisVault.contains(where: { vault.restorable($0, by: remaining) }) {
            text += "\n\nNo backup made on this phone opens with the codes that would be left. Make a backup sealed with another code first."
        }
        return text
    }

    private func row(_ entry: KeyWrap, icon: String, detail: String) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon).foregroundStyle(Color.hopPurple).frame(width: 26)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.name)
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}
