/*
 * HID-HOP - Making HID-HOP this phone's password manager
 *
 * A checklist for the iOS settings that decide where passwords and one-time
 * codes go, and the sheet that takes a one-time-code setup link iOS hands to
 * the app.
 */

import HIDHopVault
import SwiftUI

/// The iOS settings that send passwords and codes to HID-HOP, one step each.
///
/// iOS keeps these choices to itself. The app can see one thing: whether its
/// own AutoFill switch is on. It cannot see other apps' switches, and it
/// learns that it is the app for setup codes only when one arrives. So each
/// step says what is known, opens the right Settings page, and never claims
/// more than that.
struct PhoneSetupView: View {
    @EnvironmentObject var vault: VaultSession
    var onDone: (() -> Void)?

    var body: some View {
        Form {
            Section {
                Text("Three settings in iOS decide where your passwords and one-time codes go. All of it is optional, and each step can be done or undone at any time.")
                    .font(.subheadline).foregroundStyle(.secondary)
            }

            Section {
                status(vault.autoFillEnabled, vault.autoFillEnabled ? "On: HID-HOP fills logins in Safari and apps" : "Off")
                if !vault.autoFillEnabled {
                    Button { vault.turnOnAutoFill() } label: { Label("Turn on", systemImage: "power") }
                }
            } header: {
                Text("1. Fill passwords from HID-HOP")
            } footer: {
                Text("Tapping a login field then offers logins from this vault, and Face ID fills the one you pick.")
            }

            Section {
                Button { vault.openAutoFillSettings() } label: { Label("Open AutoFill & Passwords", systemImage: "arrow.up.forward.app") }
                Toggle("I have switched off the ones I don't want", isOn: $vault.otherProvidersOff)
            } header: {
                Text("2. One place for everything")
            } footer: {
                Text("iOS can fill from several apps at once, and then suggestions from all of them show up together. Under \"AutoFill From\", switch off the ones you no longer want. HID-HOP cannot see other apps' switches, so the tick above is yours to set.\n\nKeep your old password manager switched on until HID-HOP has filled logins for you for a while.")
            }

            Section {
                if let date = vault.codesConfirmedAt {
                    status(true, "Setup codes come to HID-HOP (seen \(date.formatted(date: .abbreviated, time: .omitted)))")
                } else {
                    status(nil, "Not seen yet")
                }
                Button { vault.openCodeAppSettings() } label: { Label("Choose the app for setup codes", systemImage: "arrow.up.forward.app") }
                Button { vault.checkCodesApp() } label: { Label("Check it", systemImage: "checkmark.circle") }
            } header: {
                Text("3. Set up codes in HID-HOP")
            } footer: {
                Text("When a site turns on two-step sign-in it shows a QR code, and often a link or an iOS prompt to set the code up. \"Set Up Codes In\" decides which app receives it. Choose HID-HOP and the code is saved with the login.\n\nCheck it sends a made-up setup code: if HID-HOP is the app for codes it comes straight back here. If another app opens instead, cancel there and choose HID-HOP in Settings.")
            }
        }
        .navigationTitle("Set up this phone")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if let onDone { ToolbarItem(placement: .confirmationAction) { Button("Done") { onDone() } } }
        }
        .onAppear { vault.refreshAutoFill() }
    }

    /// `ok` nil means the app has no way to know yet.
    private func status(_ ok: Bool?, _ text: String) -> some View {
        Label(text, systemImage: ok == true ? "checkmark.circle.fill" : (ok == false ? "circle" : "questionmark.circle"))
            .foregroundStyle(ok == true ? Color.green : Color.secondary)
    }
}

/// Shown at the top of the vault until AutoFill is on or the user waves it away.
struct PhoneSetupPrompt: View {
    @EnvironmentObject var vault: VaultSession
    let open: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Fill logins on this phone too", systemImage: "iphone.gen3").font(.subheadline.weight(.bold))
            Text("HID-HOP can be the password manager iOS fills from in Safari and apps.")
                .font(.footnote).foregroundStyle(.secondary)
            HStack {
                Button("Set it up", action: open).buttonStyle(.borderedProminent).tint(.hopPurple)
                Button("Not now") { vault.setupPromptDismissed = true }.buttonStyle(.bordered)
            }
            .font(.subheadline.weight(.semibold))
        }
        .padding(.vertical, 4)
    }
}

/// A one-time-code setup link has been handed to the app. It is saved only
/// into the login the user picks: a link can come from any web page, so
/// nothing is stored, and no existing secret replaced, without a choice here.
struct SetupCodeSheet: View {
    @EnvironmentObject var vault: VaultSession
    let link: String
    @State private var query = ""
    @State private var replacing: VaultItem?
    @State private var savedID: UUID?

    private var code: TOTP? { TOTP(link) }

    private var choices: [VaultItem] {
        guard let code else { return [] }
        let text = query.trimmingCharacters(in: .whitespaces)
        return text.isEmpty ? SetupCodeMatcher.suggestions(for: code, in: vault.items)
            : Array(VaultSearch.search(vault.items, query: text).prefix(30))
    }

    var body: some View {
        NavigationStack {
            Group {
                if let id = savedID, let item = vault.item(id), let saved = TOTP(item.totp) {
                    done(item, saved)
                } else {
                    picker
                }
            }
            .navigationTitle("Setup code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: savedID == nil ? .cancellationAction : .confirmationAction) {
                    Button(savedID == nil ? "Cancel" : "Done") { vault.pendingSetupLink = nil }
                }
            }
        }
    }

    private var picker: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    Text(code.map { $0.issuer.isEmpty ? "One-time codes" : "One-time codes for \($0.issuer)" } ?? "One-time codes")
                        .font(.headline)
                    if let account = code?.account, !account.isEmpty { Text(account).font(.subheadline).foregroundStyle(.secondary) }
                }
            } footer: {
                Text("Save this only if you have just asked a site to set up two-step sign-in. Pick the login it belongs to.")
            }
            Section(query.isEmpty ? "Likely logins" : "In your vault") {
                if choices.isEmpty {
                    Text(query.isEmpty ? "No login looks like a match. Search, or make a new one." : "Nothing matches.")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                ForEach(choices) { item in
                    Button { if item.hasTOTP { replacing = item } else { save(into: item) } } label: {
                        HStack(spacing: 12) {
                            ItemBadge(item: item, size: 34)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.title).font(.body.weight(.semibold)).foregroundStyle(.primary).lineLimit(1)
                                Text(item.listSubtitle).font(.footnote).foregroundStyle(.secondary).lineLimit(1)
                            }
                            Spacer()
                            if item.hasTOTP { Text("has codes").font(.caption).foregroundStyle(.orange) }
                        }
                    }
                }
            }
            Section {
                Button { save(into: nil) } label: { Label("Save as a new login", systemImage: "plus") }
            }
        }
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search the vault")
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .confirmationDialog("This login already makes one-time codes. Replace its secret with the new one?",
                            isPresented: Binding(get: { replacing != nil }, set: { if !$0 { replacing = nil } }),
                            titleVisibility: .visible, presenting: replacing) { item in
            Button("Replace", role: .destructive) { save(into: item) }
            Button("Cancel", role: .cancel) { replacing = nil }
        } message: { _ in
            Text("The codes it makes now will stop working on the site. The old secret is kept in the login, under Replaced.")
        }
    }

    private func done(_ item: VaultItem, _ saved: TOTP) -> some View {
        List {
            Section {
                Label("Saved in \(item.title)", systemImage: "checkmark.seal.fill").foregroundStyle(.green).font(.headline)
            }
            Section {
                CodeRow(totp: saved, onType: { vault.typeText(saved.code(), label: "the code") },
                        onCopy: { vault.copy(saved.code(), label: "code") })
            } footer: {
                Text("Most sites ask for a code now to finish setting up. Enter this one there.")
            }
        }
    }

    private func save(into item: VaultItem?) {
        replacing = nil
        savedID = vault.saveSetupCode(link, into: item)
    }
}
