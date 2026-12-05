/*
 * HID-HOP - Vault tab: welcome, locked, and the searchable list
 */

import HIDHopVault
import SwiftUI

struct RecoveryCodeBox: Identifiable {
    let id = UUID()
    let code: String
    var name = "Recovery code"
    var madeAt = Date()
}

enum VaultFilter: Hashable {
    case all, favorites, archived
    case vault(String)
    case category(ItemCategory)

    var title: String {
        switch self {
        case .all: return "All items"
        case .favorites: return "Favourites"
        case .archived: return "Archived"
        case .vault(let name): return name
        case .category(let c): return c.displayName
        }
    }
}

struct VaultTab: View {
    @EnvironmentObject var vault: VaultSession
    @State private var recoveryCode: RecoveryCodeBox?
    @State private var showImport = false

    var body: some View {
        NavigationStack {
            Group {
                switch vault.state {
                case .noVault:
                    VaultWelcomeView { recoveryCode = $0 }
                case .locked:
                    VaultLockedView()
                case .unlocked:
                    VaultListView(showImport: $showImport)
                }
            }
            .navigationTitle("Vault")
            .navigationBarTitleDisplayMode(.inline)
            .navigationDestination(for: UUID.self) { ItemDetailView(itemID: $0) }
        }
        .overlay(alignment: .bottom) {
            if let notice = vault.notice {
                NoticeToast(notice: notice)
                    .padding(.bottom, 12)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.spring(duration: 0.25), value: vault.notice)
        .confirmationDialog("Check the page first", isPresented: Binding(get: { vault.confirmation != nil },
                                                                          set: { if !$0 { vault.confirmation = nil } }),
                            titleVisibility: .visible, presenting: vault.confirmation) { asked in
            Button("Type it anyway", role: .destructive) { vault.confirmFill(asked) }
            Button("Cancel", role: .cancel) { vault.confirmation = nil }
        } message: { asked in
            Text(asked.message)
        }
        .sheet(item: $recoveryCode) { RecoveryCodeSheet(box: $0) }
        .sheet(isPresented: $showImport) { VaultImportView() }
        // A setup link waits here until the vault is open.
        .sheet(isPresented: Binding(get: { vault.state == .unlocked && vault.pendingSetupLink != nil },
                                    set: { if !$0 { vault.pendingSetupLink = nil } })) {
            SetupCodeSheet(link: vault.pendingSetupLink ?? "")
        }
        .onChange(of: vault.pendingImportURL) { _, url in if url != nil, vault.state == .unlocked { showImport = true } }
        .onChange(of: vault.state) { _, state in if state == .unlocked, vault.pendingImportURL != nil { showImport = true } }
    }
}

struct NoticeToast: View {
    let notice: VaultNotice

    var body: some View {
        Label(notice.text, systemImage: notice.isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
            .font(.system(.subheadline, design: .rounded).weight(.semibold))
            .foregroundStyle(.white)
            .padding(.horizontal, 16).padding(.vertical, 11)
            .background(Capsule().fill(notice.isError ? Color.red.opacity(0.92) : Color.hopPurple.opacity(0.95)))
            .shadow(color: .black.opacity(0.25), radius: 10, y: 4)
            .padding(.horizontal, 20)
    }
}

// MARK: - No vault yet

struct VaultWelcomeView: View {
    @EnvironmentObject var vault: VaultSession
    let onCreated: (RecoveryCodeBox) -> Void
    @State private var error: String?
    @State private var restoring = ProcessInfo.processInfo.arguments.contains("-vaultShowRestore")
    /// Why the restore was not offered, shown after the button is tapped.
    @State private var restoreRefusal: String?

    // What the welcome says is limited to what is built and true for everyone
    // who reads it: no account or servers, the vault on this phone alone, and
    // no hardware needed. Backup and sync are not promised here: a backup
    // file exists but has not been proven on a phone, and there is no sync.
    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                Image(systemName: "lock.rectangle.stack.fill")
                    .font(.system(size: 56))
                    .foregroundStyle(LinearGradient(colors: [.hopPurple, .hopPink], startPoint: .topLeading, endPoint: .bottomTrailing))
                    .padding(.top, 24)
                    .accessibilityHidden(true)
                Text("Your passwords, on this phone")
                    .font(.system(.title2, design: .rounded).weight(.bold))
                    .multilineTextAlignment(.center)
                VStack(alignment: .leading, spacing: 14) {
                    point("person.crop.circle.badge.xmark", "No account, no servers, no subscription. There is nothing to sign up for.")
                    point("iphone", "Your vault is only on this phone for now. Face ID opens it, and its key never leaves this phone's Secure Enclave.")
                    point("square.and.arrow.down", "Bring everything over from 1Password: every vault, item, code and attached file.")
                }
                .padding(.horizontal, 8)
                hopGuardNote
                Button {
                    do { onCreated(RecoveryCodeBox(code: try vault.createVault())) }
                    catch { self.error = "Could not make the vault. Check that Face ID and a passcode are set up on this phone." }
                } label: {
                    Text("Create my vault").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)
                .tint(.hopPurple)
                if let error { Text(error).font(.footnote).foregroundStyle(.red).multilineTextAlignment(.center) }
                // Always shown: when the rule refuses, the tap says why.
                Button("Restore from a backup") {
                    restoreRefusal = vault.restoreRefusal
                    if restoreRefusal == nil { restoring = true }
                }
                .font(.subheadline)
                if let restoreRefusal {
                    Text(restoreRefusal).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                }
                if !vault.setAside.isEmpty { setAsideCopies }
            }
            .padding(24)
        }
        .sheet(isPresented: $restoring) { VaultRestoreView() }
    }

    /// Files moved out of a vault's way and still beside it: by a restore
    /// (finished or not) or by the move to the shared folder, each described
    /// by what set it aside and what its header shows. Each can go back,
    /// unchanged, when nothing is in its place; it then opens as any vault
    /// here does.
    private var setAsideCopies: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Vault files set aside on this phone", systemImage: "archivebox").font(.subheadline.weight(.bold))
            ForEach(vault.setAside, id: \.url) { copy in
                VStack(alignment: .leading, spacing: 4) {
                    Text(vault.describe(copy)).font(.footnote)
                    if copy.placeIsEmpty {
                        Button { vault.putBack(copy.url) } label: {
                            Label("Put it back", systemImage: "arrow.uturn.backward")
                        }
                        .font(.footnote)
                    } else {
                        Text("Something is in its place, so it cannot be put back.").font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Text("They are on this phone, unchanged. Putting files back changes nothing in them; they then open with Face ID or a recovery code, as any vault here does.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14).fill(Color(.secondarySystemBackground)))
    }

    private func point(_ icon: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon).font(.title3).foregroundStyle(Color.hopCyan).frame(width: 30)
                .accessibilityHidden(true)
            Text(text).font(.subheadline).foregroundStyle(.secondary)
        }
    }

    /// HOP Guard is the dongle, so he is the one to say it is not needed.
    private var hopGuardNote: some View {
        HStack(alignment: .top, spacing: 12) {
            // The artwork is a dark landscape picture; filled and rounded it
            // reads as a tile rather than a stray rectangle.
            Image("hopguy").resizable().scaledToFill().frame(width: 46, height: 46)
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text("You don't need me for this").font(.system(.subheadline, design: .rounded).weight(.semibold))
                Text("I'm HOP Guard, the HID-HOP dongle. The vault works without me. If you have me, plug me into a computer, and one tap on this phone types a username, password or one-time code there.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(Color(.secondarySystemBackground)))
    }
}

// MARK: - Locked

struct VaultLockedView: View {
    @EnvironmentObject var vault: VaultSession
    @Environment(\.scenePhase) private var scenePhase
    @State private var triedThisVisit = false
    @State private var showRecovery = false
    @State private var showRestore = false

    var body: some View {
        VStack(spacing: 18) {
            Spacer()
            Image(systemName: "lock.fill")
                .font(.system(size: 54))
                .foregroundStyle(LinearGradient(colors: [.hopPurple, .hopPink], startPoint: .top, endPoint: .bottom))
            Text("Vault locked").font(.system(.title2, design: .rounded).weight(.bold))
            if vault.madeByNewerVersion {
                // Nothing here opens, deletes or replaces it: only the version
                // that made it can open it.
                Text("This vault was made by a newer version of HID-HOP. Update the app from the App Store to open it. Nothing on this phone has been changed. Deleting the app deletes the vault on this phone, so keep it installed and update it.")
                    .font(.subheadline).multilineTextAlignment(.center).padding(.horizontal, 30)
            } else {
                unlockControls
            }
            Spacer()
            Spacer()
        }
        .frame(maxWidth: .infinity)
        .sheet(isPresented: $showRecovery) { RecoveryUnlockSheet() }
        .sheet(isPresented: $showRestore) { VaultRestoreView() }
        // Ask for Face ID as soon as the vault is on screen, once per visit:
        // the Face ID sheet itself makes the scene inactive and active again,
        // and a cancelled prompt must not come straight back.
        .onAppear { tryOnce() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { triedThisVisit = false }
            if phase == .active { tryOnce() }
        }
    }

    @ViewBuilder private var unlockControls: some View {
        if vault.browser?.context.matches.isEmpty == false {
            Label("A saved login matches the page in your browser", systemImage: "globe")
                .font(.subheadline.weight(.medium))
                .foregroundStyle(Color.hopCyan)
                .multilineTextAlignment(.center)
        }
        Button { vault.unlock() } label: {
            Label(vault.unlocking ? "Unlocking" : "Unlock with Face ID", systemImage: "faceid")
                .font(.headline).padding(.horizontal, 10).padding(.vertical, 6)
        }
        .buttonStyle(.borderedProminent)
        .tint(.hopPurple)
        .disabled(vault.unlocking)
        if let error = vault.unlockError {
            Text(error).font(.footnote).foregroundStyle(.red).multilineTextAlignment(.center).padding(.horizontal, 30)
        }
        Button("Use the recovery code") { showRecovery = true }.font(.footnote)
        if let refusal = vault.restoreRefusal {
            // Where the restore button would be: why it is not offered.
            Text(refusal).font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center).padding(.horizontal, 30)
        } else {
            Button("Restore a backup instead") { showRestore = true }.font(.footnote)
        }
    }

    private func tryOnce() {
        guard !triedThisVisit, scenePhase == .active, !vault.madeByNewerVersion else { return }
        triedThisVisit = true
        vault.unlock()
    }
}

// MARK: - Unlocked list

struct VaultListView: View {
    @EnvironmentObject var vault: VaultSession
    @EnvironmentObject var ble: BLEManager
    @Binding var showImport: Bool
    @State private var query = ""
    @State private var filter: VaultFilter = .all
    @State private var showNew = false
    @State private var showSettings = false
    @State private var showBackup = ProcessInfo.processInfo.arguments.contains("-vaultShowBackup")
    /// "Not now" on the backup prompt lasts until the app is next opened.
    @State private var backupLater = false
    @State private var showSetup = ProcessInfo.processInfo.arguments.contains("-vaultShowSetup")
    @State private var showAccess = ProcessInfo.processInfo.arguments.contains("-vaultShowAccess")
    @State private var showAddDongle = false
    @State private var showManageDongles = false

    private var pool: [VaultItem] {
        switch filter {
        case .all: return vault.items
        case .favorites: return vault.items.filter(\.favorite)
        case .archived: return vault.items.filter(\.archived)
        case .vault(let name): return vault.items.filter { $0.vault == name }
        case .category(let c): return vault.items.filter { $0.category == c }
        }
    }

    private var results: [VaultItem] {
        VaultSearch.search(pool, query: query, includeArchived: filter == .archived)
    }

    private var categories: [ItemCategory] {
        Array(Set(vault.items.map(\.category))).sorted { $0.displayName < $1.displayName }
    }

    var body: some View {
        List {
            if let focus = vault.browser, query.isEmpty {
                Section { BrowserFocusCard(focus: focus) }
            }
            if !vault.autoFillEnabled, !vault.setupPromptDismissed, vault.browser == nil, query.isEmpty {
                Section { PhoneSetupPrompt { showSetup = true } }
            }
            if vault.browser == nil, query.isEmpty, !backupLater,
               vault.backupAsked || !vault.backupsOfThisVault.contains(where: { vault.restorable($0) }) {
                Section { BackupPrompt(open: { showBackup = true }, later: { backupLater = true }) }
            }

            if vault.items.isEmpty {
                Section {
                    VStack(spacing: 14) {
                        Image(systemName: "tray").font(.system(size: 40)).foregroundStyle(.secondary)
                        Text("Nothing here yet").font(.headline)
                        Button { showImport = true } label: {
                            Label("Import from 1Password", systemImage: "square.and.arrow.down").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent).tint(.hopPurple)
                        Button { showNew = true } label: { Label("Add a login", systemImage: "plus").frame(maxWidth: .infinity) }
                            .buttonStyle(.bordered)
                    }
                    .padding(.vertical, 18)
                } header: {
                    DongleStrip(showAddDongle: $showAddDongle, showManageDongles: $showManageDongles).textCase(nil)
                }
            } else {
                Section {
                    ForEach(results) { item in
                        NavigationLink(value: item.id) { ItemRow(item: item) }
                            .swipeActions(edge: .trailing) {
                                if let text = vault.value(of: item, .password) {
                                    Button { vault.copy(text, label: "password") } label: { Label("Copy password", systemImage: "doc.on.doc") }
                                        .tint(.hopPurple)
                                }
                            }
                    }
                } header: {
                    VStack(alignment: .leading, spacing: 10) {
                        DongleStrip(showAddDongle: $showAddDongle, showManageDongles: $showManageDongles)
                        HStack {
                            Text(filter == .all && query.isEmpty ? "\(results.count) items" : "\(results.count) of \(vault.items.count)")
                            Spacer()
                            if filter != .all { Text(filter.title).foregroundStyle(Color.hopPurple) }
                        }
                    }
                    .textCase(nil)
                }
            }
        }
        .listStyle(.insetGrouped)
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search the vault")
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button { vault.lock() } label: { Image(systemName: "lock.open.fill") }
                    .accessibilityLabel("Lock the vault")
            }
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Picker("Show", selection: $filter) {
                        Text("All items").tag(VaultFilter.all)
                        Text("Favourites").tag(VaultFilter.favorites)
                        ForEach(vault.vaultNames, id: \.self) { Label($0, systemImage: "tray.full").tag(VaultFilter.vault($0)) }
                        ForEach(categories, id: \.self) { Text($0.displayName).tag(VaultFilter.category($0)) }
                        Text("Archived").tag(VaultFilter.archived)
                    }
                } label: {
                    Image(systemName: filter == .all ? "line.3.horizontal.decrease.circle" : "line.3.horizontal.decrease.circle.fill")
                }
                .accessibilityLabel("Filter")
            }
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Button { showNew = true } label: { Label("New login", systemImage: "plus") }
                    Button { showImport = true } label: { Label("Import", systemImage: "square.and.arrow.down") }
                    Button { showSettings = true } label: { Label("Vault settings", systemImage: "gearshape") }
                } label: { Image(systemName: "ellipsis.circle") }
            }
        }
        .sheet(isPresented: $showNew) { ItemEditView(item: nil) }
        .sheet(isPresented: $showSettings) { NavigationStack { VaultSettingsView(showImport: $showImport) } }
        .sheet(isPresented: $showBackup) {
            NavigationStack {
                VaultBackupView().toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { showBackup = false } } }
            }
        }
        .sheet(isPresented: $showSetup) { NavigationStack { PhoneSetupView(onDone: { showSetup = false }) } }
        .sheet(isPresented: $showAccess) { NavigationStack { VaultAccessView() } }
        .sheet(isPresented: $showAddDongle, onDismiss: { ble.stopScanning() }) { AddDongleSheet() }
        .sheet(isPresented: $showManageDongles) { ManageDonglesSheet() }
    }
}

/// Says where a tap will send the value, to the dongle or to the clipboard,
/// and opens the dongle list (the same menu as on the Remote tab).
struct DongleStrip: View {
    @EnvironmentObject var ble: BLEManager
    @Binding var showAddDongle: Bool
    @Binding var showManageDongles: Bool

    var body: some View {
        let ready = ble.isConnected && ble.isAuthenticated
        Menu {
            DongleMenuItems(showAddDongle: $showAddDongle, showManageDongles: $showManageDongles)
        } label: {
            HStack(spacing: 8) {
                // The dot warns about a dongle this phone knows that is not
                // ready. Someone who has never added one has nothing to be
                // warned about: copying is simply how taps work for them.
                if ready || ble.remembersADongle {
                    Circle().fill(ready ? Color.green : Color.orange).frame(width: 8, height: 8)
                }
                // Plain grey for the status; the chevron alone carries the
                // tint that says the strip opens something.
                Text(status(ready: ready))
                    .font(.system(.footnote, design: .rounded).weight(.medium))
                    .foregroundStyle(Color.secondary)
                    .multilineTextAlignment(.leading)
                Spacer()
                Image(systemName: "chevron.up.chevron.down")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(Color.hopPurple)
            }
            .contentShape(Rectangle())
        }
        .accessibilityHint("Shows your dongles")
    }

    private func status(ready: Bool) -> String {
        if ready { return "Taps type on \(ble.connectedDeviceName ?? "the dongle")" }
        if ble.isConnected { return "Dongle is unlocking: taps copy for now" }
        if ble.remembersADongle { return "No dongle connected: taps copy instead" }
        return "Taps copy, on this phone only, for one minute"
    }
}

struct ItemBadge: View {
    let item: VaultItem
    var size: CGFloat = 38

    private var icon: String? {
        switch item.category {
        case .login, .password: return nil
        case .secureNote: return "note.text"
        case .creditCard: return "creditcard.fill"
        case .identity: return "person.text.rectangle.fill"
        case .document: return "doc.fill"
        case .bankAccount: return "building.columns.fill"
        case .sshKey, .apiCredential: return "terminal.fill"
        case .wirelessRouter: return "wifi"
        case .passport, .driverLicense: return "person.crop.rectangle.fill"
        case .softwareLicense: return "app.badge.fill"
        default: return "square.grid.2x2.fill"
        }
    }

    private var color: Color {
        let palette: [Color] = [.hopPurple, .hopPink, .hopCyan, .orange, .green, .blue, .indigo, .teal]
        let sum = item.title.unicodeScalars.reduce(0) { ($0 &* 31 &+ Int($1.value)) & 0xffff }
        return palette[sum % palette.count]
    }

    var body: some View {
        RoundedRectangle(cornerRadius: size * 0.26, style: .continuous)
            .fill(color.gradient)
            .frame(width: size, height: size)
            .overlay {
                if let icon {
                    Image(systemName: icon).font(.system(size: size * 0.44, weight: .semibold)).foregroundStyle(.white)
                } else {
                    Text(String(item.title.prefix(1)).uppercased())
                        .font(.system(size: size * 0.5, weight: .bold, design: .rounded)).foregroundStyle(.white)
                }
            }
    }
}

struct ItemRow: View {
    @EnvironmentObject var vault: VaultSession
    let item: VaultItem

    var body: some View {
        HStack(spacing: 12) {
            ItemBadge(item: item)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(item.title).font(.body.weight(.semibold)).lineLimit(1)
                    if item.favorite { Image(systemName: "star.fill").font(.caption2).foregroundStyle(Color.hopGold) }
                }
                Text(item.listSubtitle).font(.footnote).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 4)
            QuickFillButtons(item: item)
        }
        .padding(.vertical, 2)
    }
}

/// The one-tap buttons: username, password, one-time code.
struct QuickFillButtons: View {
    @EnvironmentObject var vault: VaultSession
    let item: VaultItem
    var size: CGFloat = 34

    var body: some View {
        HStack(spacing: 8) {
            button(.username, "person.fill", "Username")
            button(.password, "key.fill", "Password")
            button(.otp, "clock.fill", "One-time code")
        }
        .buttonStyle(.borderless)
    }

    @ViewBuilder
    private func button(_ field: FillField, _ icon: String, _ label: String) -> some View {
        if item.hasFillValue(field) {
            let busy = vault.typing?.item == item.id && vault.typing?.field == field
            Button { vault.fill(item, field) } label: {
                ZStack {
                    Circle().fill(Color.hopPurple.opacity(0.16)).frame(width: size, height: size)
                    if busy { ProgressView().controlSize(.small) }
                    else { Image(systemName: icon).font(.system(size: size * 0.42, weight: .semibold)).foregroundStyle(Color.hopPurple) }
                }
            }
            .disabled(vault.typing != nil)
            .accessibilityLabel("\(label) for \(item.title)")
        }
    }
}

/// What the paired browser has focus in, and the login for it.
struct BrowserFocusCard: View {
    @EnvironmentObject var vault: VaultSession
    let focus: BrowserFocus

    private var fieldName: String {
        switch focus.context.kind {
        case .username: return "Username field"
        case .password: return "Password field"
        case .newPassword: return "New password field"
        case .oneTimeCode: return "One-time code field"
        case .none, .hello: return "Field"
        }
    }

    private var matched: [VaultItem] { focus.itemIDs.compactMap { vault.item($0) } }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "globe").foregroundStyle(Color.hopCyan)
                Text("\(fieldName) has focus").font(.system(.subheadline, design: .rounded).weight(.bold))
                Spacer()
                Text(focus.pairingName).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            if focus.context.flags.contains(.hidden) {
                warning("That field is hidden or covered on the page. Nothing will be typed into it.")
            } else if focus.context.kind == .newPassword {
                Text("A new-password field. Saved passwords are not typed into it.").font(.footnote).foregroundStyle(.secondary)
            } else if matched.isEmpty {
                // The look-alike case reads exactly like this one, so this is
                // a caution and not an invitation to go and find a login.
                Text("That page is not at an address your vault has a login for. If you expected a match, check the address in the browser before typing anything there.")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                if focus.context.flags.contains(.crossSiteFrame) {
                    warning("This field is in a frame from a different origin than the page around it.")
                }
                if focus.context.kind == .password, !focus.context.state.contains(.nativePassword) {
                    warning("This is not a real password field: what is typed will show on the screen.")
                }
                ForEach(matched) { item in
                    HStack(spacing: 10) {
                        ItemBadge(item: item, size: 32)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(item.title).font(.subheadline.weight(.semibold)).lineLimit(1)
                            Text(item.listSubtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            if let match = focus.match(for: item.id) {
                                if !match.exactHost {
                                    Text("Saved for \(item.siteAddresses.first?.host ?? "another address"), not this address of the site")
                                        .font(.caption2.weight(.medium)).foregroundStyle(.orange)
                                }
                                if !match.secure {
                                    Text("Not encrypted (http)").font(.caption2.weight(.medium)).foregroundStyle(.orange)
                                }
                            }
                        }
                        Spacer()
                        if let field = focus.context.field, item.hasFillValue(field) {
                            Button { vault.signIn(item) } label: {
                                Text(focus.decision == .nothing(.alreadyTyped) ? "Type again" : (field == .username ? "Sign in" : "Type it"))
                                    .font(.subheadline.weight(.bold)).padding(.horizontal, 6)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.hopPurple)
                            .disabled(vault.typing != nil || !vault.canType)
                        }
                    }
                }
                if let reason = holdReason {
                    Label(reason, systemImage: "hand.tap.fill").font(.caption.weight(.medium)).foregroundStyle(.orange)
                }
                if focus.context.kind == .oneTimeCode, let item = matched.first {
                    TextMessageCodeField(item: item)
                }
                Text("One tap covers this sign-in: its username, password and code, for 30 seconds."
                     + (vault.pressEnter ? " Enter is pressed for you where the form is a plain sign-in form." : ""))
                    .font(.caption2).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }

    /// Why this field was not typed by itself under a sign-in already approved.
    private var holdReason: String? {
        switch focus.hold {
        case .fieldHasContent: return "Not typed by itself: the field already has something in it."
        case .alreadyUsed: return "Not typed by itself: this sign-in already typed that once."
        case .notInFront: return "Not typed by itself: the app was not in front, or the vault was locked."
        case .otherAddress: return "Not typed by itself: this login is saved for one address and this is another. Tap to type it."
        case .framedByAnotherOrigin, .notARealPasswordField, .needsTap, .none: return nil
        }
    }

    private func warning(_ text: String) -> some View {
        Label(text, systemImage: "exclamationmark.triangle.fill").font(.footnote.weight(.medium)).foregroundStyle(.red)
    }
}
