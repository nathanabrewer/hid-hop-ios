/*
 * HID-HOP - Vault item: detail and editing
 */

import HIDHopVault
import QuickLook
import SwiftUI

struct ItemDetailView: View {
    @EnvironmentObject var vault: VaultSession
    @Environment(\.dismiss) private var dismiss
    let itemID: UUID
    @State private var editing = false
    @State private var confirmDelete = false
    @State private var preview: URL?

    var body: some View {
        if let item = vault.item(itemID) {
            List {
                Section {
                    HStack(spacing: 14) {
                        ItemBadge(item: item, size: 54)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(item.title).font(.system(.title3, design: .rounded).weight(.bold))
                            Text("\(item.vault) · \(item.category.displayName)").font(.footnote).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            var changed = item
                            changed.favorite.toggle()
                            vault.save(changed)
                        } label: {
                            Image(systemName: item.favorite ? "star.fill" : "star").font(.title3).foregroundStyle(Color.hopGold)
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.vertical, 4)
                }

                if !item.username.isEmpty || !item.password.isEmpty || item.hasTOTP {
                    Section {
                        if !item.username.isEmpty {
                            FieldRow(label: "username", value: item.username, onType: { vault.fill(item, .username) },
                                     onCopy: { vault.copy(item.username, label: "username") })
                        }
                        if !item.password.isEmpty {
                            FieldRow(label: "password", value: item.password, secret: true, onType: { vault.fill(item, .password) },
                                     onCopy: { vault.copy(item.password, label: "password") })
                        }
                        if let totp = TOTP(item.totp) {
                            CodeRow(totp: totp, onType: { vault.fill(item, .otp) },
                                    onCopy: { vault.copy(totp.code(), label: "code") })
                        }
                    } footer: {
                        if let bad = KeyboardText.firstUntypeable(in: item.password) {
                            Text("This password contains \"\(String(bad))\", which the dongle can't type. Copy it instead.")
                        }
                    }
                }

                if !item.urls.isEmpty {
                    Section("Websites") {
                        ForEach(item.urls, id: \.self) { url in
                            FieldRow(label: url.label.isEmpty ? "website" : url.label, value: url.url, onType: nil,
                                     onCopy: { vault.copy(url.url, label: "address") })
                        }
                    }
                }

                ForEach(item.sections) { section in
                    Section(section.title) {
                        ForEach(section.fields) { field in
                            if field.kind == .totp, let totp = TOTP(field.value) {
                                CodeRow(totp: totp, onType: { vault.typeText(totp.code(), label: "the code") },
                                        onCopy: { vault.copy(totp.code(), label: "code") })
                            } else {
                                FieldRow(label: field.title.isEmpty ? field.kind.rawValue : field.title, value: field.value,
                                         secret: field.kind.isSecret,
                                         onType: field.value.contains("\n") ? nil : { vault.typeText(field.value, label: field.title.isEmpty ? "the field" : field.title) },
                                         onCopy: { vault.copy(field.value, label: field.title.isEmpty ? "field" : field.title) })
                            }
                        }
                    }
                }

                if !item.notes.isEmpty {
                    Section("Notes") { Text(item.notes).font(.callout).textSelection(.enabled) }
                }

                if !item.attachments.isEmpty {
                    Section("Files") {
                        ForEach(item.attachments) { file in
                            Button { preview = vault.temporaryFile(for: file) } label: {
                                HStack {
                                    Image(systemName: "paperclip").foregroundStyle(Color.hopPurple)
                                    Text(file.name).foregroundStyle(.primary).lineLimit(1)
                                    Spacer()
                                    Text(ByteCountFormatter.string(fromByteCount: Int64(file.size), countStyle: .file))
                                        .font(.footnote).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }

                if !item.passwordHistory.isEmpty {
                    Section {
                        DisclosureGroup("Earlier passwords (\(item.passwordHistory.count))") {
                            ForEach(item.passwordHistory.reversed(), id: \.self) { entry in
                                FieldRow(label: entry.date.formatted(date: .abbreviated, time: .omitted), value: entry.value,
                                         secret: true, onType: nil, onCopy: { vault.copy(entry.value, label: "old password") })
                            }
                        }
                    }
                }

                Section {
                    if !item.tags.isEmpty { LabeledContent("Tags", value: item.tags.joined(separator: ", ")) }
                    LabeledContent("Changed", value: item.updatedAt.formatted(date: .abbreviated, time: .shortened))
                    LabeledContent("Created", value: item.createdAt.formatted(date: .abbreviated, time: .omitted))
                    if let used = item.lastUsedAt {
                        LabeledContent("Last used", value: used.formatted(date: .abbreviated, time: .shortened))
                    }
                    if item.archived { LabeledContent("State", value: "Archived") }
                }
                .font(.footnote)

                Section {
                    Button(role: .destructive) { confirmDelete = true } label: { Label("Delete this item", systemImage: "trash") }
                }
            }
            .navigationTitle(item.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Edit") { editing = true } } }
            .sheet(isPresented: $editing) { ItemEditView(item: item) }
            .quickLookPreview($preview)
            .onChange(of: preview) { _, url in if url == nil { vault.clearTemporaryFiles() } }
            .confirmationDialog("Delete \"\(item.title)\"? This cannot be undone.", isPresented: $confirmDelete, titleVisibility: .visible) {
                Button("Delete", role: .destructive) {
                    vault.delete(item)
                    dismiss()
                }
            }
        } else {
            ContentUnavailableView("Not in the vault", systemImage: "questionmark.folder")
        }
    }
}

/// One value with its actions: show, type through the dongle, copy.
struct FieldRow: View {
    let label: String
    let value: String
    var secret = false
    let onType: (() -> Void)?
    let onCopy: () -> Void
    @State private var revealed = false

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(label).font(.caption).foregroundStyle(.secondary)
                Text(secret && !revealed ? String(repeating: "•", count: 10) : value)
                    .font(secret ? .system(.body, design: .monospaced) : .body)
                    .lineLimit(revealed || !secret ? 6 : 1)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 4)
            if secret {
                Button { revealed.toggle() } label: { Image(systemName: revealed ? "eye.slash" : "eye") }
                    .accessibilityLabel(revealed ? "Hide" : "Show")
            }
            if let onType {
                Button(action: onType) { Image(systemName: "keyboard") }.accessibilityLabel("Type \(label)")
            }
            Button(action: onCopy) { Image(systemName: "doc.on.doc") }.accessibilityLabel("Copy \(label)")
        }
        .buttonStyle(.borderless)
        .tint(.hopPurple)
    }
}

/// A live one-time code with the seconds it has left.
struct CodeRow: View {
    let totp: TOTP
    let onType: () -> Void
    let onCopy: () -> Void

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { timeline in
            let code = totp.code(at: timeline.date)
            let left = totp.secondsRemaining(at: timeline.date)
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("one-time code").font(.caption).foregroundStyle(.secondary)
                    Text(code.prefix(code.count / 2) + " " + code.suffix(code.count - code.count / 2))
                        .font(.system(.title3, design: .monospaced).weight(.semibold))
                        .foregroundStyle(left <= 5 ? Color.red : Color.primary)
                }
                Spacer(minLength: 4)
                ZStack {
                    Circle().stroke(Color.secondary.opacity(0.25), lineWidth: 3)
                    Circle().trim(from: 0, to: CGFloat(left) / CGFloat(totp.period))
                        .stroke(left <= 5 ? Color.red : Color.hopCyan, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                    Text("\(left)").font(.system(size: 11, weight: .bold, design: .rounded)).monospacedDigit()
                }
                .frame(width: 28, height: 28)
                Button(action: onType) { Image(systemName: "keyboard") }.accessibilityLabel("Type the code")
                Button(action: onCopy) { Image(systemName: "doc.on.doc") }.accessibilityLabel("Copy the code")
            }
            .buttonStyle(.borderless)
            .tint(.hopPurple)
        }
    }
}

// MARK: - Editing

struct ItemEditView: View {
    @EnvironmentObject var vault: VaultSession
    @Environment(\.dismiss) private var dismiss
    @State private var draft: VaultItem
    @State private var websites: [String]
    @State private var showPassword = false
    @State private var scanning = false
    /// A scanned setup link waiting for the user to agree to replace the secret already there.
    @State private var scanned: String?
    private let original: VaultItem?

    init(item: VaultItem?) {
        original = item
        let start = item ?? VaultItem(title: "")
        _draft = State(initialValue: start)
        _websites = State(initialValue: start.urls.isEmpty ? [""] : start.urls.map(\.url))
    }

    private var codeProblem: String? {
        draft.totp.isEmpty || TOTP(draft.totp) != nil ? nil : "That is not a one-time code secret or otpauth:// link."
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Title", text: $draft.title)
                    TextField("Vault", text: $draft.vault)
                    Toggle("Favourite", isOn: $draft.favorite)
                }
                Section {
                    TextField("Username", text: $draft.username)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.emailAddress)
                    HStack {
                        Group {
                            if showPassword { TextField("Password", text: $draft.password) }
                            else { SecureField("Password", text: $draft.password) }
                        }
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                        Button { showPassword.toggle() } label: { Image(systemName: showPassword ? "eye.slash" : "eye") }
                        Button {
                            draft.password = PasswordGenerator().generate()
                            showPassword = true
                        } label: { Image(systemName: "dice") }
                            .accessibilityLabel("Generate a password")
                    }
                    .buttonStyle(.borderless)
                    HStack {
                        TextField("One-time code secret or otpauth:// link", text: $draft.totp)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                        Button { scanning = true } label: { Image(systemName: "qrcode.viewfinder") }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Scan a setup QR code")
                    }
                } header: {
                    Text("Sign-in")
                } footer: {
                    if let codeProblem { Text(codeProblem).foregroundStyle(.red) }
                    else if let totp = TOTP(draft.totp) {
                        Text("One-time codes will be made on this phone\(totp.issuer.isEmpty ? "" : " for \(totp.issuer)"). The secret stays in the vault.")
                    } else { Text("Generated passwords are 20 letters and digits, which type the same on any keyboard layout. To keep a site's one-time codes here, scan the QR code from its two-step sign-in setup page.") }
                }
                Section("Websites") {
                    ForEach(websites.indices, id: \.self) { i in
                        TextField("https://example.com", text: $websites[i])
                            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    }
                    Button { websites.append("") } label: { Label("Add another", systemImage: "plus") }
                }
                ForEach($draft.sections) { $section in
                    Section {
                        ForEach($section.fields) { $field in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(field.title.isEmpty ? field.kind.rawValue : field.title)
                                    .font(.caption).foregroundStyle(.secondary)
                                TextField("", text: $field.value, axis: .vertical)
                                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                            }
                        }
                    } header: {
                        Text(section.title.isEmpty ? "Details" : section.title)
                    }
                }
                Section {
                    Toggle("Sign in without a tap", isOn: $draft.fillWithoutTap)
                } footer: {
                    Text("With this on, and \"Start sign-ins without a tap\" on in the vault settings, a paired browser can have this login typed as soon as you click its field. Leave it off for logins that matter: anything on the computer that can read the browser's files could then ask for this login.")
                }
                Section("Notes") { TextEditor(text: $draft.notes).frame(minHeight: 90) }
                if original != nil { Section { Toggle("Archived", isOn: $draft.archived) } }
            }
            .sheet(isPresented: $scanning) {
                QRScannerSheet { link in
                    // Replacing a secret makes the old codes stop for good: ask first.
                    if draft.totp.isEmpty { use(link) } else { scanned = link }
                }
            }
            .confirmationDialog("This item already has a one-time-code secret. Replace it with the scanned one?",
                                isPresented: Binding(get: { scanned != nil }, set: { if !$0 { scanned = nil } }), titleVisibility: .visible) {
                Button("Replace", role: .destructive) { if let link = scanned { use(link) } }
                Button("Keep the current one", role: .cancel) { scanned = nil }
            }
            .navigationTitle(original == nil ? "New login" : "Edit")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { save() }
                        .disabled(draft.title.trimmingCharacters(in: .whitespaces).isEmpty || codeProblem != nil)
                }
            }
        }
    }

    /// Takes a scanned setup link. A new item can take its name and account
    /// from it; websites are never taken from a QR code.
    private func use(_ link: String) {
        scanned = nil
        draft.setOneTimeCode(link)
        if let totp = TOTP(link) {
            if draft.title.isEmpty { draft.title = totp.issuer }
            if draft.username.isEmpty { draft.username = totp.account }
        }
    }

    private func save() {
        var item = draft
        item.title = item.title.trimmingCharacters(in: .whitespaces)
        item.vault = item.vault.trimmingCharacters(in: .whitespaces).isEmpty ? "Personal" : item.vault.trimmingCharacters(in: .whitespaces)
        item.totp = item.totp.trimmingCharacters(in: .whitespacesAndNewlines)
        // Keep the labels of websites that were not changed.
        let old = Dictionary(original?.urls.map { ($0.url, $0.label) } ?? [], uniquingKeysWith: { a, _ in a })
        item.urls = websites.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            .map { ItemURL(label: old[$0] ?? "", url: $0) }
        // A changed password goes into the history, newest last, ten at most.
        if let original, !original.password.isEmpty, original.password != item.password {
            item.passwordHistory.append(PasswordHistoryEntry(value: original.password, date: Date()))
            item.passwordHistory = Array(item.passwordHistory.suffix(10))
        }
        vault.save(item)
        dismiss()
    }
}
