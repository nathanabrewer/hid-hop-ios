/*
 * HID-HOP AutoFill
 *
 * The program iOS runs when a login is wanted in Safari or another app:
 * under the key button on the keyboard, or when a suggestion above the
 * keyboard is tapped. It opens the same vault the app uses, with Face ID,
 * and hands iOS one username and password (or one one-time code).
 *
 * It only reads the vault. Adding and changing logins happens in the app.
 */

import AuthenticationServices
import HIDHopVault
import LocalAuthentication
import SwiftUI

@MainActor
final class AutoFillModel: ObservableObject {
    enum Mode { case passwords, codes }
    enum Phase: Equatable {
        case unlocking
        /// Closed, with what to do about it when it is not just "use Face ID".
        case locked(String?)
        case ready
    }

    @Published private(set) var phase: Phase = .unlocking
    @Published private(set) var mode: Mode = .passwords
    @Published private(set) var suggested: [VaultItem] = []
    @Published var query = ""
    /// A login picked from the whole vault that is not saved for this place.
    @Published var confirming: VaultItem?

    private var all: [VaultItem] = []
    private var services: [String] = []
    private var record: String?
    private var store: VaultStore?
    private var asked = false

    var onPassword: (String, String) -> Void = { _, _ in }
    var onCode: (String) -> Void = { _ in }
    var onCancel: () -> Void = {}

    var place: String? { AutoFillMatcher.label(for: services) }
    private var field: FillField { mode == .codes ? .otp : .password }

    /// What to list: the logins for this place, or a search of the whole vault.
    var results: [VaultItem] {
        query.trimmingCharacters(in: .whitespaces).isEmpty ? suggested
            : VaultSearch.search(all.filter { $0.hasFillValue(field) }, query: query)
    }

    /// - Parameter record: the item iOS's suggestion stood for, when the
    ///   user tapped one above the keyboard.
    func begin(mode: Mode, services: [String], record: String? = nil) {
        self.mode = mode
        self.services = services
        self.record = record
        unlock()
    }

    func unlock() {
        guard !asked else { return }
        guard let directory = VaultHome.sharedDirectory else {
            phase = .locked("This copy of HID-HOP cannot reach the vault.")
            return
        }
        // Read-only: this program never writes to the vault, whatever state it finds it in.
        let store = VaultStore(directory: directory, readOnly: true, pins: KeychainPinStore())
        guard store.exists else {
            phase = .locked("Open the HID-HOP app once and create or unlock your vault. Then come back here.")
            return
        }
        // No Face ID prompt for a vault this version cannot open.
        guard !store.madeByNewerVersion else {
            phase = .locked("This vault was made by a newer version of HID-HOP. Update the app, then try again.")
            return
        }
        let group = VaultHome.keychainGroup
        if let wrapped = KeychainValue.get(service: VaultHome.keychainService, account: VaultHome.enclaveKeyAccount, group: group) {
            asked = true
            phase = .unlocking
            let context = LAContext()
            context.localizedFallbackTitle = ""          // Face ID or nothing, as in the app
            context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Fill a login from your vault") { approved, _ in
                DispatchQueue.main.async {
                    MainActor.assumeIsolated {
                        self.asked = false
                        guard approved else { self.phase = .locked(nil); return }
                        do {
                            try store.unlock(with: SecureEnclaveRecipientKey(dataRepresentation: wrapped, context: context))
                            self.opened(store)
                        } catch {
                            self.phase = .locked(Self.explain(error))
                        }
                    }
                }
            }
        } else {
            #if targetEnvironment(simulator)
            // The simulator has no Secure Enclave. This branch is not in a phone build.
            if let raw = KeychainValue.get(service: VaultHome.keychainService, account: VaultHome.softwareKeyAccount, group: group),
               let key = try? SoftwareRecipientKey(rawRepresentation: raw) {
                do { try store.unlock(with: key); opened(store) } catch { phase = .locked(Self.explain(error)) }
                return
            }
            #endif
            phase = .locked("Open the HID-HOP app and unlock your vault once, so that its key can be used here. Then come back.")
        }
    }

    private static func explain(_ error: Error) -> String {
        switch error as? VaultError {
        case .changeInProgress:
            return "A change to your vault is unfinished. Nothing is lost. Open the HID-HOP app and unlock the vault once, then come back."
        case .unreadable:
            return "The vault cannot be read until the phone is unlocked."
        case .tampered, .notTheVaultThisPhoneKnows, .damaged:
            return "The vault's files are not as this phone left them, so it was not opened here. Open the HID-HOP app to see why."
        default:
            return "This phone's key did not open the vault here. Open the HID-HOP app, unlock the vault, and try again."
        }
    }

    private func opened(_ store: VaultStore) {
        self.store = store
        all = store.items.filter { !$0.archived }
        suggested = AutoFillMatcher.logins(in: all, for: services, needing: field)
        // A suggestion above the keyboard was tapped: iOS showed the site and
        // the username there, and Face ID has just confirmed it.
        if let record, let item = all.first(where: { $0.id.uuidString == record }), item.hasFillValue(field) {
            deliver(item)
            return
        }
        phase = .ready
    }

    /// A tap on a login in the list. One saved for this place is filled. One
    /// found by searching the rest of the vault is the look-alike case, and
    /// is filled only after the user has been told so and agreed.
    func pick(_ item: VaultItem) {
        if suggested.contains(where: { $0.id == item.id }) { deliver(item) } else { confirming = item }
    }

    func deliver(_ item: VaultItem) {
        confirming = nil
        switch mode {
        case .passwords:
            onPassword(item.username, item.password)
        case .codes:
            guard let code = TOTP(item.totp)?.code() else { return }
            onCode(code)
        }
        store?.lock()
    }

    func cancel() {
        store?.lock()
        onCancel()
    }
}

struct AutoFillView: View {
    @ObservedObject var model: AutoFillModel
    private let accent = Color(red: 0.6, green: 0.2, blue: 0.8)

    var body: some View {
        NavigationStack {
            Group {
                switch model.phase {
                case .unlocking:
                    ProgressView("Opening your vault")
                case .locked(let message):
                    VStack(spacing: 16) {
                        Image(systemName: "lock.fill").font(.system(size: 44)).foregroundStyle(accent)
                        if let message {
                            Text(message).multilineTextAlignment(.center).foregroundStyle(.secondary).padding(.horizontal, 30)
                        } else {
                            Button { model.unlock() } label: { Label("Unlock with Face ID", systemImage: "faceid").font(.headline).padding(6) }
                                .buttonStyle(.borderedProminent).tint(accent)
                        }
                    }
                case .ready:
                    list
                }
            }
            .navigationTitle(model.mode == .codes ? "One-time code" : "HID-HOP")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { model.cancel() } } }
        }
        .tint(accent)
    }

    private var list: some View {
        List {
            Section {
                if model.results.isEmpty {
                    Text(model.query.isEmpty ? "No login in your vault is saved for this. Search to pick one yourself."
                         : "Nothing in your vault matches.")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                ForEach(model.results) { item in
                    Button { model.pick(item) } label: { row(item) }
                }
            } header: {
                Text(model.query.isEmpty ? (model.place.map { "For \($0)" } ?? "Suggested") : "In your vault")
            }
        }
        .searchable(text: $model.query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search the vault")
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .confirmationDialog("Check where you are first", isPresented: Binding(get: { model.confirming != nil },
                                                                             set: { if !$0 { model.confirming = nil } }),
                            titleVisibility: .visible, presenting: model.confirming) { item in
            Button("Fill it anyway", role: .destructive) { model.deliver(item) }
            Button("Cancel", role: .cancel) { model.confirming = nil }
        } message: { item in
            Text("\(item.title) is saved for \(item.siteAddresses.first?.host ?? "another address"), not for \(model.place ?? "this app"). If this is a look-alike, filling here hands it your login.")
        }
    }

    private func row(_ item: VaultItem) -> some View {
        HStack(spacing: 12) {
            RoundedRectangle(cornerRadius: 9, style: .continuous).fill(accent.gradient).frame(width: 36, height: 36)
                .overlay { Text(String(item.title.prefix(1)).uppercased()).font(.system(size: 17, weight: .bold, design: .rounded)).foregroundStyle(.white) }
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title).font(.body.weight(.semibold)).foregroundStyle(.primary).lineLimit(1)
                Text([item.username, item.siteAddresses.first?.host ?? ""].filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.footnote).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            Image(systemName: model.mode == .codes ? "clock.fill" : "key.fill").foregroundStyle(accent)
        }
    }
}

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let model = AutoFillModel()
    private var wired = false

    private func wire() {
        guard !wired else { return }
        wired = true
        model.onPassword = { [weak self] user, password in
            self?.extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password),
                                                   completionHandler: nil)
        }
        model.onCode = { [weak self] code in
            if #available(iOS 18.0, *) {
                self?.extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
            }
        }
        model.onCancel = { [weak self] in self?.refuse(.userCanceled) }
    }

    private func refuse(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        wire()
        let host = UIHostingController(rootView: AutoFillView(model: model))
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(host.view)
        host.didMove(toParent: self)
    }

    /// The key button on the keyboard: show the logins for this page or app.
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        wire()
        model.begin(mode: .passwords, services: serviceIdentifiers.map(\.identifier))
    }

    @available(iOS 18.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        wire()
        model.begin(mode: .codes, services: serviceIdentifiers.map(\.identifier))
    }

    /// A suggestion above the keyboard was tapped. The vault opens with Face
    /// ID, which needs the screen, so iOS is told to bring this up.
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        refuse(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        wire()
        var mode = AutoFillModel.Mode.passwords
        if #available(iOS 18.0, *), credentialRequest.type == .oneTimeCode { mode = .codes }
        let identity = credentialRequest.credentialIdentity
        model.begin(mode: mode, services: [identity.serviceIdentifier.identifier], record: identity.recordIdentifier)
    }

    override func prepareInterfaceForExtensionConfiguration() {
        extensionContext.completeExtensionConfigurationRequest()
    }
}
