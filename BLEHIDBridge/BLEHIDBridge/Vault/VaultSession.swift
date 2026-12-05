/*
 * HID-HOP - Vault session
 *
 * Everything the app does with the password vault: opening it with Face ID,
 * keeping it in memory while unlocked, typing from it through the dongle, and
 * acting on what a paired browser says about the focused login field.
 */

import AuthenticationServices
import CryptoKit
import Combine
import Foundation
import HIDHopVault
import LocalAuthentication
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import UserNotifications

/// A short message shown over the vault for a moment.
struct VaultNotice: Identifiable, Equatable {
    let id = UUID()
    var text: String
    var isError = false
}

/// The login field a paired browser has focus in right now.
struct BrowserFocus: Equatable {
    var context: ResolvedContext
    var pairingName: String
    var decision: FillDecision
    /// Why a matching field is being offered and not typed, when it is.
    var hold: FillPlanner.Hold?
    var expiresAt: Date

    var itemIDs: [UUID] { context.matches.map(\.itemID) }
    func match(for item: UUID) -> ContextMatch? { context.matches.first { $0.itemID == item } }
}

/// A fill the user asked for that goes against what the browser reports. It
/// is typed only after they have read why and said so again.
struct FillConfirmation: Identifiable {
    let id = UUID()
    let item: VaultItem
    let field: FillField
    let message: String
}

@MainActor
final class VaultSession: ObservableObject {
    static let shared = VaultSession()

    enum State { case noVault, locked, unlocked }

    @Published private(set) var state: State = .noVault
    @Published private(set) var items: [VaultItem] = []
    @Published private(set) var browser: BrowserFocus?
    @Published private(set) var pairings: [ContextPairing] = []
    /// Everything that can open the vault: this phone's key, recovery codes, dongle keys.
    @Published private(set) var openers: [KeyWrap] = []
    @Published private(set) var unlocking = false
    /// The item and field being typed right now.
    @Published private(set) var typing: (item: UUID, field: FillField)?
    @Published var notice: VaultNotice?
    @Published var unlockError: String?
    @Published var confirmation: FillConfirmation?
    /// A file handed to the app to import (AirDrop, Files, "Open in").
    @Published var pendingImportURL: URL?
    /// A one-time-code setup link handed to the app, waiting for the user to say which login it is for.
    @Published var pendingSetupLink: String?
    /// When a setup link last reached the app, which is the only evidence that iOS sends them here.
    @Published private(set) var codesConfirmedAt: Date?
    /// The user's own note that other password apps are switched off. iOS does not let the app see this.
    @Published var otherProvidersOff = false { didSet { defaults.set(otherProvidersOff, forKey: Keys.othersOff) } }
    @Published var setupPromptDismissed = false { didSet { defaults.set(setupPromptDismissed, forKey: Keys.setupDismissed) } }

    // Settings
    @Published var automaticFill: Bool { didSet { defaults.set(automaticFill, forKey: Keys.automatic); syncPolicy() } }
    @Published var tabToPassword: Bool { didSet { defaults.set(tabToPassword, forKey: Keys.tab); syncPolicy() } }
    /// Press Enter after a field typed for a sign-in, once the browser confirms it is safe to.
    @Published var pressEnter: Bool { didSet { defaults.set(pressEnter, forKey: Keys.enter); if !pressEnter { submitGate.disarm() } } }
    /// Let iOS suggest this vault's logins above the keyboard.
    @Published var suggestOnKeyboard: Bool { didSet { defaults.set(suggestOnKeyboard, forKey: Keys.suggest); refreshAutoFill() } }
    /// Whether HID-HOP is switched on as a password provider in iOS Settings.
    @Published private(set) var autoFillEnabled = false
    /// Minutes in the background before the vault locks. 0 locks at once.
    @Published var lockAfterMinutes: Int { didSet { defaults.set(lockAfterMinutes, forKey: Keys.lockAfter) } }
    /// A backup is asked for after a restore, an adoption or a change to the codes.
    @Published var backupAsked = false { didSet { defaults.set(backupAsked, forKey: Keys.backupAsked) } }
    /// Backups made on this phone, kept in the Keychain on this device only.
    @Published private(set) var backupRecords: [BackupRecord] = []
    /// Folders (or files) moved out of a vault's way, found beside the
    /// vault's folders and described by what set them aside: a restore,
    /// finished or not, or the move to the shared folder. Each is kept until
    /// the person using the phone removes it; only what a finished restore set aside is
    /// offered for removal, and only once the restored vault has been opened
    /// with Face ID again (`setAsideRemovable`).
    @Published private(set) var setAside: [VaultBackup.SetAsideCopy] = []
    @Published private(set) var setAsideRemovable = false

    private enum Keys {
        static let automatic = "vaultAutomaticFill", tab = "vaultTabToPassword", enter = "vaultPressEnter"
        static let suggest = "vaultKeyboardSuggestions"
        static let codesConfirmed = "vaultCodesConfirmedAt", othersOff = "vaultOtherProvidersOff"
        static let setupDismissed = "vaultSetupPromptDismissed"
        static let lockAfter = "vaultLockAfterMinutes", deviceID = "vaultDeviceID", counters = "vaultPairingCounters"
        static let backupAsked = "vaultBackupAsked"
        /// The entry id this phone had before a restore, an adoption or a key
        /// change began, kept until the new key has become the phone's key or
        /// been deleted. (The stored name predates adoption and key changes
        /// using it; it is kept so a value already stored is still found.)
        static let deviceIDBeforeRestore = "vaultDeviceIDBeforeRestore"
        static let service = "com.brewer.hidhop.vault"
        static let backups = "vault-backups"
        static let enclaveKey = "device-key-se", softwareKey = "device-key-soft", pairings = "browser-pairings"
        /// Where a restore, an adoption or a same-phone key change keeps its
        /// new key, beside the phone's key and not over it, until the change
        /// has returned. (Named for the restore, which used it first.)
        static let enclaveKeyWaiting = "device-key-se-restoring", softwareKeyWaiting = "device-key-soft-restoring"
    }

    /// With no message for this long, no field is taken to have focus. The
    /// browser repeats its message every second while one does.
    private var contextLifetime: TimeInterval = 2.5
    /// The part of a password typed before the browser has to confirm that
    /// it is arriving in the field the phone was told about.
    private static let probeLength = 4

    private let defaults = UserDefaults.standard
    private var store: VaultStore
    private var directory: URL
    /// Where the vault was kept before the AutoFill extension existed.
    private let legacyDirectory: URL
    /// The demo never touches the real vault, its key or the paired browsers.
    private let demo: Bool
    /// The demo's key lives in memory only.
    private var demoKey: SoftwareRecipientKey?
    private var index = MatchIndex()
    private var planner = FillPlanner()
    private var submitGate = SubmitGate()
    /// The field Enter was last pressed in, watched for the page changing it by itself.
    private var enterWatch: (element: UInt16, tab: UInt16)?
    /// The last password typed under an approval, for tying a texted code to its sign-in.
    private var lastPassword: (item: UUID, pairing: UUID, tab: UInt16, at: Date)?
    /// Elements a texted code has gone into: one code per field.
    private var messageCodeElements: Set<UInt16> = []
    /// The account name in the made-up setup code sent by "Check it".
    private var codesCheckMarker: String?
    private var reassembler = ContextReassembler()
    private var clockOffsets: [UUID: ClockOffset] = [:]
    private var typeAbort: TypeAbort?
    private var typingElement: UInt16?
    private var landing: (element: UInt16, timeout: DispatchWorkItem, done: (Bool) -> Void)?
    private var lastChange: (element: UInt16, at: Date)?
    private var backgroundedAt: Date?
    private var expiry: DispatchWorkItem?
    private var noticeTimer: DispatchWorkItem?
    private var notifiedElement: UInt16?
    /// A notification tap approved a sign-in for this element; it runs once the vault is open.
    private var approvedElement: UInt16?
    /// From an adoption's Face ID prompt to its result. The vault's folder is
    /// not moved then: the adoption works on the store it opened.
    private var adoptionUnderWay = false
    private var observers: [NSObjectProtocol] = []

    private var ble: BLEManager { BLEManager.shared }

    private init() {
        // The demo is for the simulator. On a phone the launch argument does
        // nothing, so it can never be pointed at the real vault's key.
        #if targetEnvironment(simulator)
        let demo = ProcessInfo.processInfo.arguments.contains("-vaultDemo")
        #else
        let demo = false
        #endif
        self.demo = demo
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        legacyDirectory = base.appendingPathComponent("Vault", isDirectory: true)
        if demo {
            directory = base.appendingPathComponent("VaultDemo", isDirectory: true)
            try? FileManager.default.removeItem(at: directory)
        } else {
            #if DEBUG && targetEnvironment(simulator)
            if ProcessInfo.processInfo.arguments.contains("-vaultSeedLegacy") { Self.seedLegacyVault(at: legacyDirectory) }
            #endif
            directory = Self.home(legacy: legacyDirectory)
        }
        store = VaultStore(directory: directory, pins: demo ? nil : KeychainPinStore())

        automaticFill = defaults.bool(forKey: Keys.automatic)
        tabToPassword = defaults.object(forKey: Keys.tab) as? Bool ?? true
        // Off unless chosen: suggestions put a list of sites and usernames in iOS's hands, outside the vault.
        suggestOnKeyboard = defaults.object(forKey: Keys.suggest) as? Bool ?? false
        otherProvidersOff = defaults.bool(forKey: Keys.othersOff)
        setupPromptDismissed = defaults.bool(forKey: Keys.setupDismissed)
        codesConfirmedAt = defaults.object(forKey: Keys.codesConfirmed) as? Date
        pressEnter = defaults.object(forKey: Keys.enter) as? Bool ?? true
        // Locks on leaving the app unless a longer time is chosen.
        lockAfterMinutes = defaults.object(forKey: Keys.lockAfter) as? Int ?? 0
        backupAsked = defaults.bool(forKey: Keys.backupAsked)
        if !demo { loadBackupRecords() }
        syncPolicy()

        if !demo { removeRestoreLeftovers() }
        state = store.exists ? .locked : .noVault
        openers = store.wraps
        if !demo { loadPairings() }
        shareDeviceKey()
        refreshAutoFill()
        if let data = try? Data(contentsOf: indexURL), let saved = try? JSONDecoder().decode(MatchIndex.self, from: data) {
            index = saved
        }

        BrowserRelay.lineHandler = { [weak self] line, dongle in self?.receive(line: line, dongle: dongle) }
        BrowserRelay.notificationTapped = { [weak self] in self?.notificationTapped() }
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.didEnterBackground() }
        })
        observers.append(center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.didBecomeActive() }
        })
        #if DEBUG
        if demo { seedDemo() }
        #endif
    }

    private var deviceID: String {
        if let id = defaults.string(forKey: Keys.deviceID) { return id }
        let id = UUID().uuidString
        defaults.set(id, forKey: Keys.deviceID)
        return id
    }

    private var indexURL: URL { directory.appendingPathComponent("match-index.json") }
    private var appIsActive: Bool { UIApplication.shared.applicationState == .active }
    var isReady: Bool { state == .unlocked && appIsActive }
    var canType: Bool { ble.isConnected && ble.isAuthenticated }

    private func syncPolicy() {
        planner.policy.automatic = automaticFill
        planner.policy.tabToPassword = tabToPassword
    }

    // MARK: - Notices

    func say(_ text: String, error: Bool = false) {
        notice = VaultNotice(text: text, isError: error)
        noticeTimer?.cancel()
        let shown = notice?.id
        let work = DispatchWorkItem { [weak self] in if self?.notice?.id == shown { self?.notice = nil } }
        noticeTimer = work
        DispatchQueue.main.asyncAfter(deadline: .now() + (error ? 5 : 2.2), execute: work)
        UINotificationFeedbackGenerator().notificationOccurred(error ? .error : .success)
    }

    // MARK: - Where the vault lives

    /// The vault's folder: the container this app shares with its AutoFill
    /// extension. A vault made before the extension existed is moved there
    /// once. The move copies, checks the copy byte for byte, and only then
    /// removes the original; if anything about it fails the vault stays
    /// where it was and is used from there.
    private static func home(legacy: URL) -> URL {
        guard let shared = VaultHome.sharedDirectory else { return legacy }
        if case .failed = VaultMigration.move(from: legacy, to: shared) { return legacy }
        return shared
    }

    #if DEBUG && targetEnvironment(simulator)
    /// Simulator only: leaves a vault where builds before the AutoFill
    /// extension kept it, with its key stored the way they stored it, so the
    /// one-time move can be watched end to end. Does nothing when a vault is
    /// already at either place.
    private static func seedLegacyVault(at legacy: URL) {
        let store = VaultStore(directory: legacy)
        guard !store.exists, VaultHome.sharedDirectory.map({ !VaultStore(directory: $0).exists }) ?? true else { return }
        let defaults = UserDefaults.standard
        let id = defaults.string(forKey: Keys.deviceID) ?? UUID().uuidString
        defaults.set(id, forKey: Keys.deviceID)
        let key = SoftwareRecipientKey()
        KeychainValue.delete(service: Keys.service, account: Keys.softwareKey)
        KeychainValue.set(key.key.rawRepresentation, service: Keys.service, account: Keys.softwareKey, access: .whenUnlocked)
        _ = try? store.create(deviceKey: key, deviceID: id, deviceName: "Simulator")
        try? store.save([VaultItem(title: "Moved login", urls: [ItemURL(url: "https://example.com")],
                                   username: "moved@example.com", password: "moved-with-the-vault")])
    }
    #endif

    /// The move cannot happen while the phone is locked (the files cannot be
    /// read then), which is the case when iOS starts the app in the
    /// background for the dongle. It is tried again whenever the app comes to
    /// the front with the vault closed. Not while a copy is open for
    /// adoption or an adoption is under way: replacing the store then would
    /// end the adoption with no word to the owner.
    private func adoptSharedHome() {
        guard !demo, directory == legacyDirectory, state != .unlocked, !store.needsAdoption, !adoptionUnderWay else { return }
        let home = Self.home(legacy: legacyDirectory)
        guard home != directory else { return }
        useHome(home)
    }

    /// Makes `home` the vault's folder and reads it afresh.
    private func useHome(_ home: URL) {
        directory = home
        store = VaultStore(directory: home, pins: KeychainPinStore())
        state = store.exists ? .locked : .noVault
        openers = store.wraps
        if let data = try? Data(contentsOf: indexURL), let saved = try? JSONDecoder().decode(MatchIndex.self, from: data) { index = saved }
    }

    // MARK: - This phone's key

    private func storedKey(_ account: String) -> Data? {
        if let group = VaultHome.keychainGroup,
           let data = KeychainValue.get(service: Keys.service, account: account, group: group) { return data }
        return KeychainValue.get(service: Keys.service, account: account)
    }

    /// Like `storedKey`, but a key that is there and cannot be read throws:
    /// that is never taken for no key.
    private func readStoredKey(_ account: String) throws -> Data? {
        if let group = VaultHome.keychainGroup,
           let data = try KeychainValue.read(service: Keys.service, account: account, group: group) { return data }
        return try KeychainValue.read(service: Keys.service, account: account)
    }

    @discardableResult
    private func storeKey(_ data: Data, account: String) -> Bool {
        KeychainValue.delete(service: Keys.service, account: account)        // every copy of the old one
        if let group = VaultHome.keychainGroup,
           KeychainValue.set(data, service: Keys.service, account: account, access: .whenUnlocked, group: group) { return true }
        return KeychainValue.set(data, service: Keys.service, account: account, access: .whenUnlocked)
    }

    /// A key made for this phone and not stored yet.
    private struct NewPhoneKey {
        let key: VaultRecipientKey
        /// What the Keychain keeps: a Secure Enclave key's wrapped form, which
        /// only this phone's Secure Enclave can use, or in the simulator a
        /// software key's raw form.
        let stored: Data
        let enclave: Bool
        var account: String { enclave ? Keys.enclaveKey : Keys.softwareKey }
        var waitingAccount: String { enclave ? Keys.enclaveKeyWaiting : Keys.softwareKeyWaiting }
    }

    /// Makes `made` this phone's key.
    private func persist(_ made: NewPhoneKey) -> Bool { storeKey(made.stored, account: made.account) }

    /// The public half of a stored key, read without Face ID. Making a Secure
    /// Enclave key's handle from its stored form and reading its public half
    /// use no private-key operation; only key agreement is behind Face ID.
    /// The context also forbids any prompt, so a step that wanted one would
    /// fail here, never ask.
    private func publicKey(stored: Data, enclave: Bool) throws -> Data {
        if enclave {
            let context = LAContext()
            context.interactionNotAllowed = true
            return try SecureEnclaveRecipientKey(dataRepresentation: stored, context: context).publicKey
        }
        #if targetEnvironment(simulator)
        return try SoftwareRecipientKey(rawRepresentation: stored).publicKey
        #else
        throw VaultError.wrongKey
        #endif
    }

    /// The public half of the key this phone holds now, or nil when it holds
    /// none. Throws when one is there and cannot be read.
    private func currentPublicKey() throws -> Data? {
        if let data = try readStoredKey(Keys.enclaveKey) { return try publicKey(stored: data, enclave: true) }
        #if targetEnvironment(simulator)
        if let raw = try readStoredKey(Keys.softwareKey) { return try publicKey(stored: raw, enclave: false) }
        #endif
        return nil
    }

    /// A restore, an adoption and a same-phone key change each store their
    /// new key beside this phone's key, under a name of its own, before the
    /// change can write anything, and make it the phone's key only once the
    /// change has returned (`promote`). From the moment a key change's
    /// journal is written the change is decided, and the vault's next open
    /// carries it out even if the call that started it failed, so a key
    /// left waiting is settled from what is on disk, read without a key
    /// (`VaultBackup.listing(ofWaitingKey:in:)`):
    /// - listed by a vault in place: it becomes the phone's key;
    /// - listed by a pending key change, which the next open carries out:
    ///   it stays waiting, and is settled again after that open; the
    ///   phone's earlier entry id is put back, so the key the phone holds
    ///   now can still open the vault (and carry the change out);
    /// - listed nowhere: it is deleted and the earlier entry id put back;
    /// - a header or key-change file that cannot be read: left for later.
    ///
    /// Called where restore leftovers are cleared, after an open, and after
    /// a change that failed: while protected data is available, and never
    /// during a restore, which runs start to finish on the main thread.
    /// Returns whether a waiting key became the phone's key.
    @discardableResult
    private func settleWaitingKey() -> Bool {
        var promoted = false
        for enclave in [true, false] {
            let waiting = enclave ? Keys.enclaveKeyWaiting : Keys.softwareKeyWaiting
            guard let stored = try? readStoredKey(waiting),
                  let key = try? publicKey(stored: stored, enclave: enclave) else { continue }
            switch VaultBackup.listing(ofWaitingKey: key, in: vaultFolders) {
            case .inPlace(let memberID):
                guard storeKey(stored, account: enclave ? Keys.enclaveKey : Keys.softwareKey) else { continue }
                KeychainValue.delete(service: Keys.service, account: waiting)
                defaults.set(memberID, forKey: Keys.deviceID)
                defaults.removeObject(forKey: Keys.deviceIDBeforeRestore)
                promoted = true
            case .inPendingChange:
                putBackEntryID()
            case .notListed:
                KeychainValue.delete(service: Keys.service, account: waiting)
                putBackEntryID()
            case .unknown:
                continue
            }
        }
        return promoted
    }

    /// The entry id this phone had before the change that made a waiting
    /// key, if one was kept.
    private func putBackEntryID() {
        if let previous = defaults.string(forKey: Keys.deviceIDBeforeRestore) { defaults.set(previous, forKey: Keys.deviceID) }
        defaults.removeObject(forKey: Keys.deviceIDBeforeRestore)
    }

    /// Stores `made` beside this phone's key, to wait for the change that
    /// gives it an entry, and gives this phone the entry id `id` for it.
    /// False when the key could not be stored; nothing is changed then.
    private func keepWaiting(_ made: NewPhoneKey, as id: String) -> Bool {
        let previousID = deviceID
        guard storeKey(made.stored, account: made.waitingAccount) else { return false }
        defaults.set(previousID, forKey: Keys.deviceIDBeforeRestore)
        defaults.set(id, forKey: Keys.deviceID)
        return true
    }

    /// Makes a waiting key the phone's key, once the change that lists it
    /// has returned. False when it could not be stored: it then stays
    /// waiting, and the next launch makes it the phone's key, since the
    /// vault in place lists it.
    private func promote(_ made: NewPhoneKey) -> Bool {
        guard persist(made) else { return false }
        KeychainValue.delete(service: Keys.service, account: made.waitingAccount)
        defaults.removeObject(forKey: Keys.deviceIDBeforeRestore)
        return true
    }

    /// Puts a copy of this phone's vault key where the AutoFill extension can
    /// read it. The key is a Secure Enclave key: what is stored is a wrapped
    /// form only this phone's Secure Enclave can use, and using it still
    /// takes Face ID, whichever program asks. The copy the app already had is
    /// left in place.
    private func shareDeviceKey() {
        guard !demo, let group = VaultHome.keychainGroup else { return }
        for account in [Keys.enclaveKey, Keys.softwareKey] {
            guard KeychainValue.get(service: Keys.service, account: account, group: group) == nil,
                  let data = KeychainValue.get(service: Keys.service, account: account) else { continue }
            KeychainValue.set(data, service: Keys.service, account: account, access: .whenUnlocked, group: group)
        }
    }

    /// This phone's Secure Enclave key. A key held in software exists only in
    /// builds for the simulator, which has no Secure Enclave: on a phone there
    /// is no code that would read or make one.
    private func loadDeviceKey(context: LAContext?) throws -> VaultRecipientKey {
        if demo, let demoKey { return demoKey }
        if let data = storedKey(Keys.enclaveKey) {
            return try SecureEnclaveRecipientKey(dataRepresentation: data, context: context)
        }
        #if targetEnvironment(simulator)
        if let raw = storedKey(Keys.softwareKey) { return try SoftwareRecipientKey(rawRepresentation: raw) }
        #endif
        throw VaultError.wrongKey
    }

    /// A new key for this phone, not stored yet. Storing comes second on
    /// purpose (`persist`): the vault is given the new key's entry first, so
    /// the key this phone already has is never replaced by one the vault
    /// does not know.
    private func newDeviceKey() throws -> NewPhoneKey {
        #if targetEnvironment(simulator)
        if !SecureEnclaveRecipientKey.isAvailable {
            let key = SoftwareRecipientKey()
            return NewPhoneKey(key: key, stored: key.key.rawRepresentation, enclave: false)
        }
        #endif
        let key = try SecureEnclaveRecipientKey.create()
        return NewPhoneKey(key: key, stored: key.dataRepresentation, enclave: true)
    }

    /// True only in the simulator. On a phone nothing skips Face ID.
    private var usesSoftwareKey: Bool {
        #if targetEnvironment(simulator)
        return demo || storedKey(Keys.enclaveKey) == nil
        #else
        return false
        #endif
    }

    private func explain(_ error: Error) -> String {
        switch error as? VaultError {
        case .unreadable:
            return "The vault cannot be read until the phone is unlocked. Try again."
        case .changeInProgress:
            return "A change to what opens the vault was interrupted. Nothing is lost. Try again: it is finished when the vault opens."
        case .damaged(let what):
            return "The vault's files are damaged: \(what). Nothing has been changed, and the copy from before the last change is kept beside it."
        case .tampered:
            return "The list of what opens this vault was changed outside the app, so the vault was not opened."
        case .newerFormat:
            // An open throws this only for a format this version cannot open;
            // a vault with fields it does not know opens and is not written.
            return "This vault was made by a newer version of HID-HOP, and this version cannot open it. Update the app to open it. Nothing was changed."
        case .pinUnreadable:
            return "This phone's record of its vault could not be read, so the vault was not opened. Unlock the phone and try again."
        case .unsealedCopy:
            return "These vault files cannot be checked: their list of what opens them is not sealed. Restore a backup instead."
        case .notTheVaultThisPhoneKnows:
            return "These are not the vault files this phone last opened. They are older, or a different vault. It was not opened."
        default:
            return "This phone's key no longer opens the vault. That happens when Face ID is set up again. Use your recovery code."
        }
    }

    // MARK: - AutoFill on this phone

    /// Tells iOS which sites this vault has logins for, so it can suggest
    /// them above the keyboard in Safari and in apps. iOS is given the site,
    /// the username and an item number: never a password or a code. Those
    /// are handed over by the AutoFill extension, after Face ID, one at a
    /// time. With suggestions switched off iOS is given nothing, and logins
    /// are still there under the keyboard's key button.
    func refreshAutoFill() {
        guard !demo else { return }
        let unlocked = state == .unlocked
        let suggest = suggestOnKeyboard
        let logins = unlocked ? items.filter { !$0.archived } : []
        ASCredentialIdentityStore.shared.getState { [weak self] storeState in
            let enabled = storeState.isEnabled
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.autoFillEnabled = enabled } }
            guard enabled else { return }
            if !suggest {
                ASCredentialIdentityStore.shared.removeAllCredentialIdentities(nil)
                return
            }
            guard unlocked else { return }       // what iOS already has stands until the vault is next open
            var identities: [any ASCredentialIdentity] = []
            for item in logins {
                let label = item.username.isEmpty ? item.title : item.username
                for address in item.siteAddresses {
                    let service = ASCredentialServiceIdentifier(identifier: address.named(address.hostWithPort), type: .URL)
                    if !item.password.isEmpty {
                        identities.append(ASPasswordCredentialIdentity(serviceIdentifier: service, user: label,
                                                                       recordIdentifier: item.id.uuidString))
                    }
                    if #available(iOS 18.0, *), TOTP(item.totp) != nil {
                        identities.append(ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: label,
                                                                          recordIdentifier: item.id.uuidString))
                    }
                }
            }
            ASCredentialIdentityStore.shared.replaceCredentialIdentities(identities)
        }
    }

    /// Asks iOS to make HID-HOP a password provider. iOS shows its own
    /// question, or its settings page on older versions.
    func turnOnAutoFill() {
        if #available(iOS 18.0, *) {
            ASSettingsHelper.requestToTurnOnCredentialProviderExtension { [weak self] _ in
                DispatchQueue.main.async { MainActor.assumeIsolated { self?.refreshAutoFill() } }
            }
        } else {
            ASSettingsHelper.openCredentialProviderAppSettings()
        }
    }

    /// The iOS page where apps to fill from are switched on and off.
    func openAutoFillSettings() { ASSettingsHelper.openCredentialProviderAppSettings() }

    /// The iOS page that chooses which app receives one-time-code setups.
    func openCodeAppSettings() { ASSettingsHelper.openVerificationCodeAppSettings() }

    // MARK: - One-time-code setup links

    /// A setup link reached the app. iOS sends these to the one app chosen
    /// under "Set Up Codes In", so its arrival is also how the app learns it
    /// is that app. The link is not saved here: it can come from any web
    /// page, so the user picks the login it belongs to first.
    func receiveSetupLink(_ url: URL) {
        let link = url.absoluteString
        guard TOTP.isSetupLink(link), let code = TOTP(link) else {
            say("That link is not a one-time-code setup.", error: true)
            return
        }
        codesConfirmedAt = Date()
        if !demo { defaults.set(codesConfirmedAt, forKey: Keys.codesConfirmed) }
        if let marker = codesCheckMarker, code.account == marker {
            codesCheckMarker = nil
            say("Setup codes come to HID-HOP.")
            return
        }
        guard state != .noVault else {
            say("Create your vault first, then set the code up again.", error: true)
            return
        }
        pendingSetupLink = link
    }

    /// Finds out whether iOS sends setup codes here, the only way an app can:
    /// by opening a made-up one and seeing whether it comes back.
    func checkCodesApp() {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        let secret = String((0..<32).map { _ in alphabet.randomElement()! })
        let marker = "check-" + UUID().uuidString.prefix(8).lowercased()
        codesCheckMarker = marker
        guard let url = URL(string: "otpauth://totp/HID-HOP%20check:\(marker)?secret=\(secret)&issuer=HID-HOP%20check") else { return }
        UIApplication.shared.open(url) { [weak self] opened in
            MainActor.assumeIsolated { if !opened { self?.say("iOS did not hand the setup code to any app.", error: true) } }
        }
    }

    /// Saves a setup link into `existing`, or into a new login named from the link.
    func saveSetupCode(_ link: String, into existing: VaultItem?) -> UUID? {
        guard state == .unlocked, TOTP.isSetupLink(link), let code = TOTP(link) else { return nil }
        var item = existing ?? VaultItem(title: code.issuer.isEmpty ? (code.account.isEmpty ? "New login" : code.account) : code.issuer,
                                         username: code.account)
        item.setOneTimeCode(link)
        save(item)
        return item.id
    }

    // MARK: - Create, unlock, lock

    /// Makes the vault and returns its recovery code, which is shown once.
    func createVault() throws -> String {
        // Never over a vault that is already here, whether or not it can be read right now.
        store.reload()
        guard !store.exists else {
            state = .locked
            throw VaultError.alreadyExists
        }
        let made = try newDeviceKey()
        let code = try store.create(deviceKey: made.key, deviceID: deviceID, deviceName: UIDevice.current.name)
        guard persist(made) else {
            try? store.destroy()       // seconds old, empty, and nothing on this phone could open it again
            throw VaultError.unsupported("this phone's key could not be stored")
        }
        didUnlock()
        return code
    }

    /// The vault on disk is in a format this version cannot open. Known
    /// from the header alone, so the lock screen says so instead of asking
    /// for Face ID, and offers nothing that would delete or replace it.
    var madeByNewerVersion: Bool { store.madeByNewerVersion }

    func unlock() {
        guard state == .locked, !unlocking else { return }
        // No Face ID prompt for a vault this version cannot open: the open
        // would fail after it, as if this phone's key were wrong.
        guard !store.madeByNewerVersion else {
            unlockError = explain(VaultError.newerFormat)
            return
        }
        unlocking = true
        unlockError = nil
        let context = LAContext()
        context.localizedFallbackTitle = ""      // Face ID or the recovery code, never the phone passcode
        let finish: (Bool) -> Void = { [weak self] approved in
            guard let self else { return }
            self.unlocking = false
            guard approved else { return }
            do {
                do {
                    try self.store.unlock(with: self.loadDeviceKey(context: context), deviceID: self.deviceID)
                } catch {
                    // The open may have carried out a key change that gives
                    // this phone a new key, kept waiting, and that no longer
                    // lists the key it used. Then that key is the phone's
                    // now, and is tried once, under the same Face ID check.
                    guard self.settleWaitingKey() else { throw error }
                    try self.store.unlock(with: self.loadDeviceKey(context: context), deviceID: self.deviceID)
                }
                self.settleWaitingKey()
                // A Face ID open after a restore is a later session's: what
                // the restore set aside may now be removed.
                if !self.setAside.isEmpty { self.setAsideRemovable = true }
                self.didUnlock()
            } catch {
                self.unlockError = self.explain(error)
            }
        }
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Open your vault") { ok, _ in
                DispatchQueue.main.async { finish(ok) }
            }
        } else if usesSoftwareKey {
            finish(true)
        } else {
            unlocking = false
            unlockError = "Face ID is off or not set up. Turn it on, or use your recovery code."
        }
    }

    enum RecoveryOutcome { case opened, needsAdoption, failed }

    /// Opens the vault with a recovery code.
    ///
    /// On a phone that knows this vault (Face ID was set up again), the vault
    /// opens and this phone is offered a new key. On a phone with no record
    /// of it, the files came from elsewhere, such as the phone's own backup:
    /// the vault opens for reading only and nothing is written until the
    /// owner adopts it (`adopt`), or restores a sealed backup instead.
    func unlock(recoveryCode: String) -> RecoveryOutcome {
        do {
            try store.unlock(recoveryCode: recoveryCode)
        } catch {
            store.lock()
            if (error as? VaultError) != .wrongKey { unlockError = explain(error) }
            return .failed
        }
        if store.needsAdoption { return .needsAdoption }
        // The open may have carried out a key change whose new key waits.
        settleWaitingKey()
        didUnlock()
        renewPhoneKey()
        return .opened
    }

    /// What a first open from a code found, for the adoption screen: the
    /// entries on the copy's list other than the code typed. None of them is
    /// carried over.
    func entriesNotCarriedOver(typed code: String) -> [KeyWrap] {
        let typed = recoveryEntryID(for: code)
        return store.wraps.filter { $0.memberID != typed }
    }

    var copyLogins: Int { store.items.count }

    private func recoveryEntryID(for code: String) -> String? {
        guard let secret = RecoveryCode.parse(code), let vaultID = store.vaultID,
              let key = try? RecoveryCode.recipientKey(secret: secret, vaultID: vaultID) else { return nil }
        return store.wraps.first { $0.kind == KeyWrap.recovery && $0.recipientPublicKey == key.publicKey }?.memberID
    }

    /// Leaves a first open without adopting it. Nothing was written.
    func cancelAdoption() {
        guard store.needsAdoption else { return }
        store.lock()
    }

    /// Makes the copy this phone's vault: one change of the vault's key,
    /// after which only this phone (a new key, under a new entry) and the
    /// codes typed now open it. Nothing else on the copy's list is kept: a
    /// copy's list cannot be proved to be the owner's.
    func adopt(recoveryCode: String, moreCodes: [String], done: @escaping (Bool) -> Void) {
        guard !adoptionUnderWay else { return }
        adoptionUnderWay = true
        makeConfirmedKey("Use this vault on this phone") { [weak self] made in
            guard let self else { return }
            defer { self.adoptionUnderWay = false }
            guard self.store.needsAdoption else { done(false); return }
            guard let made else {
                self.say("Face ID is needed to use this vault on this phone. Nothing was changed.", error: true)
                done(false)
                return
            }
            // A new entry id: the one in this app's settings may have come
            // with the phone's backup from another phone. The key waits
            // beside the phone's key from before the adoption can write its
            // journal: once that is written the adoption is decided, and the
            // next open carries it out even if this call fails.
            let id = UUID().uuidString
            guard self.keepWaiting(made, as: id) else {
                self.say("This phone's key could not be stored. Nothing was changed.", error: true)
                done(false)
                return
            }
            do {
                try self.store.adopt(deviceKey: made.key, deviceID: id, deviceName: UIDevice.current.name,
                                     recoveryCode: recoveryCode, moreCodes: moreCodes)
            } catch {
                // Kept only if a list on disk, in place or pending, has it.
                self.settleWaitingKey()
                self.say(self.explainChange(error), error: true)
                done(false)
                return
            }
            if self.promote(made) {
                self.say("This vault has a new key, held by this phone and the codes you typed.")
            } else {
                self.say("The vault is yours on this phone, but Face ID could not be set up for it yet. It is tried again when the app next starts. Keep your recovery code.",
                         error: true)
            }
            self.backupAsked = true
            self.didUnlock()
            done(true)
        }
    }

    /// After a recovery-code open on this phone: a new key for Face ID. The
    /// old key stopped working when Face ID was set up again, so its entry
    /// is removed in the same change, which gives the vault a new key.
    /// Confirmed with Face ID using the new key.
    private func renewPhoneKey() {
        makeConfirmedKey("Use Face ID for your vault again") { [weak self] made in
            guard let self, self.state == .unlocked else { return }
            guard let made else {
                self.say("The vault is open, but Face ID was not set up for it again. Next time, use your recovery code.", error: true)
                return
            }
            let id = UUID().uuidString
            let old = self.store.wraps.first { $0.kind == KeyWrap.device && $0.memberID == self.deviceID }
            // The key waits beside the phone's key from before the change
            // can write its journal, as for an adoption.
            guard self.keepWaiting(made, as: id) else {
                self.say("The vault is open, but Face ID could not be set up for it again. Next time, use your recovery code.", error: true)
                return
            }
            do {
                if let old {
                    try self.store.rekeyDevice(made.key, deviceID: id, deviceName: UIDevice.current.name, replacing: [old.memberID])
                } else {
                    try self.store.addDeviceWrap(made.key, deviceID: id, deviceName: UIDevice.current.name)
                }
            } catch {
                self.settleWaitingKey()
                self.say(self.explainChange(error), error: true)
                return
            }
            self.items = self.store.items
            self.openers = self.store.wraps
            self.rebuildIndex()
            guard self.promote(made) else {
                self.say("The vault is open, but Face ID could not be set up for it yet. It is tried again when the app next starts. Keep your recovery code.",
                         error: true)
                return
            }
            self.say(old == nil ? "Face ID opens the vault again."
                                : "Face ID opens the vault again. This phone's old entry was removed, and the vault has a new key.")
        }
    }

    /// A new key for this phone, made after Face ID and tried once inside the
    /// Secure Enclave under that same check, so it is known to work for the
    /// face that is enrolled now before anything is given to it. Nothing is
    /// stored here.
    private func makeConfirmedKey(_ reason: String, then done: @escaping (NewPhoneKey?) -> Void) {
        #if targetEnvironment(simulator)
        if !SecureEnclaveRecipientKey.isAvailable { done(try? newDeviceKey()); return }
        #endif
        let context = LAContext()
        context.localizedFallbackTitle = ""
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else { done(nil); return }
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { approved, _ in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    guard approved, let key = try? SecureEnclaveRecipientKey.create(context: context),
                          (try? key.sharedSecret(withEphemeral: P256.KeyAgreement.PrivateKey().publicKey.x963Representation)) != nil
                    else { done(nil); return }
                    done(NewPhoneKey(key: key, stored: key.dataRepresentation, enclave: true))
                }
            }
        }
    }

    private func didUnlock() {
        items = store.items
        openers = store.wraps
        state = .unlocked
        unlockError = nil
        rebuildIndex()
        shareDeviceKey()
        refreshAutoFill()
        reevaluate()
    }

    func lock() {
        store.lock()
        items = []
        planner.reset()
        submitGate.disarm()
        enterWatch = nil
        lastPassword = nil
        messageCodeElements = []
        typeAbort?.aborted = true
        approvedElement = nil
        confirmation = nil
        if state != .noVault { state = .locked }
    }

    // MARK: - Backups (docs/vault-backup.md)

    private static var appVersion: String {
        let info = Bundle.main.infoDictionary
        return "\(info?["CFBundleShortVersionString"] as? String ?? "?") (\(info?["CFBundleVersion"] as? String ?? "?"))"
    }

    /// Clears what a restore that stopped before its last step left: its
    /// staging folder, the pending record of a vault that never arrived, and
    /// its new key, which becomes this phone's key only if its vault is in
    /// place. Only while the phone is unlocked, when the vault's files can be
    /// seen for what they are.
    private func removeRestoreLeftovers() {
        guard UIApplication.shared.isProtectedDataAvailable else { return }
        VaultBackup.removeLeftovers(besides: vaultFolders, pins: KeychainPinStore())
        settleWaitingKey()
        refreshSetAside()
    }

    /// Reads again what is set aside beside the vault's folders.
    private func refreshSetAside() {
        setAside = demo ? [] : VaultBackup.setAsideCopies(besides: vaultFolders, pins: KeychainPinStore())
    }

    /// What the app says about something set aside. Only what a restore
    /// that did not finish set aside is called that; anything else is
    /// described neutrally, by what its header shows (read without a key).
    func describe(_ copy: VaultBackup.SetAsideCopy) -> String {
        var details: [String] = []
        if let made = copy.madeAt { details.append("made \(made.formatted(date: .abbreviated, time: .omitted))") }
        if let entries = copy.entries { details.append(entries == 1 ? "1 entry on its list" : "\(entries) entries on its list") }
        let detail = details.isEmpty ? "" : " (" + details.joined(separator: ", ") + ")"
        let when = copy.setAsideAt.map { ", set aside \($0.formatted(date: .abbreviated, time: .shortened))" } ?? ""
        switch copy.origin {
        case .unfinishedRestore:
            return "Vault files moved aside by a restore that did not finish\(detail)\(when)."
        case .finishedRestore, .move, .unknown:
            return details.isEmpty ? "Files set aside from a vault's folder\(when)." : "An earlier copy of a vault\(detail)\(when)."
        }
    }

    /// Every folder a vault can be in on this phone: the shared one and the
    /// one used before the AutoFill extension existed.
    private var vaultFolders: [URL] {
        var folders = [directory]
        for other in [legacyDirectory, VaultHome.sharedDirectory].compactMap({ $0 })
        where !folders.contains(where: { $0.standardizedFileURL == other.standardizedFileURL }) {
            folders.append(other)
        }
        return folders
    }

    private func loadBackupRecords() {
        backupRecords = KeychainValue.get(service: Keys.service, account: Keys.backups)
            .flatMap { try? JSONDecoder().decode([BackupRecord].self, from: $0) } ?? []
    }

    private func keep(_ record: BackupRecord) {
        backupRecords.append(record)
        if let data = try? JSONEncoder().encode(backupRecords) {
            KeychainValue.set(data, service: Keys.service, account: Keys.backups, access: .whenUnlocked)
        }
    }

    /// This vault's backups made on this phone, newest first.
    var backupsOfThisVault: [BackupRecord] {
        backupRecords.filter { $0.vaultID == store.vaultID }.sorted { $0.madeAt > $1.madeAt }
    }

    /// Whether a code on the list now restores some checked backup made here.
    func restorable(_ record: BackupRecord, by list: [KeyWrap]? = nil) -> Bool {
        record.checkedAt != nil && record.restorable(by: list ?? openers)
    }

    struct BackupResult {
        var ok: Bool
        var text: String
        var file: URL?
    }

    /// Makes a backup sealed with each of `codes`, writes it into `folder`
    /// (one the owner picked), reads it back from there and runs the full
    /// restore check on what came back with each code. Face ID first, as for
    /// any change to what can open the vault: a backup is a way in for every
    /// code that sealed it.
    func makeBackup(codes: [String], into folder: URL, done: @escaping (BackupResult) -> Void) {
        confirmOwner("Make a backup of your vault") { [weak self] in
            guard let self else { return }
            done(self.writeBackup(codes: codes, into: folder))
        }
    }

    private func writeBackup(codes: [String], into folder: URL) -> BackupResult {
        let made: (data: Data, record: BackupRecord)
        do {
            made = try store.makeBackup(recoveryCodes: codes, phoneName: UIDevice.current.name, appVersion: Self.appVersion)
        } catch {
            return BackupResult(ok: false, text: explainBackup(error))
        }
        let scoped = folder.startAccessingSecurityScopedResource()
        defer { if scoped { folder.stopAccessingSecurityScopedResource() } }
        let stamp = DateFormatter()
        stamp.locale = Locale(identifier: "en_US_POSIX")
        stamp.dateFormat = "yyyy-MM-dd HHmmss"
        let file = folder.appendingPathComponent("HID-HOP vault \(stamp.string(from: made.record.madeAt)).\(VaultBackup.fileExtension)")

        var failure: Error?
        var coordination: NSError?
        NSFileCoordinator().coordinate(writingItemAt: file, options: [], error: &coordination) { url in
            do { try made.data.write(to: url, options: [.withoutOverwriting]) } catch { failure = error }
        }
        if failure != nil || coordination != nil {
            return BackupResult(ok: false, text: "The backup could not be written to that folder. The vault was not changed.")
        }
        var readBack: Data?
        NSFileCoordinator().coordinate(readingItemAt: file, options: [.withoutChanges], error: &coordination) { url in
            readBack = try? Data(contentsOf: url)
        }
        let checked = readBack.map { data in
            codes.allSatisfy { (try? VaultBackup.check(data, recoveryCode: $0))?.backupID == made.record.backupID }
        } ?? false
        guard checked else {
            return BackupResult(ok: false, text: "The file in that folder did not read back as the backup that was made. Do not rely on it: delete it and make the backup again.",
                                file: file)
        }
        var record = made.record
        record.checkedAt = Date()
        keep(record)
        backupAsked = false
        return BackupResult(ok: true, text: "Written and read back on this phone. Sealed with \(record.codeNames.joined(separator: ", ")): any of them restores it.",
                            file: file)
    }

    enum UploadState { case uploaded, uploading, notInICloud }

    /// What the system says about the copy having left this phone. It knows
    /// only for iCloud Drive; for anything else the app cannot tell.
    func uploadState(of file: URL, in folder: URL) -> UploadState {
        let scoped = folder.startAccessingSecurityScopedResource()
        defer { if scoped { folder.stopAccessingSecurityScopedResource() } }
        var url = file
        url.removeAllCachedResourceValues()
        let values = try? url.resourceValues(forKeys: [.isUbiquitousItemKey, .ubiquitousItemIsUploadedKey])
        guard values?.isUbiquitousItem == true else { return .notInICloud }
        return values?.ubiquitousItemIsUploaded == true ? .uploaded : .uploading
    }

    struct CheckedBackup {
        let data: Data
        let summary: BackupSummary
        let warning: VaultBackup.Warning?
    }

    /// Opens a backup in memory with a code that sealed it. Writes nothing.
    func checkBackup(_ data: Data, code: String) throws -> CheckedBackup {
        let summary = try VaultBackup.check(data, recoveryCode: code)
        return CheckedBackup(data: data, summary: summary,
                             warning: demo ? nil : VaultBackup.warning(for: summary, pins: KeychainPinStore()))
    }

    /// A restore is offered on a phone with no vault it knows: none at all,
    /// or only files that came with the phone's own backup, which this phone
    /// has no record of and which the key it holds does not open. The rule is
    /// VaultKit's (`VaultBackup.checkRestorable`), the one `restore` applies
    /// itself. Anything that cannot be read is not taken for nothing there.
    var canRestoreHere: Bool { restoreRefusal == nil }

    /// Why a restore is not offered here, in plain words; nil when it is.
    /// The public half of this phone's key is read for it with no prompt
    /// allowed. A key that is there and cannot be read refuses the restore,
    /// since it may open a vault here; the rule is applied without it first,
    /// so a refusal that does not depend on the key is the one given.
    var restoreRefusal: String? {
        guard !demo else { return "Restoring a backup is not part of the demo." }
        guard state != .unlocked else { return "The vault is open on this phone, and a restore never replaces it." }
        var keyNow: Data?
        var keyUnreadable = false
        do { keyNow = try currentPublicKey() } catch { keyUnreadable = true }
        do {
            try VaultBackup.checkRestorable(into: directory, otherVaultFolders: Array(vaultFolders.dropFirst()),
                                            pins: KeychainPinStore(), currentDeviceKey: keyNow)
        } catch {
            return explainRestoreRefusal(error)
        }
        guard !keyUnreadable else {
            return "This phone's key could not be checked, so a restore is not offered: a restore never replaces a vault that key may open. If the phone was locked, unlock it and try again."
        }
        return nil
    }

    private func explainRestoreRefusal(_ error: Error) -> String {
        switch error as? VaultError {
        case .alreadyExists:
            return "A restore is offered only on a phone with no vault of its own, and this phone has one here."
        case .newerFormat:
            return "The vault files on this phone were made by a newer version of HID-HOP, and this version never moves them. Update the app."
        case .pinUnreadable:
            return "This phone's record of its vault could not be read, so a restore is not offered. Unlock the phone and try again."
        case .unreadable:
            return "Something on this phone could not be read, so a restore is not offered. Unlock the phone and try again."
        default:
            return "A restore is not offered on this phone right now."
        }
    }

    /// Restores a checked backup (§6). This phone's new key is made after
    /// Face ID and stored first, beside the key the phone holds now and not
    /// over it, so a stop once the vault is in place leaves a vault this
    /// phone can open and a failure leaves the phone's key as it was. It
    /// becomes the phone's key once the restore has returned. The restored
    /// vault has a new key, held by this phone, the code typed and the codes
    /// typed now, and the entries ticked; anything already in the vault's
    /// folder is moved aside.
    func restore(_ checked: CheckedBackup, code: String, moreCodes: [String], alsoKeep: Set<String>,
                 warningAccepted: Bool, done: @escaping (Bool) -> Void) {
        if let refusal = restoreRefusal {
            say(refusal, error: true)
            done(false)
            return
        }
        makeConfirmedKey("Restore your vault on this phone") { [weak self] made in
            guard let self else { return }
            guard let made else {
                self.say("Face ID is needed to restore the vault on this phone. Nothing was changed.", error: true)
                done(false)
                return
            }
            let keyNow: Data?
            do { keyNow = try self.currentPublicKey() } catch {
                self.say("This phone's key could not be read. Unlock the phone and try again. Nothing was changed.", error: true)
                done(false)
                return
            }
            guard self.storeKey(made.stored, account: made.waitingAccount) else {
                self.say("This phone's key could not be stored. Nothing was changed.", error: true)
                done(false)
                return
            }
            let previousID = self.deviceID, id = UUID().uuidString
            self.defaults.set(previousID, forKey: Keys.deviceIDBeforeRestore)
            self.defaults.set(id, forKey: Keys.deviceID)
            let restored: VaultBackup.Restored
            do {
                restored = try VaultBackup.restore(
                    checked.data, recoveryCode: code, into: self.directory,
                    otherVaultFolders: Array(self.vaultFolders.dropFirst()),
                    pins: KeychainPinStore(), currentDeviceKey: keyNow, deviceKey: made.key, deviceID: id,
                    deviceName: UIDevice.current.name, moreCodes: moreCodes, alsoKeep: alsoKeep,
                    acceptWarning: warningAccepted)
            } catch {
                KeychainValue.delete(service: Keys.service, account: made.waitingAccount)
                self.defaults.set(previousID, forKey: Keys.deviceID)
                self.defaults.removeObject(forKey: Keys.deviceIDBeforeRestore)
                self.say(self.explainBackup(error), error: true)
                done(false)
                return
            }
            // The restore is done: its key becomes this phone's key. If that
            // cannot be stored now, it stays waiting and the next launch
            // makes it the phone's key, since the vault in place lists it.
            let promoted = self.persist(made)
            if promoted {
                KeychainValue.delete(service: Keys.service, account: made.waitingAccount)
                self.defaults.removeObject(forKey: Keys.deviceIDBeforeRestore)
            }
            self.store = restored.store
            self.refreshSetAside()
            self.setAsideRemovable = false
            self.backupAsked = true
            self.unlockError = nil
            self.didUnlock()
            if promoted {
                self.say("Restored. The vault has a new key, held by this phone and the codes you typed.")
            } else {
                self.say("Restored, but Face ID could not be set up for it yet. It is tried again when the app next starts. Keep your recovery code.",
                         error: true)
            }
            done(true)
        }
    }

    /// Puts back a folder set aside, when nothing is in its place (a restore
    /// that stopped between its set-aside and its rename, or a vault deleted
    /// since). VaultKit first clears what a stopped restore left, and
    /// refuses when anything is in the place, or while a restore that did
    /// not finish is still recorded with no vault in place. The vault is
    /// then read afresh and opens as any vault found here does: Face ID with
    /// this phone's key and pin, or a recovery code.
    func putBack(_ aside: URL) {
        guard !demo, state == .noVault else { return }
        do {
            try VaultBackup.putBack(aside, besides: vaultFolders, pins: KeychainPinStore())
        } catch {
            say(explainPutBack(error), error: true)
            refreshSetAside()
            return
        }
        // The same choice of folder as at launch: a vault put back in the
        // earlier folder is moved to the shared one, copied and checked first.
        useHome(Self.home(legacy: legacyDirectory))
        refreshSetAside()
        say(state == .noVault ? "Put back. The app looks for the vault again the next time it starts."
                              : "Put back, unchanged. Open the vault with Face ID or a recovery code.")
    }

    private func explainPutBack(_ error: Error) -> String {
        switch error as? VaultError {
        case .alreadyExists:
            return "Something is already where those files would go, so nothing was moved."
        case .restoreUnfinished:
            return "This phone still has a record of a restore that did not finish, and files are not put back while it does. Nothing was moved. Restoring a backup replaces that record; these files stay set aside, unchanged."
        case .pinUnreadable:
            return "This phone's record of its vault could not be read. Unlock the phone and try again. Nothing was moved."
        default:
            return "Those files could not be put back. Nothing was moved."
        }
    }

    /// Whether something a finished restore set aside is here, which is all
    /// the app ever offers to remove.
    var restoreLeftCopies: Bool { setAside.contains { $0.origin == .finishedRestore } }

    /// Removes what a finished restore set aside, once the restored vault
    /// has opened with Face ID in a later session. Asks for Face ID again.
    /// Nothing else set aside is removed: a restore that did not finish may
    /// have set aside the only copy of a vault, and what the folder move set
    /// aside, or a folder with no marker, is not the app's to judge.
    func removeSetAside() {
        guard setAsideRemovable else { return }
        confirmOwner("Remove the copy set aside by the restore") { [weak self] in
            guard let self else { return }
            self.refreshSetAside()
            for copy in self.setAside where copy.origin == .finishedRestore && copy.url.lastPathComponent.contains(".aside-") {
                try? FileManager.default.removeItem(at: copy.url)
            }
            self.refreshSetAside()
            self.setAsideRemovable = false
            let left = self.restoreLeftCopies
            self.say(left ? "Some of what the restore set aside could not be removed." : "What the restore set aside was removed.",
                     error: left)
        }
    }

    func explainBackup(_ error: Error) -> String {
        switch error as? VaultError {
        case .notSealedByThisCode:
            return "This code did not seal this backup. Only a code typed when the backup was made opens it."
        case .wrongKey:
            return "Every code must be one of this vault's recovery codes. Check each character."
        case .changeInProgress:
            return "A change to what opens the vault is unfinished. Open the vault again to finish it, then make the backup."
        case .newerFormat:
            return "This vault was changed by a newer version of HID-HOP. Update the app first."
        case .olderThanThisPhone:
            return "This backup is older than the vault this phone last had."
        case .notTheVaultThisPhoneKnows:
            return "This backup is of a different vault from the one this phone last had."
        case .alreadyExists:
            return "This phone has a vault. A backup is restored onto a phone without one."
        case .tampered, .damaged:
            return "This file is not a backup this app can trust: it was changed, cut short or damaged. Nothing was written."
        case .pinUnreadable:
            return "This phone's record of its vault could not be read. Unlock the phone and try again. Nothing was changed."
        case .unreadable:
            return "Something on this phone could not be read, so nothing was moved or written. Unlock the phone and try again."
        case .unsupported(let why):
            return "It could not be done: \(why). Nothing was written."
        default:
            return "It could not be done. Nothing was written."
        }
    }

    // MARK: - What opens the vault

    /// This phone's entry on the vault's list.
    var thisPhoneID: String { deviceID }

    /// Changing what can open the vault asks for Face ID again, even with the
    /// vault already open. Someone holding the unlocked phone for a minute
    /// must not be able to add a way in for themselves, or take the owner's away.
    ///
    /// Face ID saying yes is not taken as proof. The Secure Enclave is asked
    /// to use this phone's vault key for the person just checked, and the
    /// result has to lead to the vault's key. A face added to the phone after
    /// the vault was opened fails that: adding one invalidates the key.
    private func confirmOwner(_ reason: String, then action: @escaping () -> Void) {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        let proceed: () -> Void = { [weak self] in
            guard let self, self.state == .unlocked else { return }
            guard let key = try? self.loadDeviceKey(context: context), self.store.confirms(key) else {
                self.say("This phone's key did not confirm it is you. Nothing was changed.", error: true)
                return
            }
            action()
        }
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { approved, _ in
                DispatchQueue.main.async { MainActor.assumeIsolated { if approved { proceed() } } }
            }
        } else if usesSoftwareKey {
            proceed()                // the simulator, which has no Face ID
        } else {
            say("Face ID is needed to change what opens the vault.", error: true)
        }
    }

    /// The open vault's key-change file is damaged: it can be read, backed up
    /// and deleted, and nothing else.
    var keyChangeFileDamaged: Bool { state == .unlocked && store.keyChangeFileDamaged }

    /// The state a damaged key-change file leaves, and the way out of it.
    /// The change that file stood for is never carried out, so a code or a
    /// phone it removed still opens the vault; a restore keeps only the
    /// codes typed, which ends that.
    static let damagedWayOut = "This vault's record of an unfinished change is damaged, so nothing in the vault can be changed on this phone. Your logins can still be read and backed up. The last change to what opens the vault may not have taken effect, so a code or phone removed then may still open it. To put it right, which also ends that: make a backup and let the app check it, then delete the vault in Vault settings, then restore that backup."

    private func explainDelete(_ error: Error) -> String {
        switch error as? VaultError {
        case .newerFormat:
            return "This vault was changed by a newer version of HID-HOP, so this version does not delete it. Nothing was deleted. Update the app first."
        case .needsAdoption:
            return "This copy of the vault is not this phone's yet, so it was not deleted. Nothing was deleted."
        default:
            return "The vault could not be deleted. This phone's key was kept."
        }
    }

    private func explainChange(_ error: Error) -> String {
        switch error as? VaultError {
        case .keyChangeFileDamaged: return Self.damagedWayOut
        case .wouldLockOut: return "That would leave only this phone able to open the vault. Replace the code instead of removing it."
        case .wrongKey: return "A code typed is not one of this vault's recovery codes. Nothing was changed."
        case .pinUnreadable: return "This phone's record of its vault could not be read. Nothing was changed."
        case .needsAdoption: return "This copy of the vault must be taken over on this phone first."
        case .newerFormat: return "This vault was changed by a newer version of HID-HOP. Update the app to change it."
        case .changeInProgress: return "The change was started and could not be finished yet. Nothing is lost: it finishes on the next save or the next time the vault opens."
        default: return "It could not be changed."
        }
    }

    /// Adds another recovery code and hands it over once, to be shown.
    func addRecoveryCode(named name: String, done: @escaping (_ code: String, _ name: String) -> Void) {
        confirmOwner("Add a recovery code to your vault") { [weak self] in
            guard let self, self.state == .unlocked else { return }
            do {
                let label = name.trimmingCharacters(in: .whitespaces)
                // The date where the phone is, which is the date the owner
                // writes on the sheet.
                let named = label.isEmpty ? VaultStore.datedCodeName(Date(), in: .current) : label
                let code = try self.store.addRecoveryCode(name: named)
                self.backupAsked = true
                self.openers = self.store.wraps
                // The name as the list has it: a name already taken gets " (2)"
                // and so on, and the sheet must match the list.
                done(code, self.store.wraps.last { $0.kind == KeyWrap.recovery }?.name ?? named)
            } catch {
                self.say((error as? VaultError) == .keyChangeFileDamaged ? Self.damagedWayOut : "The recovery code could not be added.",
                         error: true)
            }
        }
    }

    /// Takes an entry off the list. The vault gets a new key, so the entry
    /// stops opening it from now on.
    func removeOpener(_ opener: KeyWrap) {
        confirmOwner("Remove \"\(opener.name)\" from your vault") { [weak self] in
            guard let self, self.state == .unlocked else { return }
            do {
                try self.store.removeOpeners([opener.memberID])
                self.backupAsked = true
                self.say("Removed. The vault has a new key.")
            } catch {
                self.say(self.explainChange(error), error: true)
            }
            self.items = self.store.items
            self.openers = self.store.wraps
            self.rebuildIndex()
        }
    }

    /// Deletes the vault. Asks the owner first, as for any change to it.
    /// This phone's keys and everything else the vault leaves behind are
    /// cleared only once the vault is gone: a vault that refused to be
    /// deleted keeps the key that opens it.
    func deleteVault() {
        confirmOwner("Delete your vault and everything in it") { [weak self] in
            guard let self else { return }
            do {
                try self.store.destroy()
            } catch {
                self.say(self.explainDelete(error), error: true)
                // A refusal leaves the vault open as it was; anything later
                // in `destroy` may have closed it.
                if !self.store.isUnlocked {
                    self.lock()
                    self.state = self.store.exists ? .locked : .noVault
                }
                return
            }
            ASCredentialIdentityStore.shared.removeAllCredentialIdentities(nil)
            for account in [Keys.enclaveKey, Keys.softwareKey, Keys.enclaveKeyWaiting, Keys.softwareKeyWaiting] {
                KeychainValue.delete(service: Keys.service, account: account)
            }
            self.items = []
            self.openers = []
            self.index = MatchIndex()
            try? FileManager.default.removeItem(at: self.indexURL)
            self.state = self.store.exists ? .locked : .noVault
        }
    }

    private func didEnterBackground() {
        backgroundedAt = Date()
        submitGate.disarm()
        clearTemporaryFiles()
        if lockAfterMinutes == 0 { lock() }
    }

    private func didBecomeActive() {
        if !demo, state != .unlocked { removeRestoreLeftovers() }
        if let since = backgroundedAt, state == .unlocked,
           Date().timeIntervalSince(since) >= TimeInterval(lockAfterMinutes * 60) { lock() }
        backgroundedAt = nil
        adoptSharedHome()
        // A store made while the phone was locked could not read the vault's
        // header. It can now.
        if state != .unlocked {
            store.reload()
            state = store.exists ? .locked : .noVault
            openers = store.wraps
        }
        shareDeviceKey()
        refreshAutoFill()
        reevaluate()
    }

    // MARK: - Items

    func item(_ id: UUID) -> VaultItem? { items.first { $0.id == id } }

    var vaultNames: [String] { Array(Set(items.map(\.vault))).sorted() }

    func save(_ item: VaultItem) {
        var item = item
        item.updatedAt = Date()
        write { try store.save(item) }
    }

    func delete(_ item: VaultItem) { write { try store.delete([item.id]) } }

    func apply(_ batch: ImportBatch) -> VaultStore.ImportOutcome? {
        var outcome: VaultStore.ImportOutcome?
        write { outcome = try store.apply(batch) }
        return outcome
    }

    private func write(_ change: () throws -> Void) {
        do {
            try change()
            items = store.items
            rebuildIndex()
            refreshAutoFill()
        } catch VaultError.keyChangeFileDamaged {
            say(Self.damagedWayOut, error: true)
        } catch {
            say("Could not save: \(error.localizedDescription)", error: true)
        }
    }

    private func markUsed(_ id: UUID) {
        guard var item = store.item(id) else { return }
        item.lastUsedAt = Date()
        try? store.save(item)
        items = store.items
    }

    /// The digests the phone matches browser messages against. Kept in a file
    /// readable while the phone is locked, so a match can raise a notification
    /// before the vault is open. It holds keyed digests, not addresses, and
    /// like the pairing keys it stays on this phone: it is left out of backups.
    private func rebuildIndex() {
        guard state == .unlocked else { return }
        index = MatchIndex(items: items, pairings: pairings)
        guard let data = try? JSONEncoder().encode(index) else { return }
        try? data.write(to: indexURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        var url = indexURL
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    // MARK: - Attachments

    private var temporaryDirectory: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("vault-preview", isDirectory: true)
    }

    /// Decrypts an attachment to a temporary file for viewing. The file is
    /// removed when the preview closes and whenever the app leaves the screen.
    func temporaryFile(for attachment: ItemAttachment) -> URL? {
        do {
            let data = try store.attachmentData(attachment)
            let folder = temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let url = folder.appendingPathComponent(attachment.name.replacingOccurrences(of: "/", with: "_"))
            try data.write(to: url, options: [.atomic, .completeFileProtection])
            return url
        } catch {
            say("Could not open the file.", error: true)
            return nil
        }
    }

    func clearTemporaryFiles() { try? FileManager.default.removeItem(at: temporaryDirectory) }

    // MARK: - Typing and copying

    func value(of item: VaultItem, _ field: FillField) -> String? {
        switch field {
        case .username: return item.username.isEmpty ? nil : item.username
        case .password: return item.password.isEmpty ? nil : item.password
        case .otp: return TOTP(item.totp)?.code()
        }
    }

    func name(of field: FillField) -> String {
        switch field {
        case .username: return "username"
        case .password: return "password"
        case .otp: return "code"
        }
    }

    func copy(_ text: String, label: String) {
        UIPasteboard.general.setItems([[UTType.plainText.identifier: text]],
                                      options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])
        say("Copied \(label). It clears in a minute.")
    }

    /// The field a paired browser reports right now, if the report is fresh.
    private var freshFocus: BrowserFocus? {
        guard let focus = browser, focus.expiresAt > Date() else { return nil }
        return focus
    }

    /// A tap on a field of an item: type it through the dongle, or copy it
    /// when no dongle is connected.
    ///
    /// When a paired browser reports a login field, that report is checked
    /// against the tap. A login for the reported site and field is a sign-in
    /// (`signIn`). A login for some other site is the look-alike case, and a
    /// hidden field is the clickjacking case: neither is typed until the user
    /// has read why and confirmed.
    func fill(_ item: VaultItem, _ field: FillField) {
        guard canType else {
            if let text = value(of: item, field) { copy(text, label: name(of: field)) }
            return
        }
        if let focus = freshFocus, focus.context.field != nil || focus.context.kind == .newPassword {
            let hidden = focus.context.flags.contains(.hidden)
            if focus.itemIDs.contains(item.id), focus.context.field == field, !hidden {
                signIn(item)
                return
            }
            if !focus.itemIDs.contains(item.id) {
                confirmation = FillConfirmation(item: item, field: field, message:
                    "The page in your browser is not at an address saved for \(item.title). If it is a look-alike site, typing here hands it your \(name(of: field)). Check the address bar first.")
                return
            }
            if hidden {
                confirmation = FillConfirmation(item: item, field: field, message:
                    "The browser reports that the field with focus is hidden or covered by something else on the page. A page does that to collect what you type without you seeing it.")
                return
            }
        }
        typePlain(item, field)
    }

    /// The user read the warning and wants the value typed anyway.
    func confirmFill(_ confirmed: FillConfirmation) {
        confirmation = nil
        typePlain(confirmed.item, confirmed.field)
    }

    /// A tap on the login the browser's page matches: approves one sign-in
    /// with it (one username, one password, one code, for 30 seconds, in that
    /// tab) and types the field that has focus.
    func signIn(_ item: VaultItem) {
        guard canType, let focus = freshFocus, let field = focus.context.field, focus.itemIDs.contains(item.id),
              !focus.context.flags.contains(.hidden) else { return }
        planner.approve(item: item.id, context: focus.context)
        let tab = field == .username && tabToPassword && focus.context.flags.contains(.hasPasswordField) && !item.password.isEmpty
        typeFollowing(item, field, context: focus.context, thenTab: tab)
    }

    /// Types arbitrary text (a custom field).
    func typeText(_ text: String, label: String) {
        guard canType else { copy(text, label: label); return }
        guard typing == nil else { return }
        if let bad = KeyboardText.firstUntypeable(in: text) {
            say("The dongle can't type \"\(bad)\". Copy it instead.", error: true)
            return
        }
        ble.type(KeyboardText.chunks(text).map { .text($0) }) { [weak self] outcome in
            MainActor.assumeIsolated {
                switch outcome {
                case .done: self?.say("Typed \(label).")
                case .stopped: self?.say("Stopped.", error: true)
                case .failed(let why): self?.say(why, error: true)
                }
            }
        }
    }

    /// The text to type for a field, after the checks every fill shares. A
    /// one-time code about to expire is not typed: `retry` runs when the next
    /// one is ready.
    private func textToType(_ item: VaultItem, _ field: FillField, retry: @escaping (VaultItem) -> Void) -> String? {
        if field == .otp, let totp = TOTP(item.totp), totp.secondsRemaining() < 3 {
            typing = (item.id, field)
            DispatchQueue.main.asyncAfter(deadline: .now() + TimeInterval(totp.secondsRemaining()) + 0.2) { [weak self] in
                guard let self else { return }
                self.typing = nil
                if let fresh = self.item(item.id) { retry(fresh) }
            }
            return nil
        }
        guard let text = value(of: item, field) else { return nil }
        if let bad = KeyboardText.firstUntypeable(in: text) {
            say("The dongle can't type \"\(bad)\" in this \(name(of: field)). Copy it instead.", error: true)
            return nil
        }
        return text
    }

    /// Types with no browser following along: the user has put the cursor
    /// where the value should go.
    private func typePlain(_ item: VaultItem, _ field: FillField) {
        guard typing == nil, let text = textToType(item, field, retry: { [weak self] in self?.typePlain($0, field) }) else { return }
        typing = (item.id, field)
        ble.type(KeyboardText.chunks(text).map { .text($0) }) { [weak self] outcome in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.typing = nil
                switch outcome {
                case .done:
                    self.markUsed(item.id)
                    self.say("Typed the \(self.name(of: field)) for \(item.title).")
                case .stopped: self.say("Stopped.", error: true)
                case .failed(let why): self.say(why, error: true)
                }
            }
        }
    }

    /// Types into the field a paired browser reports, on the dongle that
    /// browser's computer has, and stops if the browser stops agreeing:
    /// - between chunks, when focus leaves the field or the reports stop;
    /// - for a password, after the first few characters, until the browser
    ///   reports that they arrived in that field. If focus was somewhere else
    ///   after all, a few characters went there and the rest never does.
    private func typeFollowing(_ item: VaultItem, _ field: FillField, context: ResolvedContext, thenTab: Bool) {
        guard typing == nil,
              let text = textToType(item, field, retry: { [weak self] fresh in
                  // Only if that field still has focus when the new code is ready.
                  guard let self, let focus = self.freshFocus, focus.context.element == context.element else { return }
                  self.typeFollowing(fresh, field, context: focus.context, thenTab: thenTab)
              }) else { return }
        let dongle = pairings.first { $0.id == context.pairingID }?.dongleID
        let abort = TypeAbort()
        typeAbort = abort
        typingElement = context.element
        typing = (item.id, field)
        let started = Date()

        let finish: (TypeOutcome) -> Void = { [weak self] outcome in
            guard let self else { return }
            self.typing = nil
            self.typeAbort = nil
            self.typingElement = nil
            switch outcome {
            case .done:
                self.planner.didType(item: item.id, field: field, context: context)
                if field == .password, self.planner.approval != nil {
                    self.lastPassword = (item.id, context.pairingID, context.tab, Date())
                }
                self.markUsed(item.id)
                self.say("Typed the \(self.name(of: field)) for \(item.title).")
                self.afterTyping(field, context: context, tabbed: thenTab, began: started)
            case .stopped:
                self.say("Stopped: the browser's focus moved.", error: true)
            case .failed(let why):
                self.say(why, error: true)
            }
        }
        func steps(_ text: String) -> [TypeStep] {
            var steps: [TypeStep] = KeyboardText.chunks(text, size: 12).map { .text($0) }
            if thenTab { steps.append(.key(.tab)) }
            return steps
        }

        guard field == .password, text.count > Self.probeLength else {
            ble.type(steps(text), on: dongle, abort: abort) { outcome in MainActor.assumeIsolated { finish(outcome) } }
            return
        }
        let rest = String(text.dropFirst(Self.probeLength))
        ble.type([.text(String(text.prefix(Self.probeLength)))], on: dongle, abort: abort) { [weak self] outcome in
            MainActor.assumeIsolated {
                guard let self, outcome == .done else { finish(outcome); return }
                self.awaitLanding(in: context.element, since: started) { landed in
                    guard landed else {
                        finish(.failed("The browser did not report the first characters arriving in that field, so the rest of the password was not typed. Clear the field and try again."))
                        return
                    }
                    self.ble.type(steps(rest), on: dongle, abort: abort) { outcome in MainActor.assumeIsolated { finish(outcome) } }
                }
            }
        }
    }

    /// What follows a field typed for a sign-in.
    ///
    /// Enter, when the setting is on: the gate is armed here and opens only
    /// on a browser report that arrives after this moment (see `SubmitGate`).
    /// A report already in hand is never used for it, since it may describe a
    /// page that the typing has just left.
    ///
    /// And the next field: a report for it may have come in while this one
    /// was still being typed, when nothing could be done about it. It is
    /// looked at again now, so the password follows the username without
    /// waiting for the browser to repeat itself.
    private func afterTyping(_ field: FillField, context: ResolvedContext, tabbed: Bool, began: Date) {
        if pressEnter {
            let changed = lastChange.map { $0.element == context.element && $0.at >= began } ?? false
            submitGate.arm(after: context, field: field, approval: planner.approval, tabbed: tabbed, changed: changed)
        }
        reevaluate()
    }

    private func sendEnter(for context: ResolvedContext) {
        planner.didPressEnter()
        enterWatch = (context.element, context.tab)
        ble.type([.key(.enter)], on: pairings.first { $0.id == context.pairingID }?.dongleID) { [weak self] outcome in
            MainActor.assumeIsolated {
                if case .failed(let why) = outcome { self?.say(why, error: true) }
            }
        }
    }

    /// Whether a code that arrives by text message may be typed the moment
    /// iOS hands it over: only as the next step of a sign-in in progress,
    /// which means this browser tab had this login's password typed under an
    /// approval in the last three minutes. Otherwise it waits for the button.
    func codeMaySendOnArrival(for item: VaultItem) -> Bool {
        guard let focus = freshFocus, let last = lastPassword else { return false }
        return last.item == item.id && last.pairing == focus.context.pairingID && last.tab == focus.context.tab
            && Date().timeIntervalSince(last.at) < 180
    }

    /// Types a code the user supplied by hand, such as one from a text
    /// message, into the one-time-code field a paired browser reports for
    /// `item`. It is typed only there: with no such field in focus right now,
    /// nothing is typed at all. A code typed blind could land anywhere, and a
    /// page the vault has no login for gets no help collecting one.
    func typeCode(_ code: String, for item: VaultItem) {
        guard (4...8).contains(code.count), code.allSatisfy({ $0.isASCII && $0.isNumber }) else {
            say("A code is 4 to 8 digits. Nothing was typed.", error: true)
            return
        }
        guard canType, isReady else { say("The dongle is not connected, so nothing was typed.", error: true); return }
        guard typing == nil else { return }
        guard let focus = freshFocus, focus.context.kind == .oneTimeCode, focus.itemIDs.contains(item.id) else {
            say("No code field for \(item.title) has focus in the browser, so nothing was typed.", error: true)
            return
        }
        let context = focus.context
        if context.flags.contains(.hidden) { say("That field is hidden or covered. Nothing was typed.", error: true); return }
        if context.flags.contains(.crossSiteFrame) { say("That field is in a frame from another origin. Nothing was typed.", error: true); return }
        if context.flags.contains(.focusedFieldFilled) { say("That field already has something in it. Clear it first.", error: true); return }
        guard !messageCodeElements.contains(context.element) else {
            say("A code was already typed into that field.", error: true)
            return
        }
        messageCodeElements.insert(context.element)
        let abort = TypeAbort()
        typeAbort = abort
        typingElement = context.element
        typing = (item.id, .otp)
        let began = Date()
        ble.type([.text(code)], on: pairings.first { $0.id == context.pairingID }?.dongleID, abort: abort) { [weak self] outcome in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.typing = nil
                self.typeAbort = nil
                self.typingElement = nil
                switch outcome {
                case .done:
                    self.planner.didType(item: item.id, field: .otp, context: context)
                    self.say("Typed the code for \(item.title).")
                    self.afterTyping(.otp, context: context, tabbed: false, began: began)
                case .stopped: self.say("Stopped: the browser's focus moved.", error: true)
                case .failed(let why): self.say(why, error: true)
                }
            }
        }
    }

    /// Calls back once the browser has reported the content of `element`
    /// changing at or after `since`, or with false when it has not within a
    /// second and a half.
    private func awaitLanding(in element: UInt16, since: Date, done: @escaping (Bool) -> Void) {
        if let change = lastChange, change.element == element, change.at >= since { done(true); return }
        let timeout = DispatchWorkItem { [weak self] in
            guard let self, self.landing?.element == element else { return }
            self.landing = nil
            done(false)
        }
        landing = (element, timeout, done)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5, execute: timeout)
    }

    // MARK: - Paired browsers

    private func loadPairings() {
        guard let data = KeychainValue.get(service: Keys.service, account: Keys.pairings),
              let saved = try? JSONDecoder().decode([ContextPairing].self, from: data) else { return }
        let counters = defaults.dictionary(forKey: Keys.counters) as? [String: Int] ?? [:]
        // A pairing the browser never answered (the app closed mid-pairing) is not one.
        pairings = saved.filter(\.confirmed).map { pairing in
            var pairing = pairing
            pairing.lastCounter = max(pairing.lastCounter, UInt32(clamping: counters[pairing.id.uuidString] ?? 0))
            return pairing
        }
    }

    private func savePairings() {
        guard !demo, let data = try? JSONEncoder().encode(pairings) else { return }
        KeychainValue.set(data, service: Keys.service, account: Keys.pairings)
        saveCounters()
    }

    /// Counters change with every message, so they are kept apart from the
    /// keys; a counter is saved before its message is acted on.
    private func saveCounters() {
        defaults.set(Dictionary(uniqueKeysWithValues: pairings.map { ($0.id.uuidString, Int($0.lastCounter)) }), forKey: Keys.counters)
    }

    /// Makes a pairing key and types it into the extension's pairing page
    /// through the active dongle. The key is new every time and is kept only
    /// if the browser answers under it within a few seconds through that same
    /// dongle; a key that went anywhere else is worthless.
    func pairBrowser(named name: String) -> UUID? {
        guard state == .unlocked, canType, let dongle = ble.activeDongleID else {
            say("Connect the dongle first.", error: true)
            return nil
        }
        let pairing = ContextPairing(name: name.isEmpty ? "Browser" : name, dongleID: dongle)
        pairings.append(pairing)
        rebuildIndex()
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        ble.type(KeyboardText.chunks(ContextCodec.pairingText(pairing.key)).map { .text($0) }, on: dongle) { [weak self] outcome in
            MainActor.assumeIsolated {
                if case .failed(let why) = outcome {
                    self?.removePairing(pairing.id)
                    self?.say(why, error: true)
                }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + ContextCodec.helloWindow + 0.5) { [weak self] in
            guard let self, self.pairings.first(where: { $0.id == pairing.id })?.confirmed == false else { return }
            self.removePairing(pairing.id)
            self.say("The browser did not answer, so nothing was paired.", error: true)
        }
        return pairing.id
    }

    /// Tells the browser's pairing page that the phone kept the pairing, the
    /// only way the phone can tell the browser anything: by typing. The page
    /// is waiting for exactly these eight characters. The hello can arrive
    /// just before the dongle reports the key's last characters typed, so a
    /// busy dongle is tried again for a moment.
    private func typeConfirmation(_ text: String, on dongle: UUID?, tries: Int = 6) {
        ble.type([.text(text)], on: dongle) { [weak self] outcome in
            MainActor.assumeIsolated {
                guard case .failed = outcome, tries > 0 else { return }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { self?.typeConfirmation(text, on: dongle, tries: tries - 1) }
            }
        }
    }

    func removePairing(_ id: UUID) {
        pairings.removeAll { $0.id == id }
        savePairings()
        rebuildIndex()
        if browser?.context.pairingID == id { clearBrowser() }
    }

    // MARK: - What the browser reports

    private func receive(line: Data, dongle: UUID) {
        guard let object = try? JSONSerialization.jsonObject(with: line) as? [String: Any],
              let payload = object["c"] as? String, let message = reassembler.accept(payload) else { return }
        var list = pairings
        guard let (pairing, parsed) = ContextCodec.accept(message, pairings: &list, offsets: &clockOffsets, through: dongle) else { return }
        let wasConfirmed = pairings.first { $0.id == pairing.id }?.confirmed ?? false
        pairings = list
        if wasConfirmed { saveCounters() } else {
            savePairings()
            rebuildIndex()
            say("Paired with \(pairing.name).")
            typeConfirmation(ContextCodec.pairingConfirmation(pairingKey: pairing.key), on: pairing.dongleID)
        }
        guard parsed.kind != .hello else { return }

        let context = ResolvedContext(pairingID: pairing.id, kind: parsed.kind, flags: parsed.flags, state: parsed.state,
                                      element: parsed.element, tab: parsed.tab, matches: index.matches(parsed, pairing: pairing),
                                      receivedAt: Date())
        // Every report goes to the Enter gate, whatever else is happening: a
        // report for anywhere else must close it.
        let confirmed = submitGate.shouldSubmit(context)
        // After Enter, a field whose content changes without the phone typing
        // (a suggestion list that swallowed the Enter and filled something
        // in) is not the sign-in that was approved.
        if let watch = enterWatch {
            if watch.element != context.element || watch.tab != context.tab { enterWatch = nil }
            else if context.state.contains(.contentChanged), typing == nil { planner.endApproval(); enterWatch = nil }
        }
        // The field being typed into lost focus, or is no longer in view:
        // stop before the next chunk.
        if let element = typingElement, element != context.element || context.kind == .none || context.flags.contains(.hidden) {
            typeAbort?.aborted = true
        }
        if context.state.contains(.contentChanged) {
            lastChange = (context.element, context.receivedAt)
            if let wait = landing, wait.element == context.element {
                landing = nil
                wait.timeout.cancel()
                wait.done(true)
            }
        }
        if context.kind == .none {
            clearBrowser()
            return
        }
        if confirmed, pressEnter, typing == nil, isReady { sendEnter(for: context) }
        act(on: context, pairingName: pairing.name)
    }

    private func clearBrowser() {
        expiry?.cancel()
        browser = nil
        notifiedElement = nil
        approvedElement = nil
        typeAbort?.aborted = true
        submitGate.disarm()
        enterWatch = nil
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["vault-fill"])
    }

    private func act(on context: ResolvedContext, pairingName: String) {
        let decision = planner.decide(context, ready: isReady && typing == nil, hasValue: { [weak self] id, field in
            // While locked the item is not readable: assume it has the field.
            guard let self, self.state == .unlocked else { return true }
            return self.item(id)?.hasFillValue(field) ?? false
        }, allowsAutomatic: { [weak self] id in self?.item(id)?.fillWithoutTap ?? false })
        browser = BrowserFocus(context: context, pairingName: pairingName, decision: decision, hold: planner.lastHold,
                               expiresAt: Date().addingTimeInterval(contextLifetime))
        // The browser repeats its message every second while the field has
        // focus. Silence means focus left, the browser closed, the computer
        // slept or the message was lost: in every case, no field has focus.
        expiry?.cancel()
        let work = DispatchWorkItem { [weak self] in self?.clearBrowser() }
        expiry = work
        DispatchQueue.main.asyncAfter(deadline: .now() + contextLifetime, execute: work)

        switch decision {
        case .type(let id, let field, let thenTab):
            if let item = item(id) { typeFollowing(item, field, context: context, thenTab: thenTab) }
        case .offer(let ids, _):
            // A notification tap approves by itself only for a page at an
            // exactly saved address. For another address of the site the app
            // opens on the card, which says so, and waits for a tap there.
            if approvedElement == context.element, isReady, typing == nil, ids.count == 1, let item = item(ids[0]),
               context.matches.first(where: { $0.itemID == item.id })?.exactHost == true {
                approvedElement = nil
                signIn(item)
            } else if !appIsActive {
                notifyOffer(context)
            }
        case .nothing:
            break
        }
    }

    /// Run the decision again for the field that still has focus: the vault
    /// was just unlocked, or the app came to the front.
    private func reevaluate() {
        guard let focus = freshFocus, typing == nil else { return }
        act(on: focus.context, pairingName: focus.pairingName)
    }

    /// Says only that there is something to fill. The lock screen is not the
    /// place to name a site or an account.
    private func notifyOffer(_ context: ResolvedContext) {
        guard notifiedElement != context.element else { return }
        notifiedElement = context.element
        let content = UNMutableNotificationContent()
        content.title = "Sign in with HID-HOP"
        content.body = "A saved login matches the page in your browser. Open to sign in."
        content.sound = .default
        content.categoryIdentifier = BrowserRelay.fillCategory
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "vault-fill", content: content, trigger: nil))
    }

    /// The tap on the notification is the approval, once Face ID has opened
    /// the vault and if that same field still has focus.
    private func notificationTapped() {
        approvedElement = freshFocus?.context.element
        // Face ID needs the app in front; give the launch a beat.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
            guard let self else { return }
            if self.state == .locked { self.unlock() } else { self.reevaluate() }
        }
    }

    // MARK: - Demo data (debug builds, `-vaultDemo` launch argument)

    #if DEBUG
    private func seedDemo() {
        let key = SoftwareRecipientKey()
        demoKey = key
        _ = try? store.create(deviceKey: key, deviceID: deviceID, deviceName: "Demo")
        func login(_ title: String, _ url: String, _ user: String, totp: Bool = false, vault: String = "Personal",
                   favorite: Bool = false) -> VaultItem {
            VaultItem(vault: vault, title: title, urls: [ItemURL(url: url)], username: user,
                      password: PasswordGenerator().generate(), totp: totp ? "JBSWY3DPEHPK3PXP" : "", favorite: favorite)
        }
        let github = login("GitHub", "https://github.com", "octo-sam", totp: true, favorite: true)
        try? store.save([
            github, login("Example Bank", "https://www.examplebank.co.uk", "sam@example.org", totp: true),
            login("Streaming", "https://stream.example.com", "family@example.org", vault: "Family"),
            login("Hardware Store", "https://shop.example.net", "sam@example.org"),
            login("Airline", "https://fly.example.org", "N1234567", favorite: true),
            VaultItem(category: .secureNote, title: "Wi-Fi at the cabin", notes: "SSID: Cabin"),
            VaultItem(category: .creditCard, title: "Visa", sections: [ItemSection(title: "", fields: [
                ItemField(title: "number", value: "4111111111111111", kind: .creditCardNumber)])]),
        ])
        didUnlock()
        // The simulator hands setup links to Apple's Passwords app, so the demo can be given one directly.
        let arguments = ProcessInfo.processInfo.arguments
        if let i = arguments.firstIndex(of: "-vaultSetupLink"), i + 1 < arguments.count { pendingSetupLink = arguments[i + 1] }
        if ProcessInfo.processInfo.arguments.contains("-vaultDemoContext") {
            let pairing = ContextPairing(name: "Chrome on the Mac", confirmed: true)
            pairings = [pairing]
            contextLifetime = 86_400        // no browser is repeating it in the demo
            let context = ResolvedContext(pairingID: pairing.id, kind: .password, flags: [.hasUsernameField, .hasPasswordField],
                                          state: [.userDirected, .nativePassword], element: 7, tab: 3,
                                          matches: [ContextMatch(itemID: github.id, exactHost: true)], receivedAt: Date())
            browser = BrowserFocus(context: context, pairingName: pairing.name, decision: .offer(items: [github.id], field: .password),
                                   hold: .needsTap, expiresAt: .distantFuture)
        }
    }
    #endif
}
