import Foundation

/// Where the vault and this phone's key are kept so that two programs can
/// reach them: the app, and the AutoFill extension iOS runs when a login is
/// wanted in Safari or another app.
public enum VaultHome {
    public static let appGroup = "group.com.brewer.hidhop"
    public static let keychainService = "com.brewer.hidhop.vault"
    public static let enclaveKeyAccount = "device-key-se"
    public static let softwareKeyAccount = "device-key-soft"

    /// The vault's folder in the shared container, or nil when this build has
    /// no shared container.
    public static var sharedDirectory: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)?
            .appendingPathComponent("Vault", isDirectory: true)
    }

    /// The Keychain group both programs can read. It starts with the
    /// developer team's identifier, which the build writes into Info.plist.
    public static var keychainGroup: String? {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "HIDHopKeychainGroup") as? String,
              !group.isEmpty, !group.hasPrefix(".") , group.contains(".") else { return nil }
        return group
    }
}

/// Moving a vault's folder without ever leaving it half moved.
public enum VaultMigration {
    public enum Outcome: Equatable {
        /// There is no vault at the old place.
        case nothingToMove
        /// A vault is already at the new place. Nothing was touched.
        case alreadyThere
        case moved
        /// Nothing changed: the vault is still whole at the old place.
        case failed(String)
    }

    /// Copies the vault to a staging folder beside its destination, checks the
    /// copy byte for byte against the original, puts it in place with one
    /// rename, and only then removes the original. A failure at any point
    /// leaves the original untouched and nothing at the destination.
    public static func move(from old: URL, to new: URL) -> Outcome {
        let files = FileManager.default
        let isVault: (URL) -> Bool = { files.fileExists(atPath: $0.appendingPathComponent("header.json").path) }
        if isVault(new) { return .alreadyThere }
        guard isVault(old) else { return .nothingToMove }

        let parent = new.deletingLastPathComponent()
        let staging = parent.appendingPathComponent(new.lastPathComponent + ".incoming-" + UUID().uuidString, isDirectory: true)
        do {
            try files.createDirectory(at: parent, withIntermediateDirectories: true)
            // Staging folders left by an attempt that was interrupted.
            for stale in (try? files.contentsOfDirectory(at: parent, includingPropertiesForKeys: nil)) ?? []
            where stale.lastPathComponent.hasPrefix(new.lastPathComponent + ".incoming-") {
                try? files.removeItem(at: stale)
            }
            try files.copyItem(at: old, to: staging)
            guard sameContents(old, staging) else {
                try? files.removeItem(at: staging)
                return .failed("the copy did not match the original")
            }
            if files.fileExists(atPath: new.path) {
                // Something that is not a vault is in the way: set it aside, do not delete it.
                let aside = parent.appendingPathComponent(new.lastPathComponent + ".aside-" + UUID().uuidString)
                try files.moveItem(at: new, to: aside)
                // Said at the set-aside, so the app does not take it for
                // what a restore left.
                SetAsideMarker.write(SetAsideMarker(reason: .move, at: Date()), into: aside)
            }
            try files.moveItem(at: staging, to: new)
        } catch {
            try? files.removeItem(at: staging)
            return .failed(error.localizedDescription)
        }
        try? files.removeItem(at: old)
        return .moved
    }

    /// The same files, with the same bytes, in both folders.
    static func sameContents(_ a: URL, _ b: URL) -> Bool {
        let files = FileManager.default
        func listing(_ root: URL) -> [String]? {
            guard let all = try? files.subpathsOfDirectory(atPath: root.path) else { return nil }
            return all.filter { path in
                var isDirectory: ObjCBool = false
                return files.fileExists(atPath: root.appendingPathComponent(path).path, isDirectory: &isDirectory) && !isDirectory.boolValue
            }.sorted()
        }
        guard let left = listing(a), let right = listing(b), left == right, !left.isEmpty else { return false }
        for path in left {
            guard let one = try? Data(contentsOf: a.appendingPathComponent(path)),
                  let two = try? Data(contentsOf: b.appendingPathComponent(path)), one == two else { return false }
        }
        return true
    }
}

/// Which logins to offer when iOS asks on behalf of a web page or an app.
public enum AutoFillMatcher {
    /// Logins for the places iOS names, best first. iOS gives a web page's
    /// address, or for an app the domains the app is tied to.
    ///
    /// A login is offered where its saved address has the same host, or
    /// belongs to the same site by the public suffix list, and the same
    /// scheme: an https login is not offered on an http page. The person
    /// still chooses from the list; nothing here fills by itself.
    public static func logins(in items: [VaultItem], for services: [String], needing field: FillField = .password) -> [VaultItem] {
        let targets = services.compactMap { SiteAddress($0) }
        guard !targets.isEmpty else { return [] }
        var exact: [VaultItem] = [], sameSite: [VaultItem] = []
        for item in items where !item.archived && item.hasFillValue(field) {
            let addresses = item.siteAddresses
            if addresses.contains(where: { a in targets.contains { $0.scheme == a.scheme && $0.host == a.host } }) {
                exact.append(item)
            } else if addresses.contains(where: { a in
                guard let site = a.sharedSiteName else { return false }
                return targets.contains { $0.scheme == a.scheme && $0.sharedSiteName == site }
            }) {
                sameSite.append(item)
            }
        }
        let recent: (VaultItem, VaultItem) -> Bool = { a, b in
            let au = a.lastUsedAt ?? .distantPast, bu = b.lastUsedAt ?? .distantPast
            return au != bu ? au > bu : a.title.localizedCaseInsensitiveCompare(b.title) == .orderedAscending
        }
        return exact.sorted(by: recent) + sameSite.sorted(by: recent)
    }

    /// The host to show for what iOS asked about.
    public static func label(for services: [String]) -> String? {
        services.lazy.compactMap { SiteAddress($0)?.host }.first
    }
}

/// Keeps the phone's record of which vault it last opened in the Keychain, on
/// this device only, where the app and its AutoFill extension can both read it.
public final class KeychainPinStore: VaultPinStore {
    private static let account = "vault-pin"
    private let group: String?

    public init(group: String? = VaultHome.keychainGroup) { self.group = group }

    public func load() -> VaultPins? { try? read() }

    /// Nil only when the Keychain has no pin. Any other Keychain answer, and
    /// a stored record that does not decode, throws `pinUnreadable`.
    public func read() throws -> VaultPins? {
        let data: Data?
        do {
            data = try KeychainValue.read(service: VaultHome.keychainService, account: Self.account, group: group)
        } catch {
            throw VaultError.pinUnreadable
        }
        return try Self.decode(data)
    }

    static func decode(_ data: Data?) throws -> VaultPins? {
        guard let data else { return nil }
        guard let pins = try? JSONDecoder().decode(VaultPins.self, from: data) else { throw VaultError.pinUnreadable }
        return pins
    }

    @discardableResult
    public func save(_ pins: VaultPins) -> Bool {
        guard let data = try? JSONEncoder().encode(pins) else { return false }
        return KeychainValue.set(data, service: VaultHome.keychainService, account: Self.account, access: .whenUnlocked, group: group)
    }

    public func clear() { KeychainValue.delete(service: VaultHome.keychainService, account: Self.account, group: group) }
}
