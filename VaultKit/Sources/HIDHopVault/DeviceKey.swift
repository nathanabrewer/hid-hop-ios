import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// This phone's key for opening the vault. The private key is made inside the
/// Secure Enclave and cannot leave it; using it needs Face ID (or Touch ID),
/// and enrolling a new face invalidates it, which is what the recovery code
/// is for.
public final class SecureEnclaveRecipientKey: VaultRecipientKey {
    private let key: SecureEnclave.P256.KeyAgreement.PrivateKey

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// Makes a new key. `dataRepresentation` is what to keep; it is only
    /// usable by this device's Secure Enclave.
    public static func create(context: LAContext? = nil) throws -> SecureEnclaveRecipientKey {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &error)
        else { throw error!.takeRetainedValue() as Error }
        return SecureEnclaveRecipientKey(key: try SecureEnclave.P256.KeyAgreement.PrivateKey(
            compactRepresentable: false, accessControl: access, authenticationContext: context))
    }

    public init(dataRepresentation: Data, context: LAContext? = nil) throws {
        key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: dataRepresentation,
                                                             authenticationContext: context)
    }

    private init(key: SecureEnclave.P256.KeyAgreement.PrivateKey) { self.key = key }

    public var dataRepresentation: Data { key.dataRepresentation }
    public var publicKey: Data { key.publicKey.x963Representation }

    public func sharedSecret(withEphemeral ephemeralPublicKey: Data) throws -> SharedSecret {
        try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKey))
    }
}

/// Small values kept in the Keychain, on this device only.
///
/// `group` names a Keychain access group. Without it a value is written to
/// the program's own group and looked for in every group the program can
/// read. With it, only that group is touched: this is how the app and its
/// AutoFill extension, which are separate programs, share one value.
public enum KeychainValue {
    public enum Access {
        /// Readable in the background once the phone has been unlocked since boot.
        case afterFirstUnlock
        /// Readable only while the phone is unlocked.
        case whenUnlocked
    }

    private static func query(_ service: String, _ account: String, _ group: String?) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecAttrAccount as String: account]
        if let group { q[kSecAttrAccessGroup as String] = group }
        return q
    }

    /// Changes the value in place, and adds it only when there is none.
    /// Deleting first would leave no value at all whenever the add then
    /// failed.
    @discardableResult
    public static func set(_ data: Data, service: String, account: String, access: Access = .afterFirstUnlock,
                           group: String? = nil) -> Bool {
        let match = query(service, account, group)
        let values: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: access == .afterFirstUnlock
                ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let updated = SecItemUpdate(match as CFDictionary, values as CFDictionary)
        guard updated == errSecItemNotFound else { return updated == errSecSuccess }
        return SecItemAdd(match.merging(values) { $1 } as CFDictionary, nil) == errSecSuccess
    }

    /// The value, or nil only when there is none (`errSecItemNotFound`).
    /// Any other answer from the Keychain throws: the phone being locked, or
    /// the item being out of reach, is not the same as no value.
    public static func read(service: String, account: String, group: String? = nil) throws -> Data? {
        var q = query(service, account, group)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status == errSecSuccess ? errSecDecode : status))
        }
        return data
    }

    /// The value, or nil when there is none or it cannot be read.
    public static func get(service: String, account: String, group: String? = nil) -> Data? {
        try? read(service: service, account: account, group: group)
    }

    public static func delete(service: String, account: String, group: String? = nil) {
        SecItemDelete(query(service, account, group) as CFDictionary)
    }
}
