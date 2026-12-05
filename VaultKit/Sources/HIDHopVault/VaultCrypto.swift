import CryptoKit
import Foundation

public enum VaultError: Error, Equatable {
    case locked
    case alreadyExists
    case notFound
    case badFormat(String)
    /// The key offered does not open this vault.
    case wrongKey
    case unsupported(String)
    /// The vault's files are there but cannot be read right now. On a phone
    /// that means the phone is locked.
    case unreadable
    /// A file of the vault is missing, cut short or not valid. Nothing was
    /// changed; the copy from before the last write is beside it.
    case damaged(String)
    /// The list of what opens the vault is not the one the vault's key sealed.
    case tampered
    /// These files are an older state of the vault than this phone last
    /// opened, or a different vault put in its place.
    case notTheVaultThisPhoneKnows
    /// A change of the vault's key is unfinished. Nothing is lost; it is
    /// completed the next time the app opens the vault.
    case changeInProgress
    /// The change would leave the vault with no way in if this phone is lost.
    case wouldLockOut
    /// A copy of a vault on a phone that has never opened it, whose list
    /// is not sealed: an entry could have been added to it by hand. No
    /// longer raised: such a copy opens as a first open, and adoption keeps
    /// nothing from a list it cannot prove. Kept so callers that name it
    /// still build.
    case unsealedCopy
    /// The backup was not sealed with this recovery code, or was changed
    /// after it was sealed.
    case notSealedByThisCode
    /// The backup is of the vault this phone last had, at an older state.
    case olderThanThisPhone
    /// The vault was written by a newer version of the app. It opens, and
    /// nothing is written until the app is updated.
    case newerFormat
    /// The vault was opened on this phone for the first time, from a code.
    /// Nothing is written until the owner has chosen to make it this phone's
    /// vault (`VaultStore.adopt`).
    case needsAdoption
    /// This phone's record of which vault it knows is there but cannot be
    /// read just now (the phone is locked, or the Keychain refused). Nothing
    /// was changed. It is never taken for a phone that knows no vault.
    case pinUnreadable
    /// The vault's key-change file (`rotation.json`) holds bytes that are not
    /// any version's journal. It is kept as it is; the vault opens and can be
    /// backed up or deleted, and nothing else is written. The way out: make
    /// a backup and check it, delete the vault, restore the backup.
    case keyChangeFileDamaged
    /// A restore that did not finish is still recorded on this phone (its
    /// pending pin), and no vault is in place. A copy set aside is not put
    /// back under it (`VaultBackup.putBack`): this phone would expect the
    /// vault that restore was making. Nothing was moved.
    case restoreUnfinished
}

/// Domain-separation strings. Changing one is a format change, never an edit
/// in place.
enum VaultDomain {
    static let root = "hidhop/vault/v1"
    static func info(_ leaf: String) -> Data { Data("\(root)/\(leaf)".utf8) }
}

extension FixedWidthInteger {
    var littleEndianBytes: Data { withUnsafeBytes(of: littleEndian) { Data($0) } }
    var bigEndianBytes: Data { withUnsafeBytes(of: bigEndian) { Data($0) } }
}

func randomBytes(_ count: Int) -> Data {
    var bytes = [UInt8](repeating: 0, count: count)
    var generator = SystemRandomNumberGenerator()
    for i in bytes.indices { bytes[i] = UInt8.random(in: .min ... .max, using: &generator) }
    return Data(bytes)
}

/// The vault root key and what is derived from it.
///
/// The root key is always random. It is never derived from a passphrase or a
/// device, so adding another way to unlock (a second phone, a dongle, the
/// recovery code) is one more wrap of the same key, not a re-encryption.
struct VaultKeys {
    let vaultID: Data
    let epoch: UInt32
    let root: SymmetricKey

    func derive(_ leaf: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: root, salt: vaultID, info: VaultDomain.info(leaf), outputByteCount: 32)
    }

    var itemWrap: SymmetricKey { derive("item-key-wrap") }

    /// Stored in the header and checked after every unwrap, so a key that
    /// decrypts a wrap but is not this vault's key is caught before use.
    var commitment: Data {
        Data(HMAC<SHA256>.authenticationCode(for: vaultID + epoch.littleEndianBytes, using: derive("commit")))
    }
}

/// One encrypted value on disk.
///
///     byte 0      format version (1)
///     byte 1      algorithm (1 = AES-256-GCM)
///     bytes 2-5   key epoch, little-endian
///     bytes 6-17  nonce
///     rest        ciphertext, then the 16-byte tag
///
/// The associated data names the vault, the record type and the record, so a
/// ciphertext cannot be moved to another record or another vault.
enum Blob {
    static let version: UInt8 = 1
    static let aesGCM: UInt8 = 1

    static func associatedData(vaultID: Data, type: String, name: String, epoch: UInt32, schema: Int) -> Data {
        var d = Data(VaultDomain.root.utf8)
        d.append(vaultID)
        d.append(UInt8(type.utf8.count)); d.append(Data(type.utf8))
        d.append(UInt8(truncatingIfNeeded: name.utf8.count)); d.append(Data(name.utf8))
        d.append(epoch.littleEndianBytes)
        d.append(UInt32(schema).littleEndianBytes)
        return d
    }

    static func seal(_ plaintext: Data, key: SymmetricKey, epoch: UInt32, aad: Data) throws -> Data {
        let box = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(), authenticating: aad)
        var out = Data([version, aesGCM])
        out.append(epoch.littleEndianBytes)
        out.append(contentsOf: box.nonce)
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    static func open(_ blob: Data, key: SymmetricKey, aad: Data) throws -> Data {
        let b = Data(blob)
        guard b.count >= 18 + 16 else { throw VaultError.badFormat("encrypted value is too short") }
        guard b[0] == version, b[1] == aesGCM else {
            throw VaultError.unsupported("encrypted value version \(b[0]), algorithm \(b[1])")
        }
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: b[6..<18]),
                                            ciphertext: b[18..<(b.count - 16)], tag: b[(b.count - 16)...])
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw VaultError.wrongKey
        }
    }

    static func epoch(of blob: Data) -> UInt32 {
        let b = Data(blob)
        guard b.count >= 6 else { return 0 }
        return UInt32(b[2]) | UInt32(b[3]) << 8 | UInt32(b[4]) << 16 | UInt32(b[5]) << 24
    }
}

/// Item payloads are padded so the ciphertext length says little about the
/// item: a 4-byte length, the bytes, then zeros up to a 256-byte boundary
/// (1 KiB at least).
enum Padding {
    static func pad(_ data: Data) -> Data {
        var out = UInt32(data.count).littleEndianBytes
        out.append(data)
        let target = max(1024, (out.count + 255) / 256 * 256)
        out.append(Data(count: target - out.count))
        return out
    }

    static func unpad(_ data: Data) throws -> Data {
        let d = Data(data)
        guard d.count >= 4 else { throw VaultError.badFormat("padded value is too short") }
        let n = Int(UInt32(d[0]) | UInt32(d[1]) << 8 | UInt32(d[2]) << 16 | UInt32(d[3]) << 24)
        guard n <= d.count - 4 else { throw VaultError.badFormat("padded value has a bad length") }
        return d[4..<(4 + n)]
    }
}

// MARK: - Wrapping the root key to a recipient

/// Something that can open a wrap of the vault root key: this phone's Secure
/// Enclave key, or the key derived from the recovery code.
public protocol VaultRecipientKey {
    /// P-256 public key, X9.63 uncompressed.
    var publicKey: Data { get }
    func sharedSecret(withEphemeral ephemeralPublicKey: Data) throws -> SharedSecret
}

public struct SoftwareRecipientKey: VaultRecipientKey {
    public let key: P256.KeyAgreement.PrivateKey
    public init(key: P256.KeyAgreement.PrivateKey = P256.KeyAgreement.PrivateKey()) { self.key = key }
    public init(rawRepresentation: Data) throws { key = try P256.KeyAgreement.PrivateKey(rawRepresentation: rawRepresentation) }
    public var publicKey: Data { key.publicKey.x963Representation }
    public func sharedSecret(withEphemeral ephemeralPublicKey: Data) throws -> SharedSecret {
        try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKey))
    }
}

/// One wrap of the root key. Every recipient kind uses the same construction,
/// so an unlocked device can wrap to any recipient from its public key alone.
public struct KeyWrap: Codable, Equatable {
    public static let device = "device"
    public static let recovery = "recovery"
    /// A key held in a HID-HOP dongle's secure element.
    public static let dongle = "dongle"

    public var kind: String
    public var memberID: String
    public var name: String
    public var epoch: UInt32
    public var ephemeralPublicKey: Data
    public var recipientPublicKey: Data
    public var sealed: Data
    public var addedAt: Date
    /// For a dongle: which of its key slots holds the key.
    public var slot: Int?
}

enum Wrap {
    private static func keyEncryptionKey(_ secret: SharedSecret, ephemeral: Data, recipient: Data, kind: String,
                                         vaultID: Data, epoch: UInt32) -> SymmetricKey {
        var info = VaultDomain.info("wrap/" + kind)
        info.append(vaultID)
        info.append(epoch.littleEndianBytes)
        return secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: ephemeral + recipient, sharedInfo: info,
                                              outputByteCount: 32)
    }

    static func wrap(_ keys: VaultKeys, to recipientPublicKey: Data, kind: String, memberID: String, name: String,
                     slot: Int? = nil, now: Date = Date()) throws -> KeyWrap {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let recipient = try P256.KeyAgreement.PublicKey(x963Representation: recipientPublicKey)
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
        let ePub = ephemeral.publicKey.x963Representation
        let kek = keyEncryptionKey(secret, ephemeral: ePub, recipient: recipientPublicKey, kind: kind,
                                   vaultID: keys.vaultID, epoch: keys.epoch)
        let aad = Blob.associatedData(vaultID: keys.vaultID, type: "key-wrap/" + kind, name: memberID,
                                      epoch: keys.epoch, schema: 0)
        let sealed = try Blob.seal(keys.root.withUnsafeBytes { Data($0) }, key: kek, epoch: keys.epoch, aad: aad)
        return KeyWrap(kind: kind, memberID: memberID, name: name, epoch: keys.epoch, ephemeralPublicKey: ePub,
                       recipientPublicKey: recipientPublicKey, sealed: sealed, addedAt: now, slot: slot)
    }

    static func unwrap(_ wrap: KeyWrap, with key: VaultRecipientKey, vaultID: Data) throws -> VaultKeys {
        let secret = try key.sharedSecret(withEphemeral: wrap.ephemeralPublicKey)
        let kek = keyEncryptionKey(secret, ephemeral: wrap.ephemeralPublicKey, recipient: wrap.recipientPublicKey,
                                   kind: wrap.kind, vaultID: vaultID, epoch: wrap.epoch)
        return try open(wrap, with: kek, vaultID: vaultID)
    }

    /// Opens a wrap from the shared secret itself: the 32-byte result of the
    /// key agreement, computed somewhere this code cannot reach into, such as
    /// a secure element in a dongle. The key is derived exactly as above:
    /// HKDF-SHA256 over the secret with the same salt and info, which is what
    /// CryptoKit does with a shared secret. The tests hold the two to that.
    static func unwrap(_ wrap: KeyWrap, sharedSecret: Data, vaultID: Data) throws -> VaultKeys {
        guard sharedSecret.count == 32 else { throw VaultError.wrongKey }
        var info = VaultDomain.info("wrap/" + wrap.kind)
        info.append(vaultID)
        info.append(wrap.epoch.littleEndianBytes)
        let kek = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: sharedSecret),
                                         salt: wrap.ephemeralPublicKey + wrap.recipientPublicKey, info: info, outputByteCount: 32)
        return try open(wrap, with: kek, vaultID: vaultID)
    }

    private static func open(_ wrap: KeyWrap, with kek: SymmetricKey, vaultID: Data) throws -> VaultKeys {
        let aad = Blob.associatedData(vaultID: vaultID, type: "key-wrap/" + wrap.kind, name: wrap.memberID,
                                      epoch: wrap.epoch, schema: 0)
        let root = try Blob.open(wrap.sealed, key: kek, aad: aad)
        guard root.count == 32 else { throw VaultError.badFormat("wrapped key has the wrong length") }
        return VaultKeys(vaultID: vaultID, epoch: wrap.epoch, root: SymmetricKey(data: root))
    }
}

// MARK: - Recovery code

/// The recovery code is a 128-bit secret shown once, when the vault is made.
/// It opens the vault when this phone's own key cannot: after Face ID is
/// reset, or after restoring the app's data to another phone.
///
/// Text form: `HH1-` then 28 Crockford base32 characters in groups of four.
/// The last two characters are a checksum, so a mistyped code is refused
/// before any key is derived from it.
public enum RecoveryCode {
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    public static func generate() -> Data { randomBytes(16) }

    public static func format(_ secret: Data) -> String {
        precondition(secret.count == 16)
        var bits = [Bool]()
        for byte in secret { for i in (0..<8).reversed() { bits.append(byte >> UInt8(i) & 1 == 1) } }
        bits.append(contentsOf: [false, false])                 // 128 bits -> 26 characters
        let sum = [UInt8](SHA256.hash(data: secret))
        for i in (0..<8).reversed() { bits.append(sum[0] >> UInt8(i) & 1 == 1) }
        bits.append(sum[1] & 0x80 != 0); bits.append(sum[1] & 0x40 != 0)   // 10 checksum bits -> 2 characters
        var chars = [Character]()
        for i in stride(from: 0, to: bits.count, by: 5) {
            var v = 0
            for b in bits[i..<(i + 5)] { v = v << 1 | (b ? 1 : 0) }
            chars.append(alphabet[v])
        }
        let groups = stride(from: 0, to: chars.count, by: 4).map { String(chars[$0..<min($0 + 4, chars.count)]) }
        return "HH1-" + groups.joined(separator: "-")
    }

    /// The secret, or nil when the text is not a complete, correct code.
    public static func parse(_ text: String) -> Data? {
        var s = text.uppercased().filter { $0.isLetter || $0.isNumber }
        s = String(s.map { $0 == "O" ? "0" : ($0 == "I" || $0 == "L" ? "1" : $0) })
        guard s.hasPrefix("HH1"), s.count == 31 else { return nil }
        var bits = [Bool]()
        for ch in s.dropFirst(3) {
            guard let v = alphabet.firstIndex(of: ch) else { return nil }
            for i in (0..<5).reversed() { bits.append(v >> i & 1 == 1) }
        }
        var bytes = [UInt8]()
        for i in stride(from: 0, to: 128, by: 8) {
            var v: UInt8 = 0
            for b in bits[i..<(i + 8)] { v = v << 1 | (b ? 1 : 0) }
            bytes.append(v)
        }
        let secret = Data(bytes)
        return format(secret).filter({ $0 != "-" }) == "HH1" + s.dropFirst(3) ? secret : nil
    }

    /// The key a backup is sealed with (docs/vault-backup.md §3). Derived
    /// when a code is typed and dropped with it; never stored.
    static func sealKey(secret: Data, vaultID: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: vaultID,
                               info: VaultDomain.info("backup-seal/") + Data([1]), outputByteCount: 32)
    }

    /// The P-256 key the recovery wrap is made to. Derived, never stored.
    public static func recipientKey(secret: Data, vaultID: Data) throws -> SoftwareRecipientKey {
        for counter in UInt8(0)..<UInt8(255) {
            var info = VaultDomain.info("recovery-p256")
            info.append(counter)
            let seed = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: vaultID, info: info,
                                              outputByteCount: 32)
            if let key = try? SoftwareRecipientKey(rawRepresentation: seed.withUnsafeBytes { Data($0) }) { return key }
        }
        throw VaultError.badFormat("no recovery key could be derived")
    }
}
