import CryptoKit
import Foundation

/// What a backup holds, as shown before it is restored and after it is
/// checked. Every count here was read from decrypted, verified contents.
public struct BackupSummary: Equatable {
    public var backupID: Data
    public var vaultID: Data
    public var epoch: UInt32
    public var madeAt: Date
    public var phoneName: String
    public var appVersion: String
    public var logins: Int
    public var files: Int
    /// Files in the backup that no login names. Not restored.
    public var unreferencedFiles: Int
    /// The recovery codes that sealed the backup, as the backup's own list
    /// names them. Any one of them restores it. The names come from inside
    /// the file: they say what the file says, not which code is current.
    public var sealedBy: [KeyWrap]
    /// The code that was typed: one of `sealedBy`.
    public var openedBy: KeyWrap
    var commitment: Data
    /// Everything on the backup's list. After a restore only this phone, the
    /// code that sealed it, and what the owner ticks keep opening the vault.
    public var openers: [KeyWrap]
}

/// A backup the app made, kept by the app (not in the vault) so it can say
/// which backups an entry removed later can still open.
public struct BackupRecord: Codable, Equatable {
    public var backupID: Data
    public var vaultID: Data
    public var epoch: UInt32
    public var madeAt: Date
    /// The names of the codes that sealed it.
    public var codeNames: [String]
    /// Their entries' ids. A code whose entry is still on the vault's list
    /// restores this backup; the list's later key changes do not matter.
    public var codeIDs: [String]
    /// When the file was read back from where it was written and passed the
    /// full check.
    public var checkedAt: Date?

    /// Whether any code on `wraps` restores this backup.
    public func restorable(by wraps: [KeyWrap]) -> Bool {
        wraps.contains { $0.kind == KeyWrap.recovery && codeIDs.contains($0.memberID) }
    }
}

/// A vault backup (docs/vault-backup.md §4):
///
///     "HHBK"  u8 version  16-byte vault id
///     u32 LE length, cover (canonical JSON)
///     u32 LE count, count × (u32 LE length, VD §3.5 blob)
///     u8 n, n × 32-byte seal
///
/// The pieces, opened and joined, are framed records (manifest, header,
/// logins, one per attached file, end) and zeros to a 64 KiB boundary. Each
/// seal is an HMAC under a key derived from one recovery code typed when the
/// backup was made, over every byte before the seal count; the cover lists
/// those codes' entries in the same order.
public enum VaultBackup {
    static let magic = Data("HHBK".utf8)
    static let version: UInt8 = 1
    static let maxCover = 64 << 10
    static let chunkSize = 1 << 20
    static let maxPiece = chunkSize + 34
    /// 4 GiB: far beyond any vault, small enough that a bad count is refused
    /// before anything is allocated for it.
    static let maxChunks = 4096
    static let padding = 64 << 10
    static let maxSeals = 8
    /// The most logins and attached files one backup holds. Making a backup
    /// holds the vault in memory a few times over, and a phone ends an app
    /// that asks for too much, so a larger vault is refused with a plain
    /// message rather than ending the app at every attempt. A var so tests
    /// can lower it.
    static var maxVaultBytes = 128 << 20
    /// The largest file `parse` takes: room for a vault at `maxVaultBytes`
    /// with its framing and padding. Anything larger is refused before a
    /// byte of it is copied. The app reads no larger file into memory: one
    /// number, here.
    public static let maxFileBytes = 192 << 20
    public static let fileExtension = "hhvault"

    /// The one recovery entry a restore needs before anything is decrypted:
    /// the code that sealed the backup. No names, dates or other entries.
    struct CoverEntry: Codable, Equatable {
        var memberID: String
        var epoch: UInt32
        var ephemeralPublicKey: Data
        var recipientPublicKey: Data
        var sealed: Data

        init(_ wrap: KeyWrap) {
            memberID = wrap.memberID; epoch = wrap.epoch; ephemeralPublicKey = wrap.ephemeralPublicKey
            recipientPublicKey = wrap.recipientPublicKey; sealed = wrap.sealed
        }

        var wrap: KeyWrap {
            KeyWrap(kind: KeyWrap.recovery, memberID: memberID, name: "", epoch: epoch, ephemeralPublicKey: ephemeralPublicKey,
                    recipientPublicKey: recipientPublicKey, sealed: sealed, addedAt: Date(timeIntervalSince1970: 0))
        }
    }

    struct Cover: Codable, Equatable {
        var format: Int
        var backupID: Data
        var epoch: UInt32
        var codes: [CoverEntry]
    }

    struct Manifest: Codable {
        var madeAt: Date
        var appVersion: String
        var phoneName: String
        var logins: Int
        var files: Int
        var epoch: UInt32
    }

    enum RecordType: UInt8 { case manifest = 1, header = 2, logins = 3, file = 4, end = 5 }

    struct Parsed {
        var vaultID: Data
        var cover: Cover
        /// Every byte before the piece count; its hash is in each piece's
        /// associated data.
        var prefix: Data
        var pieces: [Data]
        /// Every byte before the seal count.
        var unsealed: Data
        var seals: [Data]
    }

    struct Contents {
        var manifest: Manifest
        var header: VaultStore.Header
        var headerBytes: Data
        var itemsBytes: Data
        var items: [VaultItem]
        var files: [UUID: Data]
        var unreferenced: Int
    }

    private static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys]
        return e
    }()

    private static let decoder = JSONDecoder()

    static func pieceKey(_ keys: VaultKeys, backupID: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: keys.root, salt: keys.vaultID,
                               info: VaultDomain.info("backup/") + Data([UInt8(backupID.count)]) + backupID,
                               outputByteCount: 32)
    }

    static func pieceAAD(prefix: Data, index: Int, count: Int) -> Data {
        var d = VaultDomain.info("backup-piece")
        d.append(Data(SHA256.hash(data: prefix)))
        d.append(UInt32(index).littleEndianBytes)
        d.append(UInt32(count).littleEndianBytes)
        return d
    }

    static func seal(_ unsealed: Data, secret: Data, vaultID: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Data(SHA256.hash(data: unsealed)),
                                             using: RecoveryCode.sealKey(secret: secret, vaultID: vaultID)))
    }

    // MARK: Building

    private static func frame(_ type: RecordType, _ bytes: Data) -> Data {
        var d = Data([type.rawValue])
        d.append(UInt32(bytes.count).littleEndianBytes)
        d.append(bytes)
        return d
    }

    /// Everything but the seal.
    static func build(headerBytes: Data, codes: [KeyWrap], itemsBytes: Data, files: [(UUID, Data)], manifest: Manifest,
                      keys: VaultKeys, backupID: Data = randomBytes(16)) throws -> Data {
        var plain = frame(.manifest, try encoder.encode(manifest))
        plain.append(frame(.header, headerBytes))
        plain.append(frame(.logins, itemsBytes))
        for (id, bytes) in files { plain.append(frame(.file, withUnsafeBytes(of: id.uuid) { Data($0) } + bytes)) }
        plain.append(frame(.end, Data()))
        plain.append(Data(count: (plain.count + padding - 1) / padding * padding - plain.count))

        let count = (plain.count + chunkSize - 1) / chunkSize
        guard count <= maxChunks else { throw VaultError.unsupported("the vault is too large for one backup") }
        let cover = try encoder.encode(Cover(format: Int(version), backupID: backupID, epoch: keys.epoch,
                                             codes: codes.map(CoverEntry.init)))
        guard cover.count <= maxCover else { throw VaultError.unsupported("the backup's cover is too large") }
        var out = magic
        out.append(version)
        out.append(keys.vaultID)
        out.append(UInt32(cover.count).littleEndianBytes)
        out.append(cover)
        let prefix = out
        let key = pieceKey(keys, backupID: backupID)
        out.append(UInt32(count).littleEndianBytes)
        for index in 0..<count {
            let start = index * chunkSize
            let sealed = try Blob.seal(Data(plain[start..<min(start + chunkSize, plain.count)]), key: key, epoch: keys.epoch,
                                       aad: pieceAAD(prefix: prefix, index: index, count: count))
            out.append(UInt32(sealed.count).littleEndianBytes)
            out.append(sealed)
        }
        return out
    }

    // MARK: Reading

    /// Reads through `data` in place. What it returns are slices of `data`,
    /// not copies, so a large file is not held twice; offsets count from the
    /// slice's own start, so a slice passed in reads correctly.
    struct Reader {
        let data: Data
        var offset = 0
        init(_ data: Data) { self.data = data }
        var atEnd: Bool { offset == data.count }
        /// Everything not yet read.
        var rest: Data { data[(data.startIndex + offset)...] }

        mutating func bytes(_ n: Int) throws -> Data {
            guard n >= 0, n <= data.count - offset else { throw VaultError.damaged("the backup file is cut short") }
            let start = data.startIndex + offset
            offset += n
            return data[start..<(start + n)]
        }

        mutating func byte() throws -> UInt8 {
            let b = try bytes(1)
            return b[b.startIndex]
        }

        mutating func u32() throws -> Int {
            let b = try bytes(4), s = b.startIndex
            return Int(UInt32(b[s]) | UInt32(b[s + 1]) << 8 | UInt32(b[s + 2]) << 16 | UInt32(b[s + 3]) << 24)
        }
    }

    /// The file's structure, with every length checked against its limit
    /// before anything is read for it. Nothing is authenticated yet.
    static func parse(_ data: Data) throws -> Parsed {
        guard data.count <= maxFileBytes else { throw VaultError.unsupported("this backup is too large to open on this phone") }
        var r = Reader(data)
        guard data.count >= 9, try r.bytes(4) == magic else { throw VaultError.badFormat("this is not a HID-HOP vault backup") }
        let v = try r.byte()
        guard v == version else { throw VaultError.unsupported("backup version \(v); update the app") }
        let vaultID = Data(try r.bytes(16))
        let coverLength = try r.u32()
        guard coverLength <= maxCover else { throw VaultError.damaged("the backup's cover is not valid") }
        let coverBytes = Data(try r.bytes(coverLength))
        // Canonical only: a cover with unknown, repeated or reordered fields
        // is not one this app wrote. Each code is listed once: two entries
        // with one id or one public key are not a cover this app makes.
        guard let cover = try? decoder.decode(Cover.self, from: coverBytes), (try? encoder.encode(cover)) == coverBytes,
              cover.format == Int(version), cover.backupID.count == 16, (1...maxSeals).contains(cover.codes.count),
              Set(cover.codes.map(\.memberID)).count == cover.codes.count,
              Set(cover.codes.map(\.recipientPublicKey)).count == cover.codes.count else {
            throw VaultError.damaged("the backup's cover is not valid")
        }
        let prefix = data.prefix(r.offset)
        let count = try r.u32()
        guard count >= 1, count <= maxChunks else { throw VaultError.damaged("the backup's piece count is not valid") }
        var pieces: [Data] = []
        for _ in 0..<count {
            let length = try r.u32()
            guard length <= maxPiece else { throw VaultError.damaged("a piece of the backup is too large") }
            pieces.append(try r.bytes(length))
        }
        let unsealed = data.prefix(r.offset)
        var seals: [Data] = []
        if !r.atEnd {
            let n = Int(try r.byte())
            guard n == cover.codes.count else { throw VaultError.damaged("the backup's seals do not match its cover") }
            for _ in 0..<n { seals.append(Data(try r.bytes(32))) }
            guard r.atEnd else { throw VaultError.damaged("the backup file has extra data at the end") }
        }
        return Parsed(vaultID: vaultID, cover: cover, prefix: prefix, pieces: pieces, unsealed: unsealed, seals: seals)
    }

    /// Opens the pieces with the vault's key and checks everything in them
    /// (§6): the records in order, the header against the cover and the key,
    /// every login, and every file a login names.
    static func open(_ parsed: Parsed, keys: VaultKeys) throws -> Contents {
        let cover = parsed.cover
        guard keys.vaultID == parsed.vaultID, keys.epoch == cover.epoch else { throw VaultError.wrongKey }
        let key = pieceKey(keys, backupID: cover.backupID)
        var plain = Data()
        for (index, piece) in parsed.pieces.enumerated() {
            let aad = pieceAAD(prefix: parsed.prefix, index: index, count: parsed.pieces.count)
            guard Blob.epoch(of: piece) == cover.epoch, let opened = try? Blob.open(piece, key: key, aad: aad) else { throw VaultError.tampered }
            plain.append(opened)
        }

        var r = Reader(plain)
        func record(_ expected: RecordType) throws -> Data {
            guard try r.byte() == expected.rawValue else { throw VaultError.damaged("the backup's contents are not in order") }
            return try r.bytes(r.u32())
        }
        guard let manifest = try? decoder.decode(Manifest.self, from: Data(record(.manifest))) else {
            throw VaultError.damaged("the backup's contents are not valid")
        }
        let headerBytes = Data(try record(.header))
        let itemsBytes = Data(try record(.logins))
        // The files stay slices of the opened contents, not copies of them.
        var files: [UUID: Data] = [:]
        while true {
            let type = try r.byte()
            let body = try r.bytes(r.u32())
            if type == RecordType.end.rawValue, body.isEmpty { break }
            guard type == RecordType.file.rawValue, body.count >= 16 else {
                throw VaultError.damaged("the backup's contents are not in order")
            }
            let id = body.prefix(16).withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
            guard files[id] == nil else { throw VaultError.damaged("a file appears twice in the backup") }
            files[id] = body.dropFirst(16)
        }
        guard r.rest.allSatisfy({ $0 == 0 }) else { throw VaultError.damaged("the backup's contents are not valid") }

        // The header: one this version knows field for field, the vault the
        // file names, at the key that opened it, its list sealed, and every
        // code in the cover on that list as the cover gives it.
        guard !VaultStore.hasUnknownFields(headerBytes) else { throw VaultError.newerFormat }
        guard let header = try? decoder.decode(VaultStore.Header.self, from: headerBytes), header.format == 0 else {
            throw VaultError.damaged("the backup's header is not valid")
        }
        guard header.vaultID == parsed.vaultID, header.epoch == cover.epoch, header.commitment == keys.commitment,
              VaultStore.checkSealedList(header, keys: keys),
              cover.codes.allSatisfy({ entry in
                  header.wraps.contains { $0.kind == KeyWrap.recovery && CoverEntry($0) == entry } }) else {
            throw VaultError.tampered
        }

        let items = try VaultStore.openRecords(itemsBytes, keys: keys)
        var named = Set<UUID>()
        for attachment in items.flatMap(\.attachments) {
            guard let bytes = files[attachment.id] else { throw VaultError.damaged("a file is missing from the backup") }
            _ = try VaultStore.openAttachment(bytes, attachment: attachment, vaultID: keys.vaultID)
            named.insert(attachment.id)
        }
        guard manifest.logins == items.count, manifest.files == named.count, manifest.epoch == header.epoch else {
            throw VaultError.damaged("the backup's contents do not match its list")
        }
        return Contents(manifest: manifest, header: header, headerBytes: headerBytes, itemsBytes: itemsBytes, items: items,
                        files: files.filter { named.contains($0.key) }, unreferenced: files.count - named.count)
    }

    static func summary(_ c: Contents, parsed: Parsed, opener: CoverEntry) -> BackupSummary {
        let sealers = parsed.cover.codes.compactMap { entry in c.header.wraps.first { CoverEntry($0) == entry } }
        return BackupSummary(backupID: parsed.cover.backupID, vaultID: parsed.vaultID, epoch: parsed.cover.epoch,
                             madeAt: c.manifest.madeAt, phoneName: c.manifest.phoneName, appVersion: c.manifest.appVersion,
                             logins: c.items.count, files: c.files.count, unreferencedFiles: c.unreferenced, sealedBy: sealers,
                             openedBy: sealers.first { CoverEntry($0) == opener }!, commitment: c.header.commitment,
                             openers: c.header.wraps)
    }

    /// The typed code's seal first; then the key from the code's entry;
    /// then everything else. A code that did not seal the file is refused
    /// before anything inside it is read.
    static func verify(_ data: Data, recoveryCode: String) throws -> (parsed: Parsed, contents: Contents, summary: BackupSummary) {
        guard let secret = RecoveryCode.parse(recoveryCode) else { throw VaultError.wrongKey }
        let parsed = try parse(data)
        let recipient = try RecoveryCode.recipientKey(secret: secret, vaultID: parsed.vaultID)
        guard let index = parsed.cover.codes.firstIndex(where: { $0.recipientPublicKey == recipient.publicKey }) else {
            throw VaultError.notSealedByThisCode
        }
        guard index < parsed.seals.count,
              HMAC<SHA256>.isValidAuthenticationCode(parsed.seals[index], authenticating: Data(SHA256.hash(data: parsed.unsealed)),
                                                     using: RecoveryCode.sealKey(secret: secret, vaultID: parsed.vaultID))
        else { throw VaultError.notSealedByThisCode }
        let entry = parsed.cover.codes[index]
        let keys = try Wrap.unwrap(entry.wrap, with: recipient, vaultID: parsed.vaultID)
        let contents = try open(parsed, keys: keys)
        return (parsed, contents, summary(contents, parsed: parsed, opener: entry))
    }

    // MARK: Public

    /// Checks a backup with one of the codes that sealed it, without writing
    /// anything.
    public static func check(_ data: Data, recoveryCode: String) throws -> BackupSummary {
        try verify(data, recoveryCode: recoveryCode).summary
    }

    public enum Warning: Equatable {
        /// This phone last had the same vault at a later state (a higher key
        /// number, or the same number with another key).
        case olderThanThisPhone
        /// This phone last had a different vault.
        case otherVaultThanThisPhone
    }

    /// What the owner is asked to confirm before this backup is restored
    /// here (§6 step 4).
    public static func warning(for summary: BackupSummary, pins: VaultPinStore?) -> Warning? {
        warning(for: summary, known: pins?.load())
    }

    static func warning(for summary: BackupSummary, known: VaultPins?) -> Warning? {
        guard let known else { return nil }
        let pins = [known.current] + (known.pending.map { [$0] } ?? [])
        guard pins.contains(where: { $0.vaultID == summary.vaultID }) else { return .otherVaultThanThisPhone }
        let older = pins.contains {
            $0.vaultID == summary.vaultID
                && ($0.epoch > summary.epoch || ($0.epoch == summary.epoch && $0.commitment != summary.commitment))
        }
        return older ? .olderThanThisPhone : nil
    }

    public struct Restored {
        public var store: VaultStore
        public var summary: BackupSummary
        /// Where whatever was in the vault's folders before went: a copy that
        /// came with this phone's own backup and that no code or key of this
        /// phone ever opened, files left without a header, or a plain file or
        /// link at a vault's path. Never deleted here; the owner removes them
        /// once the restored vault has been opened with Face ID in a later
        /// session. `setAsideFolders` lists them again at any time.
        public var setAside: [URL]
    }

    /// The steps of a restore after it has begun to change the phone.
    enum RestoreStep: Equatable { case setAside(Int), pinSave, rename, open }
    /// Tests only: make a restore fail at one step after it has begun to
    /// change the phone, as a full disk or a refused Keychain would.
    static var failRestoreAt: RestoreStep?

    private static func failIfAsked(_ step: RestoreStep) throws {
        if failRestoreAt == step { throw VaultError.unsupported("stopped for a test") }
    }

    /// Whether a device entry made to a public key is on the list of a vault.
    public enum DeviceListing: Equatable {
        case listed(memberID: String)
        case notListed
        /// A header is there that cannot be read or decoded. Never taken for
        /// `notListed`.
        case unknown
    }

    /// Looks for a device entry made to `publicKey` on the header in each of
    /// `folders`. Reads only the headers' public lists; nothing is opened or
    /// written.
    public static func listing(of publicKey: Data, in folders: [URL]) -> DeviceListing {
        var unknown = false
        for folder in distinct(folders) {
            let url = folder.appendingPathComponent("header.json")
            var info = stat()
            if stat(url.path, &info) != 0 {
                // Nothing there, or the vault's path is a plain file: no
                // header. Anything else the system will not say.
                if errno != ENOENT && errno != ENOTDIR { unknown = true }
                continue
            }
            guard let bytes = try? Data(contentsOf: url),
                  let header = try? VaultStore.decoder.decode(VaultStore.Header.self, from: bytes) else {
                unknown = true
                continue
            }
            if let wrap = header.wraps.first(where: { $0.kind == KeyWrap.device && $0.recipientPublicKey == publicKey }) {
                return .listed(memberID: wrap.memberID)
            }
        }
        return unknown ? .unknown : .notListed
    }

    /// The phone's pins, when no folder in `folders` holds a vault this phone
    /// knows; throws otherwise. A vault this phone knows is a header in any
    /// folder while the phone has a pin, or a header whose list has a device
    /// entry made to the key this phone holds now (`currentDeviceKey`): that
    /// key opens the vault, so it is this phone's, pin or no pin, and it is
    /// refused as a pinned phone's is (`alreadyExists`). A header that cannot
    /// be read or decoded, with such a key on the phone, counts as listing it.
    private static func pinsWhenNothingKnown(in folders: [URL], pins: VaultPinStore, currentDeviceKey: Data?) throws -> VaultPins? {
        let known: VaultPins?
        do { known = try pins.read() } catch { throw VaultError.pinUnreadable }
        // A vault in a format this version cannot open is never set aside
        // for a restore: nothing here can tell whose it is, and the version
        // that made it can.
        for folder in folders where VaultStore(directory: folder).madeByNewerVersion { throw VaultError.newerFormat }
        for folder in folders where VaultStore(directory: folder).exists && known != nil { throw VaultError.alreadyExists }
        if let currentDeviceKey, listing(of: currentDeviceKey, in: folders) != .notListed { throw VaultError.alreadyExists }
        return known
    }

    /// Throws what `restore` would throw, with the same arguments, before it
    /// reads the backup: for the app to decide whether to offer a restore at
    /// all. `restore` applies the same rule itself.
    public static func checkRestorable(into directory: URL, otherVaultFolders: [URL] = [], pins: VaultPinStore,
                                       currentDeviceKey: Data?) throws {
        _ = try pinsWhenNothingKnown(in: distinct([directory] + otherVaultFolders), pins: pins,
                                     currentDeviceKey: currentDeviceKey)
    }

    /// Restores a backup (§6). `directory` and every folder in
    /// `otherVaultFolders` must hold no vault this phone knows: a phone with
    /// a pin has a live vault, and a restore never goes over one; nor over a
    /// vault whose list has a device entry made to `currentDeviceKey`, the
    /// public key of the key this phone holds now (nil when it holds none),
    /// which is never the restore's own `deviceKey`. A pin that cannot be
    /// read refuses the restore (`pinUnreadable`); taken for no pin, it would
    /// set the live vault aside. A vault found where this phone has no pin
    /// and that this phone's key does not open came with the phone's own
    /// backup; it is moved aside, not deleted. So is a folder with files and
    /// no header, and a plain file or a link at a vault's path.
    ///
    /// The restored vault is built beside `directory`: opened as a first
    /// open with its list proved by the seal, then adopted, so it gets a new
    /// key (the backup's key number plus one) held by this phone, the typed
    /// code, further codes typed now, and the entries in `alsoKeep`. Then
    /// everything in the way is set aside (a folder with a marker saying a
    /// restore set it aside, noted as finished once the restored vault is in
    /// place), the pin is recorded as pending
    /// and marked as a restore's, the folder moved into place in one rename,
    /// and the vault opened, which makes the pin current. A failure at any
    /// of those steps puts each of them back: the restored folder out, every
    /// set-aside folder in its place, the pin as it was. A stop before the
    /// rename that leaves no time for that (the app ended) leaves a staging
    /// folder and a pending pin that `removeLeftovers` clears.
    ///
    /// The caller has saved `deviceKey` on this phone before calling, beside
    /// the key it holds now and not over it, so a stop after the rename
    /// leaves a vault this phone can open, and a failure leaves the key it
    /// holds now in place.
    public static func restore(_ data: Data, recoveryCode: String, into directory: URL, otherVaultFolders: [URL] = [],
                               pins: VaultPinStore, currentDeviceKey: Data?, deviceKey: VaultRecipientKey,
                               deviceID: String, deviceName: String, moreCodes: [String] = [],
                               alsoKeep: Set<String> = [], acceptWarning: Bool = false) throws -> Restored {
        let files = FileManager.default
        let folders = distinct([directory] + otherVaultFolders)
        let known = try pinsWhenNothingKnown(in: folders, pins: pins, currentDeviceKey: currentDeviceKey)

        let (_, contents, summary) = try verify(data, recoveryCode: recoveryCode)
        if !acceptWarning, let warning = warning(for: summary, known: known) {
            throw warning == .olderThanThisPhone ? VaultError.olderThanThisPhone : VaultError.notTheVaultThisPhoneKnows
        }

        let parent = directory.deletingLastPathComponent()
        let staging = parent.appendingPathComponent(directory.lastPathComponent + ".restoring-" + UUID().uuidString,
                                                    isDirectory: true)
        defer { try? files.removeItem(at: staging) }
        let attachments = staging.appendingPathComponent("attachments", isDirectory: true)
        try files.createDirectory(at: attachments, withIntermediateDirectories: true)
        try VaultStore.writeFile(contents.itemsBytes, to: staging.appendingPathComponent("items.json"))
        for (id, bytes) in contents.files { try VaultStore.writeFile(bytes, to: attachments.appendingPathComponent(id.uuidString)) }
        try VaultStore.writeFile(contents.headerBytes, to: staging.appendingPathComponent("header.json"))

        let firstOpen = StagingPins()
        let staged = VaultStore(directory: staging, pins: firstOpen)
        try staged.unlock(recoveryCode: recoveryCode)
        staged.listProvenBySeal = true
        try staged.adopt(deviceKey: deviceKey, deviceID: deviceID, deviceName: deviceName, recoveryCode: recoveryCode,
                         moreCodes: moreCodes, alsoKeep: alsoKeep)
        guard let made = firstOpen.pins?.current else { throw VaultError.unsupported("the restored vault could not be recorded") }
        staged.lock()
        // The adoption kept the backup's header and logins beside the new
        // ones, as every key change does. Here they are the backup's list
        // and its logins under the backup's key, which the restored vault
        // has no use for and which a later device backup would carry along.
        for name in ["header.previous.json", "items.previous.json"] {
            let url = staging.appendingPathComponent(name)
            if VaultStore.entryKind(url) != .absent { try files.removeItem(at: url) }
        }

        // Nothing has changed on this phone yet. Everything in the way is
        // listed before anything moves.
        let plan = try clearing(folders)

        // From here: aside, pin, rename, open; and on any failure each step
        // taken is put back, so the phone is left as it was found.
        var movedAside: [(folder: URL, aside: URL)] = []
        var removed: [URL] = []
        var pinTouched = false
        var inPlace = false
        do {
            for (index, step) in plan.enumerated() {
                try failIfAsked(.setAside(index))
                switch step {
                case .remove(let folder):
                    // Not recursive: it was empty when listed, and anything
                    // that has arrived in it since stops the restore.
                    guard rmdir(folder.path) == 0 else {
                        throw VaultError.unsupported("a folder could not be cleared for the restore")
                    }
                    removed.append(folder)
                case .setAside(let folder, let isDirectory):
                    let aside = folder.deletingLastPathComponent()
                        .appendingPathComponent(folder.lastPathComponent + ".aside-" + UUID().uuidString, isDirectory: isDirectory)
                    try files.moveItem(at: folder, to: aside)
                    movedAside.append((folder, aside))
                    // Said at the set-aside, so the app never has to guess
                    // later whether this restore got as far as its rename.
                    if isDirectory {
                        SetAsideMarker.write(SetAsideMarker(reason: .restore, at: Date(), restoring: made), into: aside)
                    }
                }
            }
            try failIfAsked(.pinSave)
            pinTouched = true
            guard pins.save(VaultPins(current: known?.current ?? made, pending: made, listSealed: true, restoring: true)) else {
                throw VaultError.unsupported("the restore could not be recorded on this phone")
            }
            try failIfAsked(.rename)
            try files.moveItem(at: staging, to: directory)
            inPlace = true
            // The restored vault is in place: what was set aside for it was
            // set aside by a restore that finished. A stop before this is
            // noted at the next launch (`removeLeftovers`).
            for (_, aside) in movedAside { SetAsideMarker.noteFinished(in: aside) }
            try failIfAsked(.open)
            let store = VaultStore(directory: directory, pins: pins)
            try store.unlock(recoveryCode: recoveryCode)
            return Restored(store: store, summary: summary, setAside: movedAside.map(\.aside))
        } catch {
            if inPlace { try? files.moveItem(at: directory, to: staging) }       // removed with the staging folder
            for (folder, aside) in movedAside.reversed() {
                guard (try? files.moveItem(at: aside, to: folder)) != nil else { continue }
                SetAsideMarker.remove(from: folder)                              // back as it was found
            }
            for folder in removed { try? files.createDirectory(at: folder, withIntermediateDirectories: false) }
            if pinTouched {
                if let known { pins.save(known) } else { pins.clear() }
            }
            throw error
        }
    }

    private enum Clearing {
        case setAside(URL, isDirectory: Bool)
        case remove(URL)
    }

    /// What has to move before a restored vault can take its place. A folder
    /// that cannot be listed is refused, never taken for empty; a plain file
    /// or a link at a vault's path is set aside like a folder, never deleted.
    private static func clearing(_ folders: [URL]) throws -> [Clearing] {
        var plan: [Clearing] = []
        for folder in folders {
            switch VaultStore.entryKind(folder) {
            case .absent:
                continue
            case .unknown:
                throw VaultError.unreadable
            case .directory:
                guard let names = try? FileManager.default.contentsOfDirectory(atPath: folder.path) else {
                    throw VaultError.unreadable
                }
                plan.append(names.isEmpty ? .remove(folder) : .setAside(folder, isDirectory: true))
            case .file, .other:
                plan.append(.setAside(folder, isDirectory: false))
            }
        }
        return plan
    }

    private static func distinct(_ folders: [URL]) -> [URL] {
        var seen = Set<String>()
        return folders.filter { seen.insert($0.standardizedFileURL.path).inserted }
    }

    /// At launch (§6 step 1), with every folder a vault can be in: clears
    /// what a restore left when it stopped before its rename. The staging
    /// folder beside the vault's folder is the only proof that it stopped
    /// there, so it is removed only once the pending pin that restore
    /// recorded is gone, never before:
    /// - The pin is read first. A launch that cannot read it changes nothing
    ///   at all and leaves everything for a later launch.
    /// - A restore's pending pin is cleared (or saved without its restore
    ///   part, when the phone had a vault before) only when a staging folder
    ///   is found and no folder holds a vault's header. The pin is then read
    ///   again, and the staging folders go only if that read succeeds and no
    ///   longer shows the restore's pending pin; a save that was refused, or
    ///   a clear that did not take, leaves them for a later launch.
    /// - Staging folders are removed straight away when the pin is no
    ///   restore's pending pin: none, one not marked as a restore's, or one
    ///   whose pending vault is in place (the restore got past its rename).
    ///   With a restore's pending pin, its vault not in place, and another
    ///   vault's header there, nothing is removed or cleared.
    /// A key change's pending pin is never cleared here, wherever its vault
    /// is. Never adopts anything. In a set-aside folder it writes one thing
    /// only: its marker's note that the restore finished, when the vault
    /// that restore made is in place (a stop came between the rename and
    /// that note).
    ///
    /// Not to be called while a restore may be running.
    public static func removeLeftovers(besides directories: [URL], pins: VaultPinStore) {
        let files = FileManager.default
        let directories = distinct(directories)
        var staging: [URL] = []
        for directory in directories {
            let parent = directory.deletingLastPathComponent()
            let prefix = directory.lastPathComponent + ".restoring-"
            for name in (try? files.contentsOfDirectory(atPath: parent.path)) ?? [] where name.hasPrefix(prefix) {
                staging.append(parent.appendingPathComponent(name))
            }
        }
        // The pin first: nothing is removed or written while it cannot be read.
        let known: VaultPins?
        do { known = try pins.read() } catch { return }
        let inPlace = directories.compactMap(pinOfHeader(in:))
        for aside in setAsideFolders(besides: directories) {
            guard let marker = SetAsideMarker.read(in: aside), marker.reason == .restore, marker.finished != true,
                  let made = marker.restoring, inPlace.contains(made) else { continue }
            SetAsideMarker.noteFinished(in: aside)
        }
        guard !staging.isEmpty else { return }
        if var known, known.restoring == true, let pending = known.pending, !inPlace.contains(pending) {
            // A restore's pending pin, and the vault it was making is not in
            // place: cleared only with no vault's header anywhere.
            guard !directories.contains(where: { VaultStore(directory: $0).exists }) else { return }
            if pending == known.current {
                pins.clear()
            } else {
                known.pending = nil
                known.restoring = nil
                pins.save(known)
            }
            let after: VaultPins?
            do { after = try pins.read() } catch { return }
            if let after, after.restoring == true, after.pending == pending { return }
        }
        for url in staging { try? files.removeItem(at: url) }
    }

    /// The folders (or files) a restore set aside beside any of
    /// `directories`, by their `.aside-` names.
    public static func setAsideFolders(besides directories: [URL]) -> [URL] {
        var found: [URL] = []
        for directory in distinct(directories) {
            let parent = directory.deletingLastPathComponent()
            let prefix = directory.lastPathComponent + ".aside-"
            let names = (try? FileManager.default.contentsOfDirectory(atPath: parent.path)) ?? []
            for name in names.sorted() where name.hasPrefix(prefix) {
                let url = parent.appendingPathComponent(name, isDirectory: false)
                found.append(VaultStore.entryKind(url) == .directory ? parent.appendingPathComponent(name, isDirectory: true) : url)
            }
        }
        return found
    }

    /// The directory among `directories` whose set-aside name `aside` has,
    /// nil when it is none of theirs.
    private static func owner(of aside: URL, in directories: [URL]) -> URL? {
        let name = aside.lastPathComponent
        let parent = aside.deletingLastPathComponent().standardizedFileURL.path
        let owners = distinct(directories).filter {
            $0.deletingLastPathComponent().standardizedFileURL.path == parent && name.hasPrefix($0.lastPathComponent + ".aside-")
        }
        // The longest name wins, should one directory's name begin another's.
        return owners.max(by: { $0.lastPathComponent.count < $1.lastPathComponent.count })
    }

    /// A folder (or file) set aside beside a vault's folder, as the app
    /// describes it (docs/vault-backup.md §6 step 2). Everything here is read
    /// without a key, from the copy's marker and its public header; none of
    /// it decides what opens a vault.
    public struct SetAsideCopy: Equatable {
        public enum Origin: Equatable {
            /// A restore set it aside and did not finish: its pending pin is
            /// still recorded, or the vault it was restoring never reached
            /// its place.
            case unfinishedRestore
            /// A restore set it aside, and the restored vault reached its
            /// place.
            case finishedRestore
            /// Set aside when the vault was moved to the shared folder.
            case move
            /// No marker this version reads: set aside before markers
            /// existed, or a plain file.
            case unknown
        }

        public var url: URL
        public var origin: Origin
        /// When it was set aside, as its marker says.
        public var setAsideAt: Date?
        /// From its header, which needs no key: when that vault was made,
        /// and how many entries its list has. Nil when there is no header
        /// that reads.
        public var madeAt: Date?
        public var entries: Int?
        /// Nothing at all is in the place it would go back to.
        public var placeIsEmpty: Bool
    }

    /// Every folder or file set aside beside `directories`, described. The
    /// pin only shapes the wording: one that cannot be read is taken for no
    /// pending restore, and the copy is then judged by its marker.
    public static func setAsideCopies(besides directories: [URL], pins: VaultPinStore) -> [SetAsideCopy] {
        let directories = distinct(directories)
        let known = try? pins.read()
        let inPlace = directories.compactMap(pinOfHeader(in:))
        return setAsideFolders(besides: directories).map { url in
            let marker = SetAsideMarker.read(in: url)
            let origin: SetAsideCopy.Origin
            switch marker?.reason {
            case nil:
                origin = .unknown
            case .move?:
                origin = .move
            case .restore?:
                let made = marker?.restoring
                if let made, known?.restoring == true, known?.pending == made {
                    origin = .unfinishedRestore
                } else if marker?.finished == true || made.map({ inPlace.contains($0) }) == true {
                    origin = .finishedRestore
                } else {
                    origin = .unfinishedRestore
                }
            }
            let look = publicLook(in: url)
            let place = owner(of: url, in: directories)
            return SetAsideCopy(url: url, origin: origin, setAsideAt: marker?.at, madeAt: look.madeAt, entries: look.entries,
                                placeIsEmpty: place.map { VaultStore.entryKind($0) == .absent } ?? false)
        }
    }

    private struct HeaderDate: Decodable { var createdAt: Date }

    /// When the vault in `folder` was made and how many entries its list
    /// has, from its header as plain JSON. Read for any format: no key, and
    /// nothing else of the header is used.
    private static func publicLook(in folder: URL) -> (madeAt: Date?, entries: Int?) {
        let url = folder.appendingPathComponent("header.json")
        guard VaultStore.entryKind(url) == .file, let data = try? Data(contentsOf: url) else { return (nil, nil) }
        let madeAt = (try? decoder.decode(HeaderDate.self, from: data))?.createdAt
        let top = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        return (madeAt, (top?["wraps"] as? [Any])?.count)
    }

    /// The pin of the vault whose header is in `folder`, nil when there is
    /// no header there that this version reads.
    private static func pinOfHeader(in folder: URL) -> VaultPin? {
        guard let data = try? Data(contentsOf: folder.appendingPathComponent("header.json")),
              let header = try? VaultStore.decoder.decode(VaultStore.Header.self, from: data) else { return nil }
        return VaultPin(vaultID: header.vaultID, epoch: header.epoch, commitment: header.commitment)
    }

    /// Puts a folder (or file) set aside beside one of `directories` back in
    /// that directory's place, and returns the place. Only when nothing at
    /// all is there: anything there, even an empty folder, refuses it
    /// (`alreadyExists`), and so does a place the system will not describe
    /// (`unreadable`) or a name that is not a set-aside one of those
    /// directories (`notFound`). Nothing is deleted either way, and the move
    /// itself never replaces anything; the set-aside marker inside it is
    /// removed once it is back.
    ///
    /// For a restore that stopped between its set-aside and its rename (the
    /// app ended there): no vault is in place, and the copy is beside it.
    /// What is put back opens as any vault found there does, by the phone's
    /// pin and key, or from a code as a first open.
    ///
    /// What a stopped restore left is cleared first (`removeLeftovers`), so
    /// a restore's pending pin goes when its staging folder proves it
    /// stopped before its rename. One still recorded after that, with no
    /// vault in place, refuses the put-back (`restoreUnfinished`): a vault
    /// put back under it may not be the one this phone then expects, and
    /// with a vault in place that pin would never be cleared. A pin that
    /// cannot be read refuses it too (`pinUnreadable`).
    @discardableResult
    public static func putBack(_ aside: URL, besides directories: [URL], pins: VaultPinStore) throws -> URL {
        guard let folder = owner(of: aside, in: directories) else { throw VaultError.notFound }
        removeLeftovers(besides: directories, pins: pins)
        switch VaultStore.entryKind(aside) {
        case .absent: throw VaultError.notFound
        case .unknown: throw VaultError.unreadable
        case .file, .directory, .other: break
        }
        let known: VaultPins?
        do { known = try pins.read() } catch { throw VaultError.pinUnreadable }
        if let known, known.restoring == true, known.pending != nil,
           !distinct(directories).contains(where: { VaultStore(directory: $0).exists }) {
            throw VaultError.restoreUnfinished
        }
        switch VaultStore.entryKind(folder) {
        case .absent: break
        case .unknown: throw VaultError.unreadable
        case .file, .directory, .other: throw VaultError.alreadyExists
        }
        do {
            try FileManager.default.moveItem(at: aside, to: folder)
        } catch {
            // Something arrived in its place since it was looked at.
            if VaultStore.entryKind(folder) != .absent { throw VaultError.alreadyExists }
            throw error
        }
        SetAsideMarker.remove(from: folder)
        return folder
    }

    // MARK: A key waiting to become the phone's

    /// Where a key the phone keeps waiting is listed: one made for a restore,
    /// an adoption or a same-phone key change, kept beside the phone's key
    /// until the change that lists it has returned.
    public enum WaitingKeyListing: Equatable {
        /// A device entry on the list of a vault in place.
        case inPlace(memberID: String)
        /// A device entry on the list a key change gives a vault in place
        /// when that change is carried out, at the vault's next open: a
        /// journal this version reads field for field, starting from the
        /// header in place. Not on that header's list yet.
        case inPendingChange(memberID: String)
        case notListed
        /// A header or a key-change file is there that cannot be read or
        /// decoded. Never taken for `notListed`.
        case unknown
    }

    /// Looks for a device entry made to `publicKey` on the header in each of
    /// `folders`, and on the header a pending key change there would write.
    /// Reads the headers' public lists and the journal as plain files; no
    /// key is used, and nothing is opened or written. A journal is read as
    /// an open reads it (`VaultStore.strictJournal`), and counts only when
    /// it starts from the header in place, as only then is it carried out.
    public static func listing(ofWaitingKey publicKey: Data, in folders: [URL]) -> WaitingKeyListing {
        var unknown = false
        var pending: String?
        func entry(in header: VaultStore.Header) -> String? {
            header.wraps.first { $0.kind == KeyWrap.device && $0.recipientPublicKey == publicKey }?.memberID
        }
        for folder in distinct(folders) {
            let url = folder.appendingPathComponent("header.json")
            var info = stat()
            if stat(url.path, &info) != 0 {
                if errno != ENOENT && errno != ENOTDIR { unknown = true }
                continue
            }
            guard let bytes = try? Data(contentsOf: url),
                  let header = try? VaultStore.decoder.decode(VaultStore.Header.self, from: bytes) else {
                unknown = true
                continue
            }
            if let id = entry(in: header) { return .inPlace(memberID: id) }
            let journalURL = folder.appendingPathComponent("rotation.json")
            switch VaultStore.entryKind(journalURL) {
            case .absent, .directory, .other:
                // Nothing, or something an open refuses and never carries out.
                continue
            case .unknown:
                unknown = true
                continue
            case .file:
                break
            }
            guard let data = try? Data(contentsOf: journalURL) else {
                unknown = true
                continue
            }
            // Damaged bytes and a newer version's journal are never carried
            // out by this version; nor is one for another header.
            guard let journal = VaultStore.strictJournal(data), journal.fromHeaderHash == Data(SHA256.hash(data: bytes)),
                  let next = try? VaultStore.decoder.decode(VaultStore.Header.self, from: journal.headerBytes),
                  let id = entry(in: next) else { continue }
            pending = pending ?? id
        }
        if let pending { return .inPendingChange(memberID: pending) }
        return unknown ? .unknown : .notListed
    }
}

/// Written into a folder as it is set aside (by a restore, or by the move
/// to the shared folder): what set it aside and when, so the app can say
/// what the folder is rather than guess (docs/vault-backup.md §6 step 2).
/// Anyone who can write the folder can write this too, so it shapes only
/// the app's wording and whether it offers to remove a copy, never what
/// opens a vault. A plain file or a link set aside gets none: nothing is
/// ever written through a link.
struct SetAsideMarker: Codable, Equatable {
    enum Reason: String, Codable { case restore, move }

    var reason: Reason
    var at: Date
    /// A restore's: the vault it was putting in place, as its pin.
    var restoring: VaultPin?
    /// A restore's: set once that vault reached its place.
    var finished: Bool?

    static let fileName = "set-aside.json"

    private static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys]
        return e
    }()

    /// Best effort: a folder whose marker could not be written is described
    /// as one with none, which offers no removal.
    static func write(_ marker: SetAsideMarker, into folder: URL) {
        guard VaultStore.entryKind(folder) == .directory, let data = try? encoder.encode(marker) else { return }
        try? VaultStore.writeFile(data, to: folder.appendingPathComponent(fileName))
    }

    static func read(in folder: URL) -> SetAsideMarker? {
        guard VaultStore.entryKind(folder) == .directory else { return nil }
        let url = folder.appendingPathComponent(fileName)
        guard VaultStore.entryKind(url) == .file, let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(SetAsideMarker.self, from: data)
    }

    /// Marks a restore's marker in `folder` as finished; anything else is
    /// left as it is.
    static func noteFinished(in folder: URL) {
        guard var marker = read(in: folder), marker.reason == .restore, marker.finished != true else { return }
        marker.finished = true
        write(marker, into: folder)
    }

    /// Removes the marker from a folder that has gone back into place.
    static func remove(from folder: URL) {
        guard VaultStore.entryKind(folder) == .directory else { return }
        let url = folder.appendingPathComponent(fileName)
        if VaultStore.entryKind(url) == .file { try? FileManager.default.removeItem(at: url) }
    }
}

/// The pin store a restore uses while it builds the vault in its staging
/// folder, so the phone's own pin changes only at the end.
final class StagingPins: VaultPinStore {
    var pins: VaultPins?
    func load() -> VaultPins? { pins }
    func save(_ p: VaultPins) -> Bool { pins = p; return true }
    func clear() { pins = nil }
}

// MARK: - The store's side

extension VaultStore {
    /// Makes a backup of the open vault, sealed with each of `recoveryCodes`
    /// (§5). Any one of them will restore it.
    ///
    /// Each code must open a recovery entry on this vault's list at its
    /// current key number. The file is built from what was verified at
    /// open, opened again under the live key, and sealed. The caller writes
    /// it, reads it back from where it went, and runs the full check with
    /// one of the codes before telling the owner it was made.
    public func makeBackup(recoveryCodes: [String], phoneName: String, appVersion: String,
                           now: Date = Date()) throws -> (data: Data, record: BackupRecord) {
        guard !readOnly else { throw VaultError.unsupported("this copy of the vault is read-only") }
        // A code typed twice seals once, and is counted once against the
        // limit; more codes than the cover holds is a limit, not a wrong code.
        var secrets: [Data] = []
        for code in recoveryCodes {
            guard let secret = RecoveryCode.parse(code) else { throw VaultError.wrongKey }
            if !secrets.contains(secret) { secrets.append(secret) }
        }
        guard !secrets.isEmpty else { throw VaultError.wrongKey }
        guard secrets.count <= VaultBackup.maxSeals else {
            throw VaultError.unsupported("a backup can be sealed by at most eight codes")
        }
        let backupID = randomBytes(16)
        let keys: VaultKeys
        var sealers: [(secret: Data, wrap: KeyWrap)] = []
        var data: Data
        do {
            // The snapshot holds every attached file. It ends with this
            // block, so it is not in memory while the file is opened again.
            guard let snapshot = try backupSnapshot() else { throw VaultError.locked }
            keys = snapshot.keys
            for secret in secrets {
                let recipient = try RecoveryCode.recipientKey(secret: secret, vaultID: keys.vaultID)
                guard let wrap = snapshot.header.wraps.first(where: { $0.kind == KeyWrap.recovery && $0.recipientPublicKey == recipient.publicKey }),
                      wrap.epoch == keys.epoch,
                      (try? Wrap.unwrap(wrap, with: recipient, vaultID: keys.vaultID))?.commitment == keys.commitment
                else { throw VaultError.wrongKey }
                if !sealers.contains(where: { $0.wrap.memberID == wrap.memberID }) { sealers.append((secret, wrap)) }
            }
            let manifest = VaultBackup.Manifest(madeAt: now, appVersion: appVersion, phoneName: phoneName,
                                                logins: snapshot.logins, files: snapshot.files.count, epoch: keys.epoch)
            data = try VaultBackup.build(headerBytes: snapshot.headerBytes, codes: sealers.map(\.wrap),
                                         itemsBytes: snapshot.itemsBytes, files: snapshot.files, manifest: manifest,
                                         keys: keys, backupID: backupID)
        }
        _ = try VaultBackup.open(try VaultBackup.parse(data), keys: keys)
        // Sealed in place: the seals cover every byte so far, then follow them.
        let seals = sealers.map { VaultBackup.seal(data, secret: $0.secret, vaultID: keys.vaultID) }
        data.append(UInt8(seals.count))
        for seal in seals { data.append(seal) }
        return (data, BackupRecord(backupID: backupID, vaultID: keys.vaultID, epoch: keys.epoch, madeAt: now,
                                   codeNames: sealers.map(\.wrap.name), codeIDs: sealers.map(\.wrap.memberID)))
    }
}
