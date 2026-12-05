import CryptoKit
import Foundation

/// Which vault a phone last opened: its id, the number of its key, and a
/// value only that key produces. Kept outside the vault's files (in the
/// Keychain), so that files swapped for older ones, or for a different vault
/// made to look like this one, are noticed.
public struct VaultPin: Codable, Equatable {
    public var vaultID: Data
    public var epoch: UInt32
    public var commitment: Data
}

public struct VaultPins: Codable, Equatable {
    public var current: VaultPin
    /// The vault as it will be after a key change that has been started.
    public var pending: VaultPin?
    /// The list of what opens the vault has been sealed, so a header that
    /// arrives without the seal has had it stripped.
    public var listSealed: Bool
    /// Set when `pending` was recorded by a restore, just before it moves
    /// its vault into place. Only such a value is ever cleared at launch
    /// (`VaultBackup.removeLeftovers`): a key change's pending value has to
    /// stay until the change is carried out, wherever the vault's folder is.
    /// Optional so that pins stored before it existed still decode.
    public var restoring: Bool?

    public init(current: VaultPin, pending: VaultPin? = nil, listSealed: Bool, restoring: Bool? = nil) {
        self.current = current
        self.pending = pending
        self.listSealed = listSealed
        self.restoring = restoring
    }
}

public protocol VaultPinStore: AnyObject {
    /// The pins, or nil when there are none or they cannot be read.
    func load() -> VaultPins?
    /// The pins, or nil only when there are none. Throws when they are there
    /// and cannot be read (the phone is locked, the Keychain refused, the
    /// record does not decode): that must never be taken for a phone that
    /// knows no vault, or a code open becomes an adoption and a restore sets
    /// the live vault aside.
    func read() throws -> VaultPins?
    @discardableResult func save(_ pins: VaultPins) -> Bool
    func clear()
}

extension VaultPinStore {
    /// For a store whose reads cannot fail, such as one kept in memory.
    public func read() throws -> VaultPins? { load() }
}

/// The vault on disk: a header, the encrypted items, and encrypted attachments.
///
/// This is the phone's local store (`format` 0). Its key structure follows the
/// vault design (random root key, one wrap per recipient, a fresh key for
/// every item write, bound associated data), with item payloads as padded
/// JSON. Nothing is ever written in plaintext.
///
///     <directory>/header.json          vault id, key number, commitment, what opens it
///     <directory>/items.json           one encrypted record per item
///     <directory>/items.previous.json  the items file as it was before the last write
///     <directory>/attachments/<id>     one encrypted file per attachment
///     <directory>/rotation.json        a key change in progress, if any
///
/// Not thread-safe: use it from one queue or actor.
public final class VaultStore {
    struct Header: Codable {
        var format: Int
        var vaultID: Data
        var epoch: UInt32
        var commitment: Data
        var wraps: [KeyWrap]
        var createdAt: Date
        /// A seal over `wraps` under the vault's key. The header is a plain
        /// file; without this, an entry added to it by hand would be handed
        /// the vault's next key at the next key change.
        var listMAC: Data?
    }

    struct Record: Codable {
        var name: String
        var wrappedKey: Data
        var payload: Data
        var schema: Int
    }

    /// A change of the vault's key, written whole before any file is
    /// replaced. It names the header it starts from, so it can only ever be
    /// applied to that header, and it is sealed under both the old key and
    /// the new, so only something that holds one of them could have made it.
    struct Rotation: Codable {
        var fromHeaderHash: Data
        var headerBytes: Data
        var recordsBytes: Data
        var macOld: Data
        var macNew: Data
    }

    public struct ImportOutcome: Equatable {
        public var added = 0
        public var updated = 0
        public var attachments = 0
        public var warnings: [String] = []
    }

    public static let payloadSchema = 0

    public let directory: URL
    /// A store that only reads: the AutoFill extension. It never writes a
    /// file, whatever state it finds the vault in.
    public let readOnly: Bool
    private let pinStore: VaultPinStore?
    private var header: Header?
    private var headerHash = Data()
    private var keys: VaultKeys?
    private var records: [UUID: Record] = [:]
    /// A key change whose files could not all be written. Until it is
    /// finished, nothing else is written.
    private var pendingJournal: Rotation?
    /// The header has a field or a format this version does not know. It
    /// opens; nothing is written, so nothing it holds is dropped.
    public private(set) var writeBlocked = false
    /// The key-change file holds bytes that are not a JSON object, which no
    /// version writes: damage, not a newer format. The file is kept as it
    /// is, and so is everything else: saves and key changes are refused
    /// (`keyChangeFileDamaged`). A backup is allowed, since the vault opened
    /// under the header on disk, which this version reads in full, and so is
    /// deleting the vault, which is the owner's explicit choice.
    public private(set) var keyChangeFileDamaged = false
    /// Opened on a phone with no pin, from a code: nothing is written until
    /// `adopt` (docs/vault-backup.md §8).
    public private(set) var needsAdoption = false
    private var adopting = false
    /// Opened from a backup whose seal a code on its list made, so its list
    /// is the owner's and entries on it may be kept by a tick.
    var listProvenBySeal = false
    /// The logins were read from `items.previous.json` at a first open (see
    /// `open`). Until a key change is carried out, that file is the only good
    /// copy of them on disk, so it is not overwritten.
    private var loginsFromPrevious = false
    public private(set) var items: [VaultItem] = []

    /// The steps of a key change a test can make fail.
    enum KeyChangeStep { case journal, logins, header, journalRemoval }
    /// Tests only: make one step of a key change fail, as a full disk or a
    /// stopped app would: the journal write, or finishing the change before
    /// its logins file, before its header, or before the journal's removal.
    var failKeyChangeAt: KeyChangeStep?
    /// Tests only: how many key changes are let run to the end before
    /// `failKeyChangeAt` applies, so a test can stop a later change and not
    /// the one before it (a retried adoption first finishes the earlier
    /// try's change).
    var keyChangesBeforeFailure = 0
    /// Tests only: make finishing a key change fail before it writes anything.
    var failFinish: Bool {
        get { failKeyChangeAt == .logins }
        set { failKeyChangeAt = newValue ? .logins : nil }
    }

    public init(directory: URL, readOnly: Bool = false, pins: VaultPinStore? = nil) {
        self.directory = directory
        self.readOnly = readOnly
        pinStore = pins
        try? loadHeader()
    }

    private var headerURL: URL { directory.appendingPathComponent("header.json") }
    private var previousHeaderURL: URL { directory.appendingPathComponent("header.previous.json") }
    private var itemsURL: URL { directory.appendingPathComponent("items.json") }
    private var previousItemsURL: URL { directory.appendingPathComponent("items.previous.json") }
    private var rotationURL: URL { directory.appendingPathComponent("rotation.json") }
    private var attachmentsURL: URL { directory.appendingPathComponent("attachments", isDirectory: true) }

    private static let encoder: JSONEncoder = {
        // Dates keep Foundation's own encoding, which reads back to exactly
        // the same value; a rounded date would make an unchanged item look
        // edited.
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys]
        return e
    }()

    static let decoder = JSONDecoder()

    /// Whether there is a vault here. True whenever the header file is on
    /// disk, even when it cannot be read just now: while the phone is locked
    /// its files are unreadable, and "cannot read it" must never be taken for
    /// "there is none", or the next step would be to make a new vault over it.
    public var exists: Bool { header != nil || FileManager.default.fileExists(atPath: headerURL.path) }

    /// The newest vault format this version can open. A later format may
    /// wrap the vault's key in a way this version cannot unwrap at all, so a
    /// header with a higher number is refused before any key is used, and
    /// before the app asks for Face ID: unwrapping would only fail, and the
    /// failure would read as "this phone's key does not open the vault",
    /// which invites deleting a vault that is fine.
    public static let newestFormat = 0

    /// The vault on disk was made by a newer version of the app, in a
    /// format this version cannot open (`newestFormat`). Read from the
    /// header as found, with no key: the app checks it before asking for
    /// Face ID. A header with fields this version does not know but a format
    /// it does is not this case: that vault opens and is not written.
    public var madeByNewerVersion: Bool {
        if let header { return header.format > Self.newestFormat }
        return Self.formatOnDisk(at: headerURL).map { $0 > Self.newestFormat } ?? false
    }

    /// The format number in the header file at `url`, nil when there is no
    /// header file that can be read, or no integer `format` in it.
    static func formatOnDisk(at url: URL) -> Int? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return format(of: data)
    }

    /// The one field every format of the header keeps.
    private struct FormatOnly: Decodable {
        var format: Int
    }

    /// A header's `format`, read on its own, before the rest of the header.
    /// A later format may rename or drop a field this version requires, and
    /// such a header must still read as "newer", never as "damaged": a
    /// damaged vault may be deleted, and a newer one never is by this
    /// version. Nil when `format` is missing or not an integer, which is
    /// damage.
    static func format(of headerBytes: Data) -> Int? {
        (try? decoder.decode(FormatOnly.self, from: headerBytes))?.format
    }
    public var isUnlocked: Bool { keys != nil }
    public var vaultID: Data? { header?.vaultID }
    /// Everything that can open this vault.
    public var wraps: [KeyWrap] { header?.wraps ?? [] }
    public var epoch: UInt32? { header?.epoch }

    /// Reads the header again while the vault is closed, for a store that was
    /// made before the phone was unlocked.
    public func reload() {
        guard keys == nil else { return }
        try? loadHeader()
    }

    private func loadHeader() throws {
        guard FileManager.default.fileExists(atPath: headerURL.path) else {
            header = nil
            throw VaultError.notFound
        }
        guard let data = try? Data(contentsOf: headerURL) else { throw VaultError.unreadable }
        // The format first, on its own: a newer header need not decode as
        // this version's. Nothing of it is kept, so nothing reads it as a
        // header this version knows.
        if let format = Self.format(of: data), format > Self.newestFormat {
            header = nil
            throw VaultError.newerFormat
        }
        // No version writes a format below zero: such a header is damage,
        // not a vault to open.
        guard let read = try? Self.decoder.decode(Header.self, from: data), read.format >= 0 else {
            throw VaultError.damaged("the vault's header is not valid")
        }
        header = read
        headerHash = Data(SHA256.hash(data: data))
        writeBlocked = read.format != 0 || Self.hasUnknownFields(data)
    }

    private static let headerFields: Set<String> = ["format", "vaultID", "epoch", "commitment", "wraps", "createdAt", "listMAC"]
    private static let wrapFields: Set<String> = ["kind", "memberID", "name", "epoch", "ephemeralPublicKey",
                                                   "recipientPublicKey", "sealed", "addedAt", "slot"]

    /// Whether a header holds a field this version does not know. Such a
    /// header is never rewritten by this version: a rewrite would drop it.
    static func hasUnknownFields(_ data: Data) -> Bool {
        guard let top = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return true }
        guard Set(top.keys).isSubset(of: headerFields) else { return true }
        for wrap in top["wraps"] as? [[String: Any]] ?? [] where !Set(wrap.keys).isSubset(of: wrapFields) { return true }
        return false
    }

    private static let rotationFields: Set<String> = ["fromHeaderHash", "headerBytes", "recordsBytes", "macOld", "macNew"]

    /// A journal this version knows field for field, with a header inside it
    /// that it knows too; nil for anything else. A newer version's unfinished
    /// key change may hold what this version would drop, so it is neither
    /// carried out nor removed here.
    static func strictJournal(_ data: Data) -> Rotation? {
        guard let top = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              Set(top.keys).isSubset(of: rotationFields),
              let journal = try? decoder.decode(Rotation.self, from: data),
              !hasUnknownFields(journal.headerBytes),
              let next = try? decoder.decode(Header.self, from: journal.headerBytes), next.format == 0
        else { return nil }
        return journal
    }

    /// What the bytes of a key-change file are.
    enum JournalContent {
        /// A journal this version reads field for field.
        case journal(Rotation)
        /// A JSON object this version does not read: it may be a newer
        /// version's unfinished change, holding what this version would drop.
        case newer
        /// Not a JSON object. Every version writes its journal as a JSON
        /// object (docs/vault-backup.md §10), so this is damage, never a
        /// newer format.
        case damaged
    }

    static func journalContent(_ data: Data) -> JournalContent {
        if let journal = strictJournal(data) { return .journal(journal) }
        return (try? JSONSerialization.jsonObject(with: data)) is [String: Any] ? .newer : .damaged
    }

    enum EntryKind { case absent, file, directory, other, unknown }

    /// What is at `url`, never following a link: `unknown` when the system
    /// will not say, which is never taken for `absent`.
    static func entryKind(_ url: URL) -> EntryKind {
        var info = stat()
        guard lstat(url.path, &info) == 0 else { return errno == ENOENT ? .absent : .unknown }
        switch info.st_mode & S_IFMT {
        case S_IFREG: return .file
        case S_IFDIR: return .directory
        default: return .other
        }
    }

    private enum JournalOnDisk {
        case none
        case newer
        case damaged
        case rotation(Rotation)
    }

    private static let journalNotAFile = VaultError.damaged("the vault's key-change file is not a plain file")

    /// The key-change file as found. Something there that is not a plain
    /// file is damage, and a file that cannot be read is unreadable; neither
    /// is taken for "no change in progress".
    private func journalOnDisk() throws -> JournalOnDisk {
        switch Self.entryKind(rotationURL) {
        case .absent: return .none
        case .file: break
        case .unknown: throw VaultError.unreadable
        case .directory, .other: throw Self.journalNotAFile
        }
        guard let data = try? Data(contentsOf: rotationURL) else { throw VaultError.unreadable }
        switch Self.journalContent(data) {
        case .journal(let journal): return .rotation(journal)
        case .newer: return .newer
        case .damaged: return .damaged
        }
    }

    /// Whether the files on disk hold something this version does not know,
    /// read afresh for a store that is not open. A damaged key-change file is
    /// not that: it is no version's.
    private var newerOnDisk: Bool {
        if let data = try? Data(contentsOf: headerURL) {
            if let format = Self.format(of: data), format > Self.newestFormat { return true }
            if let read = try? Self.decoder.decode(Header.self, from: data),
               read.format != 0 || Self.hasUnknownFields(data) { return true }
        }
        if case .newer? = try? journalOnDisk() { return true }
        return false
    }

    private static func readPins(_ store: VaultPinStore) throws -> VaultPins? {
        do { return try store.read() } catch { throw VaultError.pinUnreadable }
    }

    /// Every change of key gives the next key number; at the last one there
    /// is none to give, and the number must never wrap round.
    private static let lastKeyNumber = VaultError.unsupported("this vault's key number is at its limit")

    private static func listMAC(_ wraps: [KeyWrap], keys: VaultKeys) -> Data {
        var d = Data(UInt32(wraps.count).littleEndianBytes)
        func put(_ bytes: Data) { d.append(UInt32(bytes.count).littleEndianBytes); d.append(bytes) }
        for w in wraps.sorted(by: { $0.memberID < $1.memberID }) {
            put(Data(w.kind.utf8)); put(Data(w.memberID.utf8)); put(Data(w.name.utf8))
            put(w.recipientPublicKey); put(w.ephemeralPublicKey); put(w.sealed)
            d.append(w.epoch.littleEndianBytes)
            d.append(UInt32(bitPattern: Int32(w.slot ?? -1)).littleEndianBytes)
        }
        return Data(HMAC<SHA256>.authenticationCode(for: d, using: keys.derive("list-mac")))
    }

    static func sealed(_ header: Header, keys: VaultKeys) throws -> (header: Header, bytes: Data) {
        var h = header
        h.listMAC = listMAC(h.wraps, keys: keys)
        return (h, try encoder.encode(h))
    }

    /// Writes the header, keeping the one it replaces beside it, as the
    /// logins file does.
    private func writeHeader(_ header: Header, keys: VaultKeys) throws {
        let out = try Self.sealed(header, keys: keys)
        keepPrevious(headerURL, as: previousHeaderURL)
        try write(out.bytes, to: headerURL)
        self.header = out.header
        headerHash = Data(SHA256.hash(data: out.bytes))
    }

    private var currentPin: VaultPin? {
        header.map { VaultPin(vaultID: $0.vaultID, epoch: $0.epoch, commitment: $0.commitment) }
    }

    // MARK: Create, unlock, lock

    /// Makes a new, empty vault wrapped to this device and to a new recovery
    /// code. Returns the recovery code; it is not stored anywhere. Refuses
    /// whenever a vault's header is already on disk, readable or not.
    @discardableResult
    public func create(deviceKey: VaultRecipientKey, deviceID: String, deviceName: String) throws -> String {
        guard !exists else { throw VaultError.alreadyExists }
        let keys = VaultKeys(vaultID: randomBytes(16), epoch: 0, root: SymmetricKey(size: .bits256))
        let secret = RecoveryCode.generate()
        let recovery = try RecoveryCode.recipientKey(secret: secret, vaultID: keys.vaultID)
        let header = Header(format: 0, vaultID: keys.vaultID, epoch: keys.epoch, commitment: keys.commitment, wraps: [
            try Wrap.wrap(keys, to: deviceKey.publicKey, kind: KeyWrap.device, memberID: deviceID, name: deviceName),
            try Wrap.wrap(keys, to: recovery.publicKey, kind: KeyWrap.recovery, memberID: "recovery", name: "Recovery code"),
        ], createdAt: Date())
        try FileManager.default.createDirectory(at: attachmentsURL, withIntermediateDirectories: true)
        try write(Self.encoder.encode([Record]()), to: itemsURL)
        try writeHeader(header, keys: keys)
        self.keys = keys
        records = [:]
        items = []
        if let pin = currentPin { pinStore?.save(VaultPins(current: pin, pending: nil, listSealed: true)) }
        return RecoveryCode.format(secret)
    }

    /// Opens the vault with this device's key. Throws `wrongKey` when no wrap
    /// was made to it (for example after Face ID was reset).
    public func unlock(with key: VaultRecipientKey, deviceID: String) throws {
        try unlock { header in
            guard let wrap = header.wraps.first(where: { $0.kind == KeyWrap.device && $0.memberID == deviceID
                && $0.recipientPublicKey == key.publicKey }) else { throw VaultError.wrongKey }
            return try Wrap.unwrap(wrap, with: key, vaultID: header.vaultID)
        }
    }

    /// Opens the vault with a key, by finding the device entry made to it.
    /// For a program that holds this phone's key but not the name it was
    /// enrolled under, which is the AutoFill extension.
    public func unlock(with key: VaultRecipientKey) throws {
        try unlock { header in
            guard let wrap = header.wraps.first(where: { $0.kind == KeyWrap.device && $0.recipientPublicKey == key.publicKey })
            else { throw VaultError.wrongKey }
            return try Wrap.unwrap(wrap, with: key, vaultID: header.vaultID)
        }
    }

    /// Opens the vault with a recovery code.
    ///
    /// On a phone with no pin this is a first open of a copy that came from
    /// elsewhere (docs/vault-backup.md §8): the vault opens with
    /// `needsAdoption` set and nothing written. A pin that is there but
    /// cannot be read refuses the open (`pinUnreadable`): taken for no pin,
    /// it would make this phone's own vault a copy to adopt.
    public func unlock(recoveryCode: String) throws {
        guard let secret = RecoveryCode.parse(recoveryCode) else { throw VaultError.wrongKey }
        let firstOpenHere = try pinStore.map { try Self.readPins($0) == nil } ?? false
        try unlock(adopting: firstOpenHere) { header in
            let key = try RecoveryCode.recipientKey(secret: secret, vaultID: header.vaultID)
            guard let wrap = header.wraps.first(where: { $0.kind == KeyWrap.recovery && $0.recipientPublicKey == key.publicKey })
            else { throw VaultError.wrongKey }
            return try Wrap.unwrap(wrap, with: key, vaultID: header.vaultID)
        }
    }

    /// Opens the vault with the result of a key agreement done inside a
    /// dongle's secure element for the entry `memberID`. Not public: the
    /// result is the same every time for one entry, so it may only ever
    /// arrive over a channel that is authenticated and encrypted end to end,
    /// which nothing in the app provides yet.
    func unlock(memberID: String, sharedSecret: Data) throws {
        try unlock { header in
            guard let wrap = header.wraps.first(where: { $0.kind == KeyWrap.dongle && $0.memberID == memberID })
            else { throw VaultError.wrongKey }
            return try Wrap.unwrap(wrap, sharedSecret: sharedSecret, vaultID: header.vaultID)
        }
    }

    /// The one way in. `unwrap` turns a header into the vault's key, or
    /// throws when the caller's key is not on that header's list.
    ///
    /// A key change that was interrupted is finished here, and only here:
    /// when its journal starts from exactly the header on disk, and the key
    /// just unwrapped from that header vouches for the journal. A journal for
    /// some other header, or one this vault's key did not make, changes
    /// nothing.
    ///
    /// `adopting`: a first open on this phone from a code. A journal found
    /// then is not carried out (it could hand the key to anything), the
    /// phone's pin is not written, and nothing else is either. A list without
    /// its seal opens too: adoption keeps nothing from a list it cannot
    /// prove, so refusing it would protect nothing and could cost the owner
    /// the only copy. A seal that does not hold is still refused.
    ///
    /// On a vault this version may not write (`writeBlocked`), a journal is
    /// neither carried out nor removed: it may be a newer version's
    /// unfinished change. So is a journal this version cannot read field for
    /// field, which blocks writes in the same way. A key-change file that is
    /// damaged (`keyChangeFileDamaged`) is left as it is too, and the vault
    /// opens under the header on disk.
    private func unlock(adopting: Bool = false, _ unwrap: (Header) throws -> VaultKeys) throws {
        lock()
        try loadHeader()
        guard var header else { throw VaultError.notFound }
        // Before any key is used: see `newestFormat`.
        guard header.format <= Self.newestFormat else { throw VaultError.newerFormat }
        if adopting {
            guard header.epoch < UInt32.max else { throw Self.lastKeyNumber }
            try open(unwrap(header), adopting: true)
            return
        }
        var journal: Rotation?
        switch try journalOnDisk() {
        case .none: break
        case .newer: writeBlocked = true
        case .damaged: keyChangeFileDamaged = true
        case .rotation(let found): journal = found
        }
        if writeBlocked || keyChangeFileDamaged {
            try open(unwrap(header))
            return
        }
        var leftover = journal != nil
        if let journal, journal.fromHeaderHash == headerHash {
            let old = try unwrap(header)
            guard old.commitment == header.commitment else { throw VaultError.wrongKey }
            if Self.journalMAC(journal, keys: old) == journal.macOld {
                guard !readOnly else { throw VaultError.changeInProgress }
                do { try finish(journal) } catch { throw VaultError.changeInProgress }
                leftover = false
                try loadHeader()
                guard let now = self.header else { throw VaultError.notFound }
                header = now
            }
        }
        try open(unwrap(header))
        // What is left is a journal already carried out, or one that was
        // never this vault's. Either way it has no further use.
        if leftover, !readOnly { try? FileManager.default.removeItem(at: rotationURL) }
    }

    private func open(_ candidate: VaultKeys, adopting: Bool = false) throws {
        guard let header, candidate.commitment == header.commitment else { throw VaultError.wrongKey }
        if let mac = header.listMAC {
            guard Self.listMAC(header.wraps, keys: candidate) == mac else { throw VaultError.tampered }
        }
        let pin = VaultPin(vaultID: header.vaultID, epoch: header.epoch, commitment: header.commitment)
        if let pinStore, let known = try Self.readPins(pinStore) {
            // This phone opens the vault it last opened, or the one a key
            // change it started leads to. Not an older one, and not another.
            guard known.current == pin || known.pending == pin else { throw VaultError.notTheVaultThisPhoneKnows }
            if known.listSealed, header.listMAC == nil { throw VaultError.tampered }
        }

        var logins: (records: [UUID: Record], items: [VaultItem])
        var fromPrevious = false
        do {
            logins = try Self.logins(in: try? Data(contentsOf: itemsURL), keys: candidate)
        } catch where adopting && (Self.entryKind(rotationURL) != .absent || damagedJournalSetAside) {
            // A first open never carries a journal out, so a key change that
            // stopped after replacing the logins file (an adoption cut short
            // on this phone, for one) leaves logins this key cannot open
            // beside a header it can. The file kept from before that write
            // is read instead; nothing is written. It is opened under the
            // same key, so it is trusted no more and no less than the other.
            // An adoption moves damaged bytes at `rotation.json` aside before
            // it writes its own journal; if it stops between the two, the
            // key change those bytes stood for is still unfinished, so the
            // bytes set aside count as a journal being there.
            guard let earlier = try? Self.logins(in: try? Data(contentsOf: previousItemsURL), keys: candidate) else { throw error }
            logins = earlier
            fromPrevious = true
        }
        keys = candidate
        records = logins.records
        items = logins.items
        loginsFromPrevious = fromPrevious
        needsAdoption = adopting

        guard !readOnly, !writeBlocked, !keyChangeFileDamaged, !adopting else { return }
        // A vault from before the list was sealed is sealed the first time
        // it is opened; from then on the seal is expected.
        if header.listMAC == nil { try? writeHeader(header, keys: candidate) }
        recordPin()
    }

    /// Every login in a logins file, opened under `keys`.
    private static func logins(in data: Data?, keys: VaultKeys) throws -> (records: [UUID: Record], items: [VaultItem]) {
        guard let data else { throw VaultError.damaged("the logins file is missing or cannot be read") }
        guard let stored = try? decoder.decode([Record].self, from: data) else {
            throw VaultError.damaged("the logins file is cut short or not valid")
        }
        var records: [UUID: Record] = [:]
        var items: [VaultItem] = []
        let wrapKey = keys.itemWrap
        for record in stored {
            guard let id = UUID(uuidString: record.name), let item = try? decrypt(record, keys: keys, wrapKey: wrapKey) else {
                throw VaultError.damaged("a login could not be read with this vault's key")
            }
            records[id] = record
            items.append(item)
        }
        return (records, items)
    }

    /// Records the vault on disk as the one this phone knows. False when a
    /// pin store is there and the pin could not be recorded.
    @discardableResult
    private func recordPin() -> Bool {
        guard let pinStore else { return true }
        guard let header, header.listMAC != nil, let pin = currentPin else { return false }
        let wanted = VaultPins(current: pin, pending: nil, listSealed: true)
        return pinStore.load() == wanted || pinStore.save(wanted)
    }

    /// Forgets the root key and every decrypted item.
    public func lock() {
        keys = nil
        needsAdoption = false
        keyChangeFileDamaged = false
        adopting = false
        loginsFromPrevious = false
        records = [:]
        items = []
        pendingJournal = nil
    }

    /// Whether `key` is a device key on this vault's list and really leads to
    /// the key the vault is open under. Used to confirm, before the list is
    /// changed, that this phone's Secure Enclave will use its key for the
    /// person who just passed Face ID.
    public func confirms(_ key: VaultRecipientKey) -> Bool {
        guard let keys, let header,
              let wrap = header.wraps.first(where: { $0.kind == KeyWrap.device && $0.recipientPublicKey == key.publicKey }),
              let got = try? Wrap.unwrap(wrap, with: key, vaultID: header.vaultID) else { return false }
        return got.commitment == keys.commitment
    }

    /// Lets `key` open the vault from now on, as the entry `deviceID`. The
    /// vault must be unlocked.
    ///
    /// Never replaces an entry made to a different key: deleting an entry is
    /// not removing it (vault-access §3). A phone that makes a new key uses
    /// `rekeyDevice`, which removes the old one in the same key change.
    public func addDeviceWrap(_ key: VaultRecipientKey, deviceID: String, deviceName: String) throws {
        try completePending()
        guard let keys, var header else { throw VaultError.locked }
        if let existing = header.wraps.first(where: { $0.memberID == deviceID }) {
            guard existing.kind == KeyWrap.device, existing.recipientPublicKey == key.publicKey else {
                throw VaultError.alreadyExists
            }
            return
        }
        header.wraps.append(try Wrap.wrap(keys, to: key.publicKey, kind: KeyWrap.device, memberID: deviceID,
                                          name: deviceName))
        try writeHeader(header, keys: keys)
    }

    // MARK: What opens the vault

    private func add(_ wrap: KeyWrap) throws {
        try completePending()
        guard let keys, var header else { throw VaultError.locked }
        guard !header.wraps.contains(where: { $0.memberID == wrap.memberID }) else { throw VaultError.alreadyExists }
        header.wraps.append(wrap)
        try writeHeader(header, keys: keys)
    }

    /// Adds another recovery code, alongside any there already are. Returns
    /// the code; it is not stored anywhere. The vault must be unlocked.
    /// A name already on the list gets " (2)", " (3)" and so on.
    public func addRecoveryCode(name: String) throws -> String {
        guard let keys else { throw VaultError.locked }
        let secret = RecoveryCode.generate()
        let recovery = try RecoveryCode.recipientKey(secret: secret, vaultID: keys.vaultID)
        let id = wraps.contains { $0.memberID == "recovery" } ? "recovery-" + UUID().uuidString.lowercased() : "recovery"
        try add(Wrap.wrap(keys, to: recovery.publicKey, kind: KeyWrap.recovery, memberID: id,
                          name: Self.uniqueName(name, among: wraps.map(\.name))))
        return RecoveryCode.format(secret)
    }

    /// `name`, or when an entry already has it, `name (2)`, `name (3)` and
    /// so on, one past the highest in use. A new sheet then never carries
    /// the name of the one it is replacing, and two codes made on one day
    /// can be told apart.
    static func uniqueName(_ name: String, among names: [String]) -> String {
        var highest = 0
        for taken in names {
            if taken == name {
                highest = max(highest, 1)
            } else if taken.hasPrefix(name + " ("), taken.hasSuffix(")"),
                      let n = Int(taken.dropFirst(name.count + 2).dropLast()), n >= 2 {
                highest = max(highest, n)
            }
        }
        return highest == 0 ? name : "\(name) (\(highest + 1))"
    }

    /// "Recovery code, " and the date where the phone is, which is the date
    /// the owner writes on the sheet; a date in another zone can differ.
    /// The app names new codes with this too (`.current`), so a code made
    /// late in the evening carries that day's date, not tomorrow's by UTC.
    public static func datedCodeName(_ date: Date, in zone: TimeZone) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        let day = calendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "Recovery code, %04d-%02d-%02d", day.year ?? 0, day.month ?? 0, day.day ?? 0)
    }

    /// Lets a key held in a dongle's secure element open the vault. Not
    /// public: a bare public key says nothing about where its private half
    /// lives. The way in for the app will take a verified statement from the
    /// secure element, and does not exist yet.
    @discardableResult
    func addDongleKey(publicKey: Data, dongleID: String, slot: Int, name: String) throws -> String {
        guard let keys else { throw VaultError.locked }
        let id = "dongle-\(dongleID)-\(slot)"
        try add(Wrap.wrap(keys, to: publicKey, kind: KeyWrap.dongle, memberID: id, name: name, slot: slot))
        return id
    }

    /// Takes entries off the list for good.
    ///
    /// Deleting an entry would not be enough: whoever holds that key, and a
    /// copy of the entry made earlier, could still work out the vault's key.
    /// So the vault gets a new key, every login is encrypted again under it,
    /// and only the entries that stay are given the new key. What a removed
    /// key can still open is a copy of the vault's files from before now.
    ///
    /// The entries that stay are the ones this store verified when it opened
    /// the vault, plus what it has added since. Nothing read from the header
    /// file in between is trusted.
    ///
    /// Refused when it would leave the vault with nothing but device keys,
    /// since a phone is the thing most likely to be lost: replace the last
    /// recovery code instead of removing it.
    public func removeOpeners(_ memberIDs: Set<String>) throws {
        try completePending()
        guard let keys, let header else { throw VaultError.locked }
        guard !memberIDs.isEmpty, memberIDs.isSubset(of: Set(header.wraps.map(\.memberID))) else { throw VaultError.notFound }
        let staying = header.wraps.filter { !memberIDs.contains($0.memberID) }
        guard !staying.isEmpty else { throw VaultError.wouldLockOut }
        let removesASpare = header.wraps.contains { memberIDs.contains($0.memberID) && $0.kind != KeyWrap.device }
        if removesASpare, staying.allSatisfy({ $0.kind == KeyWrap.device }) { throw VaultError.wouldLockOut }

        try changeKey { next in try staying.map { try Self.rewrap($0, to: next) } }
    }

    /// Gives this phone a new key under a new entry and removes the
    /// entries in `replacing`, in one key change: the new header holds the
    /// new entry and lacks the old ones, so no stop leaves the phone with
    /// two entries or none. For a phone whose own key no longer works (Face
    /// ID was reset) and which has a pin; a phone with none adopts instead.
    /// The caller asks for Face ID with the new key first.
    public func rekeyDevice(_ key: VaultRecipientKey, deviceID: String, deviceName: String,
                            replacing old: Set<String>) throws {
        try completePending()
        guard let header else { throw VaultError.locked }
        guard !header.wraps.contains(where: { $0.memberID == deviceID }) else { throw VaultError.alreadyExists }
        let gone = old.intersection(Set(header.wraps.filter { $0.kind == KeyWrap.device }.map(\.memberID)))
        guard !gone.isEmpty else { return try addDeviceWrap(key, deviceID: deviceID, deviceName: deviceName) }
        try changeKey { next in
            try header.wraps.filter { !gone.contains($0.memberID) }.map { try Self.rewrap($0, to: next) }
                + [Wrap.wrap(next, to: key.publicKey, kind: KeyWrap.device, memberID: deviceID, name: deviceName)]
        }
    }

    /// Makes a vault opened here for the first time this phone's vault
    /// (docs/vault-backup.md §6, §8): one key change after which the key is
    /// held by this phone, the code that opened it, any further codes the
    /// owner types now, and, only when the list came with a backup's seal,
    /// the entries the owner ticked. A copy that came any other way carries
    /// a list nobody can vouch for, so nothing on it is kept by a tick.
    /// A dongle entry is never kept: no dongle can be added today.
    ///
    /// Call only after the owner has seen the list and confirmed with Face
    /// ID.
    ///
    /// The pin is recorded only once the change is carried out, and an error
    /// is thrown if it cannot be. Until then the next open from a code is a
    /// first open again; the copy as found is never recorded as this phone's
    /// vault.
    ///
    /// What is at `rotation.json` is looked at first. A journal this version
    /// reads is replaced by the adoption's own. A JSON object it does not
    /// read may be a newer version's unfinished change, which this version
    /// never removes: the adoption is refused (`newerFormat`) before anything
    /// is written. Bytes that are not a JSON object are no version's journal:
    /// they are moved aside to a dated name beside it, never deleted, and the
    /// adoption goes on. A file that cannot be read is refused
    /// (`unreadable`), since it cannot be told which of those it is.
    public func adopt(deviceKey: VaultRecipientKey, deviceID: String, deviceName: String, recoveryCode: String,
                      moreCodes: [String] = [], alsoKeep: Set<String> = []) throws {
        guard needsAdoption, let keys, let header else { throw VaultError.locked }
        // The journal is written by an atomic replace, which cannot replace
        // a folder: a copy that arrives with one there (or a link) would
        // make the adoption stop halfway. Refused before anything is written.
        var damagedJournal = false
        switch Self.entryKind(rotationURL) {
        case .absent: break
        case .file:
            guard let data = try? Data(contentsOf: rotationURL) else { throw VaultError.unreadable }
            switch Self.journalContent(data) {
            case .journal: break
            case .newer: throw VaultError.newerFormat
            case .damaged: damagedJournal = true
            }
        case .directory, .other, .unknown: throw Self.journalNotAFile
        }
        var kept: [KeyWrap] = []
        for code in [recoveryCode] + moreCodes {
            guard let secret = RecoveryCode.parse(code) else { throw VaultError.wrongKey }
            let recipient = try RecoveryCode.recipientKey(secret: secret, vaultID: keys.vaultID)
            guard let wrap = header.wraps.first(where: { $0.kind == KeyWrap.recovery && $0.recipientPublicKey == recipient.publicKey }),
                  (try? Wrap.unwrap(wrap, with: recipient, vaultID: keys.vaultID))?.commitment == keys.commitment
            else { throw VaultError.wrongKey }
            if !kept.contains(wrap) { kept.append(wrap) }
        }
        guard alsoKeep.isEmpty || listProvenBySeal else { throw VaultError.unsupported("this copy's list cannot be proved") }
        for id in alsoKeep where !kept.contains(where: { $0.memberID == id }) {
            guard let wrap = header.wraps.first(where: { $0.memberID == id }), wrap.kind != KeyWrap.dongle, id != deviceID
            else { throw VaultError.notFound }
            kept.append(wrap)
        }
        guard !kept.contains(where: { $0.memberID == deviceID }) else { throw VaultError.alreadyExists }
        adopting = true
        defer { adopting = false }
        // Every gate a write passes, before the first thing is moved.
        try checkWritable()
        if damagedJournal { try setDamagedJournalAside() }
        try changeKey { next in
            [try Wrap.wrap(next, to: deviceKey.publicKey, kind: KeyWrap.device, memberID: deviceID, name: deviceName)]
                + (try kept.map { try Self.rewrap($0, to: next) })
        }
        guard recordPin() else { throw VaultError.unsupported("the change could not be recorded on this phone") }
        needsAdoption = false
    }

    /// Moves damaged bytes at `rotation.json` aside to a dated name beside
    /// it, so the adoption's journal can take the name. A move never
    /// replaces anything at its destination, and nothing is deleted.
    private func setDamagedJournalAside() throws {
        let names = Set((try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? [])
        let name = Self.damagedJournalName(Date(), in: .current) { names.contains($0) }
        try FileManager.default.moveItem(at: rotationURL, to: directory.appendingPathComponent(name))
    }

    /// Whether damaged bytes from `rotation.json` have been moved aside in
    /// this vault's folder (`setDamagedJournalAside`).
    private var damagedJournalSetAside: Bool {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        return names.contains { $0.hasPrefix("rotation.damaged-") && $0.hasSuffix(".json") }
    }

    /// `rotation.damaged-<local date and time>.json`, with "-2", "-3" and so
    /// on when that name is taken.
    static func damagedJournalName(_ date: Date, in zone: TimeZone, taken: (String) -> Bool) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        let t = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        let stamp = String(format: "%04d-%02d-%02d-%02d%02d%02d", t.year ?? 0, t.month ?? 0, t.day ?? 0,
                           t.hour ?? 0, t.minute ?? 0, t.second ?? 0)
        var name = "rotation.damaged-\(stamp).json"
        var n = 2
        while taken(name) {
            name = "rotation.damaged-\(stamp)-\(n).json"
            n += 1
        }
        return name
    }

    private static func rewrap(_ wrap: KeyWrap, to next: VaultKeys) throws -> KeyWrap {
        try Wrap.wrap(next, to: wrap.recipientPublicKey, kind: wrap.kind, memberID: wrap.memberID, name: wrap.name,
                      slot: wrap.slot, now: wrap.addedAt)
    }

    /// One change of the vault's key: a new key, the list `makeWraps` gives
    /// for it, every login encrypted again; written to a journal first,
    /// then carried out.
    private func changeKey(wraps makeWraps: (VaultKeys) throws -> [KeyWrap]) throws {
        try completePending()
        guard let keys, let header else { throw VaultError.locked }
        guard keys.epoch < UInt32.max else { throw Self.lastKeyNumber }
        let next = VaultKeys(vaultID: keys.vaultID, epoch: keys.epoch + 1, root: SymmetricKey(size: .bits256))
        var newHeader = header
        newHeader.epoch = next.epoch
        newHeader.commitment = next.commitment
        newHeader.wraps = try makeWraps(next)
        let sealedHeader = try Self.sealed(newHeader, keys: next)
        let wrapKey = next.itemWrap
        var newRecords: [UUID: Record] = [:]
        for item in items { newRecords[item.id] = try encrypt(item, keys: next, wrapKey: wrapKey) }
        var journal = Rotation(fromHeaderHash: headerHash, headerBytes: sealedHeader.bytes,
                               recordsBytes: try Self.encoder.encode(items.compactMap { newRecords[$0.id] }),
                               macOld: Data(), macNew: Data())
        journal.macOld = Self.journalMAC(journal, keys: keys)
        journal.macNew = Self.journalMAC(journal, keys: next)

        // The phone is told which vault to expect next before any file changes.
        // An adoption whose copy has no pin on this phone records nothing
        // first: the copy is not this phone's vault, and a stop before it is
        // done must leave the phone as it was, with the next open a first open
        // again. Its pin is written once the change is carried out.
        // Once a pin exists, every change is recorded first, an adoption's
        // included: an adoption tried again in the same session finishes the
        // earlier try's change at the top of this function, which records a
        // pin, and a stop in its own change must not leave that pin behind the
        // header on disk, or this phone would refuse the vault for good.
        if let pinStore, let pin = currentPin {
            let known = try Self.readPins(pinStore)
            if known != nil || !adopting {
                var pins = known ?? VaultPins(current: pin, pending: nil, listSealed: true)
                pins.pending = VaultPin(vaultID: next.vaultID, epoch: next.epoch, commitment: next.commitment)
                // A key change's pending value, never a restore's: it is not
                // cleared at launch, wherever the vault's folder is.
                pins.restoring = nil
                guard pinStore.save(pins) else { throw VaultError.unsupported("the change could not be recorded on this phone") }
            }
        }
        try stopIfAsked(.journal)
        try write(Self.encoder.encode(journal), to: rotationURL)       // from here the change is decided
        self.header = sealedHeader.header
        self.keys = next
        self.records = newRecords
        pendingJournal = journal
        try completePending()
    }

    private static func journalMAC(_ journal: Rotation, keys: VaultKeys) -> Data {
        let message = journal.fromHeaderHash + Data(SHA256.hash(data: journal.headerBytes)) + Data(SHA256.hash(data: journal.recordsBytes))
        return Data(HMAC<SHA256>.authenticationCode(for: message, using: keys.derive("journal")))
    }

    /// Items first, then the header, then the journal goes. Whatever point
    /// this stops at, the header on disk is either the one the journal starts
    /// from, and it is all done again, or the new one, and only the journal
    /// is left to remove.
    private func finish(_ journal: Rotation) throws {
        try stopIfAsked(.logins)
        try replaceItems(with: journal.recordsBytes)
        try stopIfAsked(.header)
        keepPrevious(headerURL, as: previousHeaderURL)
        try write(journal.headerBytes, to: headerURL)
        headerHash = Data(SHA256.hash(data: journal.headerBytes))
        try stopIfAsked(.journalRemoval)
        try FileManager.default.removeItem(at: rotationURL)
        loginsFromPrevious = false
        if keyChangesBeforeFailure > 0 { keyChangesBeforeFailure -= 1 }
    }

    private func stopIfAsked(_ step: KeyChangeStep) throws {
        if failKeyChangeAt == step, keyChangesBeforeFailure == 0 { throw VaultError.changeInProgress }
    }

    /// The gates every write passes: not the read-only store, not a vault
    /// this version may not write, not a copy awaiting adoption.
    private func checkWritable() throws {
        guard !readOnly else { throw VaultError.unsupported("this copy of the vault is read-only") }
        guard !writeBlocked else { throw VaultError.newerFormat }
        guard !needsAdoption || adopting else { throw VaultError.needsAdoption }
    }

    /// Finishes a key change left unfinished in this session, or throws.
    /// Every write goes through here first: while the change is unfinished
    /// the files on disk are behind what is in memory, and anything written
    /// now would be overwritten when it is completed.
    private func completePending() throws {
        try checkWritable()
        guard !keyChangeFileDamaged else { throw VaultError.keyChangeFileDamaged }
        guard let journal = pendingJournal else { return }
        do { try finish(journal) } catch { throw VaultError.changeInProgress }
        pendingJournal = nil
        recordPin()
    }

    /// Makes a new recovery code and retires every one there was.
    public func replaceRecoveryCode() throws -> String {
        let old = Set(wraps.filter { $0.kind == KeyWrap.recovery }.map(\.memberID))
        guard let keys else { throw VaultError.locked }
        let secret = RecoveryCode.generate()
        let recovery = try RecoveryCode.recipientKey(secret: secret, vaultID: keys.vaultID)
        // A new name with its date, so the new sheet is not mistaken for the
        // one it replaces.
        let name = Self.uniqueName(Self.datedCodeName(Date(), in: .current), among: wraps.map(\.name))
        try add(Wrap.wrap(keys, to: recovery.publicKey, kind: KeyWrap.recovery,
                          memberID: "recovery-" + UUID().uuidString.lowercased(), name: name))
        if !old.isEmpty { try removeOpeners(old) }
        return RecoveryCode.format(secret)
    }

    /// Deletes the vault and everything in it.
    ///
    /// Refused for a vault this version may not write (a newer version's, or
    /// one holding a key change this version cannot read), and while a copy
    /// opened here for the first time awaits adoption: neither is this
    /// version's, or this phone's, to delete. The second refusal holds only
    /// while that copy is open. A damaged key-change file does not refuse
    /// it: that file is no version's, and deleting is the owner's choice
    /// (with a checked backup, it is the way out of that state).
    public func destroy() throws {
        guard !readOnly else { throw VaultError.unsupported("this copy of the vault is read-only") }
        guard !needsAdoption else { throw VaultError.needsAdoption }
        guard !writeBlocked, !newerOnDisk else { throw VaultError.newerFormat }
        lock()
        header = nil
        if FileManager.default.fileExists(atPath: directory.path) { try FileManager.default.removeItem(at: directory) }
        pinStore?.clear()
    }

    // MARK: Items

    public func item(_ id: UUID) -> VaultItem? { items.first { $0.id == id } }

    public func save(_ item: VaultItem) throws { try save([item]) }

    /// Adds or replaces items. Each written item gets a fresh key.
    public func save(_ changed: [VaultItem]) throws {
        try completePending()
        guard let keys else { throw VaultError.locked }
        let wrapKey = keys.itemWrap
        var index = Dictionary(uniqueKeysWithValues: items.enumerated().map { ($1.id, $0) })
        for item in changed {
            records[item.id] = try encrypt(item, keys: keys, wrapKey: wrapKey)
            if let i = index[item.id] { items[i] = item } else { index[item.id] = items.count; items.append(item) }
        }
        try writeRecords()
    }

    public func delete(_ ids: [UUID]) throws {
        try completePending()
        guard keys != nil else { throw VaultError.locked }
        let gone = Set(ids)
        for item in items where gone.contains(item.id) {
            for a in item.attachments { try? FileManager.default.removeItem(at: attachmentURL(a.id)) }
        }
        items.removeAll { gone.contains($0.id) }
        for id in ids { records[id] = nil }
        try writeRecords()
    }

    private func writeRecords() throws {
        try replaceItems(with: Self.encoder.encode(items.compactMap { records[$0.id] }))
    }

    /// Replaces the items file, keeping the one it replaces. If the new file
    /// is ever found damaged, the last good one is still beside it.
    private func replaceItems(with data: Data) throws {
        guard !readOnly else { throw VaultError.unsupported("this copy of the vault is read-only") }
        if !loginsFromPrevious { keepPrevious(itemsURL, as: previousItemsURL) }
        try write(data, to: itemsURL)
    }

    private func keepPrevious(_ url: URL, as previous: URL) {
        guard !readOnly, FileManager.default.fileExists(atPath: url.path) else { return }
        try? FileManager.default.removeItem(at: previous)
        try? FileManager.default.copyItem(at: url, to: previous)
    }

    private static func itemAAD(_ keys: VaultKeys, type: String, name: String) -> Data {
        Blob.associatedData(vaultID: keys.vaultID, type: type, name: name, epoch: keys.epoch, schema: Self.payloadSchema)
    }

    private func encrypt(_ item: VaultItem, keys: VaultKeys, wrapKey: SymmetricKey) throws -> Record {
        try Self.encrypt(item, keys: keys, wrapKey: wrapKey)
    }

    private static func encrypt(_ item: VaultItem, keys: VaultKeys, wrapKey: SymmetricKey) throws -> Record {
        let name = item.id.uuidString
        let itemKey = SymmetricKey(size: .bits256)
        let wrapped = try Blob.seal(itemKey.withUnsafeBytes { Data($0) }, key: wrapKey, epoch: keys.epoch,
                                    aad: itemAAD(keys, type: "item-key", name: name))
        let payload = try Blob.seal(Padding.pad(Self.encoder.encode(item)), key: itemKey, epoch: keys.epoch,
                                    aad: itemAAD(keys, type: "item", name: name))
        return Record(name: name, wrappedKey: wrapped, payload: payload, schema: Self.payloadSchema)
    }

    private func decrypt(_ record: Record, keys: VaultKeys, wrapKey: SymmetricKey) throws -> VaultItem {
        try Self.decrypt(record, keys: keys, wrapKey: wrapKey)
    }

    private static func decrypt(_ record: Record, keys: VaultKeys, wrapKey: SymmetricKey) throws -> VaultItem {
        guard record.schema == Self.payloadSchema else {
            throw VaultError.unsupported("item schema \(record.schema); update the app")
        }
        let itemKey = try Blob.open(record.wrappedKey, key: wrapKey, aad: itemAAD(keys, type: "item-key", name: record.name))
        let padded = try Blob.open(record.payload, key: SymmetricKey(data: itemKey),
                                   aad: itemAAD(keys, type: "item", name: record.name))
        return try Self.decoder.decode(VaultItem.self, from: Padding.unpad(padded))
    }

    // MARK: Attachments

    private func attachmentURL(_ id: UUID) -> URL { attachmentsURL.appendingPathComponent(id.uuidString) }

    /// Encrypts `data` to its own file under a new key and returns the
    /// reference to keep in the item.
    public func storeAttachment(name: String, data: Data) throws -> ItemAttachment {
        try completePending()
        guard let keys else { throw VaultError.locked }
        let attachment = ItemAttachment(name: name, size: data.count, key: randomBytes(32))
        let sealed = try Blob.seal(data, key: SymmetricKey(data: attachment.key), epoch: keys.epoch,
                                   aad: Self.itemAAD(keys, type: "attachment", name: attachment.id.uuidString))
        try FileManager.default.createDirectory(at: attachmentsURL, withIntermediateDirectories: true)
        try write(sealed, to: attachmentURL(attachment.id))
        return attachment
    }

    public func attachmentData(_ attachment: ItemAttachment) throws -> Data {
        guard let keys else { throw VaultError.locked }
        let sealed = try Data(contentsOf: attachmentURL(attachment.id))
        // A file is sealed under its own key, kept in its item, and is not
        // encrypted again when the vault's key changes. It was bound to the
        // vault's key number of the day it was stored, which the file carries.
        let aad = Blob.associatedData(vaultID: keys.vaultID, type: "attachment", name: attachment.id.uuidString,
                                      epoch: Blob.epoch(of: sealed), schema: Self.payloadSchema)
        return try Blob.open(sealed, key: SymmetricKey(data: attachment.key), aad: aad)
    }

    // MARK: Import

    /// Adds an imported batch. An item that was imported before (same source
    /// and source id) is replaced in place and keeps its identity here, so
    /// importing the same export twice does not duplicate anything.
    public func apply(_ batch: ImportBatch) throws -> ImportOutcome {
        try completePending()
        guard keys != nil else { throw VaultError.locked }
        var outcome = ImportOutcome(warnings: batch.warnings)
        var bySource: [String: VaultItem] = [:]
        for item in items { if let s = item.source { bySource[s.importer + "\u{0}" + s.uuid] = item } }
        var files: [UUID: [ImportedAttachment]] = [:]
        for a in batch.attachments { files[a.itemID, default: []].append(a) }

        var changed: [VaultItem] = []
        for var item in batch.items {
            let incoming = item.id
            if let s = item.source, let old = bySource[s.importer + "\u{0}" + s.uuid] {
                item.id = old.id
                item.lastUsedAt = old.lastUsedAt
                item.fillWithoutTap = old.fillWithoutTap
                for a in old.attachments { try? FileManager.default.removeItem(at: attachmentURL(a.id)) }
                outcome.updated += 1
            } else {
                outcome.added += 1
            }
            for file in files[incoming] ?? [] {
                do {
                    item.attachments.append(try storeAttachment(name: file.name, data: file.load()))
                    outcome.attachments += 1
                } catch {
                    outcome.warnings.append("Could not import the file \"\(file.name)\" of \"\(item.title)\".")
                }
            }
            changed.append(item)
        }
        try save(changed)
        return outcome
    }

    // MARK: Backups

    /// The open vault as a backup carries it: the header sealed from what
    /// was verified at open (not re-read from disk), the logins file, and
    /// every file a login names. Refused while a key change is unfinished,
    /// and when the logins and files together are over
    /// `VaultBackup.maxVaultBytes`, which is checked from the files' sizes
    /// before any of them is read.
    ///
    /// Allowed with a damaged key-change file: the vault opened under the
    /// header on disk, which this version reads in full, and that state
    /// refuses every write, so what is in memory is that vault and a backup
    /// of it is faithful. The damaged file stays where it is.
    func backupSnapshot() throws -> (headerBytes: Data, header: Header, itemsBytes: Data, files: [(UUID, Data)], logins: Int,
                                     keys: VaultKeys)? {
        if keyChangeFileDamaged {
            try checkWritable()
            guard pendingJournal == nil else { throw VaultError.changeInProgress }
        } else {
            try completePending()
        }
        guard let keys, let header else { return nil }
        let sealed = try Self.sealed(header, keys: keys)
        let itemsBytes = try Self.encoder.encode(items.compactMap { records[$0.id] })
        let attachments = items.flatMap(\.attachments)
        var total = itemsBytes.count
        for attachment in attachments {
            guard let size = (try? FileManager.default.attributesOfItem(atPath: attachmentURL(attachment.id).path))?[.size]
                    as? NSNumber else {
                throw VaultError.damaged("the file \"\(attachment.name)\" is missing from this vault")
            }
            total += size.intValue
        }
        guard total <= VaultBackup.maxVaultBytes else {
            throw VaultError.unsupported("the vault is too large to back up in one file on this phone")
        }
        var files: [(UUID, Data)] = []
        for attachment in attachments {
            guard let bytes = try? Data(contentsOf: attachmentURL(attachment.id)) else {
                throw VaultError.damaged("the file \"\(attachment.name)\" is missing from this vault")
            }
            files.append((attachment.id, bytes))
        }
        return (sealed.bytes, sealed.header, itemsBytes, files, items.count, keys)
    }

    /// Whether the header's list carries a seal made with `keys`.
    static func checkSealedList(_ header: Header, keys: VaultKeys) -> Bool {
        guard let mac = header.listMAC else { return false }
        return listMAC(header.wraps, keys: keys) == mac
    }

    /// Every login in a logins file, decrypted. Throws if any cannot be.
    static func openRecords(_ data: Data, keys: VaultKeys) throws -> [VaultItem] {
        guard let stored = try? decoder.decode([Record].self, from: data) else {
            throw VaultError.damaged("the logins file is cut short or not valid")
        }
        let wrapKey = keys.itemWrap
        var seen = Set<UUID>()
        return try stored.map { record in
            guard let id = UUID(uuidString: record.name), seen.insert(id).inserted,
                  let item = try? decrypt(record, keys: keys, wrapKey: wrapKey), item.id == id else {
                throw VaultError.damaged("a login could not be read with this vault's key")
            }
            return item
        }
    }

    static func openAttachment(_ sealed: Data, attachment: ItemAttachment, vaultID: Data) throws -> Data {
        let aad = Blob.associatedData(vaultID: vaultID, type: "attachment", name: attachment.id.uuidString,
                                      epoch: Blob.epoch(of: sealed), schema: payloadSchema)
        return try Blob.open(sealed, key: SymmetricKey(data: attachment.key), aad: aad)
    }

    // MARK: Files

    static func writeFile(_ data: Data, to url: URL) throws {
        #if os(iOS)
        try data.write(to: url, options: [.atomic, .completeFileProtection])
        #else
        try data.write(to: url, options: [.atomic])
        #endif
    }

    private func write(_ data: Data, to url: URL) throws {
        guard !readOnly else { throw VaultError.unsupported("this copy of the vault is read-only") }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try Self.writeFile(data, to: url)
    }
}
