import CryptoKit
import Foundation

// What the browser extension tells the phone about the focused login field.
// The format and its reasoning are in docs/browser-context.md.

public enum BrowserFieldKind: UInt8, Sendable {
    case username = 0x75       // "u"
    case password = 0x70       // "p"
    case newPassword = 0x6e    // "n"
    case oneTimeCode = 0x6f    // "o"
    case none = 0x78           // "x": focus left the login field
    case hello = 0x68          // "h": sent once after pairing
}

/// What the form looks like. Set by the page's markup, so a page can lie
/// about any of it; none of it is trusted to make typing safe on its own.
public struct ContextFlags: OptionSet, Hashable, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let hasUsernameField = ContextFlags(rawValue: 1)
    public static let hasPasswordField = ContextFlags(rawValue: 2)
    public static let hasOneTimeCodeField = ContextFlags(rawValue: 4)
    /// The field is in a form that has a visible submit button, so Enter in
    /// it submits that form.
    public static let canSubmit = ContextFlags(rawValue: 8)
    /// The field is in a frame whose origin differs from a frame above it.
    public static let crossSiteFrame = ContextFlags(rawValue: 32)
    /// The browser did not confirm the field is visible and uncovered.
    public static let hidden = ContextFlags(rawValue: 64)
    /// The focused field already has something in it.
    public static let focusedFieldFilled = ContextFlags(rawValue: 128)
}

/// How the field came to have focus and what has happened in it.
public struct ContextState: OptionSet, Hashable, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    /// The user clicked the field or tabbed into it. A field that took focus
    /// by script, or by `autofocus`, does not have this.
    public static let userDirected = ContextState(rawValue: 1)
    /// A real `type=password` input, which hides what is typed.
    public static let nativePassword = ContextState(rawValue: 2)
    /// The field's content changed since the message before this one.
    public static let contentChanged = ContextState(rawValue: 4)
    /// The browser itself confirms the whole field can be seen. It also says
    /// no for harmless overlaps (a "show password" button on the field's
    /// edge), so its absence is not proof of a hidden field; it is required
    /// only where nobody is asked.
    public static let seenVisible = ContextState(rawValue: 8)
}

public struct ContextMessage: Equatable, Sendable {
    public var timestamp: UInt32
    public var counter: UInt32
    public var kind: BrowserFieldKind
    public var flags: ContextFlags
    public var state: ContextState
    /// Random per focused element: tells a refresh from a different field.
    public var element: UInt16
    /// Random per browser tab and origin: it changes when the tab moves to
    /// another origin, so "the same tab" also means "the same origin".
    public var tab: UInt16
    /// Four slots for a focused field (unused ones are random), none otherwise.
    public var fingerprints: [Data]

    public init(timestamp: UInt32, counter: UInt32, kind: BrowserFieldKind, flags: ContextFlags = [],
                state: ContextState = [], element: UInt16 = 0, tab: UInt16 = 0, fingerprints: [Data] = []) {
        self.timestamp = timestamp; self.counter = counter; self.kind = kind; self.flags = flags; self.state = state
        self.element = element; self.tab = tab; self.fingerprints = fingerprints
    }
}

/// One browser paired with this phone. `key` is shared with that browser's
/// extension and with nothing else.
public struct ContextPairing: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var key: Data
    public var createdAt: Date
    /// The dongle that typed the key. Messages under this key count only when
    /// they arrive through it, and fills for them go only to it.
    public var dongleID: UUID?
    /// Set when the browser's hello under this key arrived in time.
    public var confirmed: Bool
    public var lastCounter: UInt32

    public init(id: UUID = UUID(), name: String, key: Data = ContextCodec.newPairingKey(), createdAt: Date = Date(),
                dongleID: UUID? = nil, confirmed: Bool = false, lastCounter: UInt32 = 0) {
        self.id = id; self.name = name; self.key = key; self.createdAt = createdAt; self.dongleID = dongleID
        self.confirmed = confirmed; self.lastCounter = lastCounter
    }
}

/// The computer's clock against the phone's, learned from the messages
/// themselves so that a clock that is simply wrong does not break pairing,
/// while a message that was held back still shows up as late.
public struct ClockOffset: Equatable, Sendable {
    var best: TimeInterval
    var bestAt: Date
}

public enum ContextCodec {
    /// Version 2: the tab token is per tab and origin, and flag 8 exists.
    /// The phone relies on both, so a message from an extension that
    /// predates them is not accepted.
    public static let version: UInt8 = 2
    public static let slots = 4
    static let headerLength = 17
    /// How far the computer's clock may be from the phone's at all.
    public static let clockTolerance: TimeInterval = 120
    /// How much later than the quickest recent message one may arrive.
    public static let lateTolerance: TimeInterval = 3
    /// A new pairing must be answered by the browser within this long.
    public static let helloWindow: TimeInterval = 15

    struct Keys {
        let site: SymmetricKey, fingerprint: SymmetricKey, mac: SymmetricKey

        init(_ pairingKey: Data) {
            func derive(_ leaf: String) -> SymmetricKey {
                HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: pairingKey),
                                       info: Data("hidhop/ctx/v1/\(leaf)".utf8), outputByteCount: 32)
            }
            site = derive("site"); fingerprint = derive("fp"); mac = derive("mac")
        }

        func digest(_ site: String) -> Data {
            Data(HMAC<SHA256>.authenticationCode(for: Data(site.utf8), using: self.site).prefix(16))
        }
    }

    public static func newPairingKey() -> Data { randomBytes(32) }

    /// A site name under one pairing: fixed for the life of the pairing, and
    /// meaningless without its key. This is what the phone keeps for matching
    /// while the vault is locked, in place of the addresses themselves.
    public static func siteDigest(pairingKey: Data, site: String) -> Data { Keys(pairingKey).digest(site) }

    static func fingerprint(_ keys: Keys, _ timestamp: UInt32, _ counter: UInt32, _ digest: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: timestamp.bigEndianBytes + counter.bigEndianBytes + digest,
                                             using: keys.fingerprint).prefix(8))
    }

    /// Builds a message the way the extension does. `sites` are
    /// "scheme://name" strings, the page's own host first. A focused field
    /// always carries four fingerprint slots, the unused ones filled with
    /// `filler` (random in the extension), so the number of labels in the
    /// host does not show.
    public static func encode(timestamp: UInt32, counter: UInt32, kind: BrowserFieldKind, flags: ContextFlags = [],
                              state: ContextState = [], element: UInt16 = 0, tab: UInt16 = 0, sites: [String] = [],
                              filler: Data? = nil, pairingKey: Data) -> Data {
        let keys = Keys(pairingKey)
        var out = Data([version])
        out.append(timestamp.bigEndianBytes)
        out.append(counter.bigEndianBytes)
        out.append(contentsOf: [kind.rawValue, flags.rawValue, state.rawValue])
        out.append(element.bigEndianBytes)
        out.append(tab.bigEndianBytes)
        if sites.isEmpty {
            out.append(0)
        } else {
            out.append(UInt8(slots))
            let names = sites.prefix(slots)
            for name in names { out.append(fingerprint(keys, timestamp, counter, keys.digest(name))) }
            let padding = filler ?? randomBytes(8 * (slots - names.count))
            out.append(padding.prefix(8 * (slots - names.count)))
        }
        out.append(contentsOf: HMAC<SHA256>.authenticationCode(for: out, using: keys.mac).prefix(8))
        return out
    }

    /// The message, or nil when it is malformed or was not made with this
    /// key. The MAC is checked before anything in the message is read.
    public static func decode(_ data: Data, pairingKey: Data) -> ContextMessage? {
        let d = Data(data)
        guard d.count >= headerLength + 8 else { return nil }
        let expected = Data(HMAC<SHA256>.authenticationCode(for: d.prefix(d.count - 8), using: Keys(pairingKey).mac).prefix(8))
        guard constantTimeEqual(expected, d.suffix(8)), d[0] == version, let kind = BrowserFieldKind(rawValue: d[9]) else { return nil }
        let count = Int(d[16])
        guard count == 0 || count == slots, d.count == headerLength + count * 8 + 8 else { return nil }
        func u32(_ at: Int) -> UInt32 { d[at..<(at + 4)].reduce(0) { $0 << 8 | UInt32($1) } }
        func u16(_ at: Int) -> UInt16 { UInt16(d[at]) << 8 | UInt16(d[at + 1]) }
        return ContextMessage(timestamp: u32(1), counter: u32(5), kind: kind, flags: ContextFlags(rawValue: d[10]),
                              state: ContextState(rawValue: d[11]), element: u16(12), tab: u16(14),
                              fingerprints: (0..<count).map { Data(d[(headerLength + $0 * 8)..<(headerLength + 8 + $0 * 8)]) })
    }

    /// Finds the pairing a message belongs to and decides whether to believe
    /// it. A message is dropped when:
    /// - it came through a different dongle than the pairing was made on;
    /// - the pairing has not been answered yet and this is not that answer,
    ///   or the answer comes too late;
    /// - its clock is far from ours, or it arrived noticeably later than
    ///   recent messages did, which is what a held-back message looks like;
    /// - its counter is not higher than every counter accepted before.
    /// On success the pairing's counter (and confirmation) is updated; the
    /// caller saves that before acting on the message.
    public static func accept(_ data: Data, pairings: inout [ContextPairing], offsets: inout [UUID: ClockOffset],
                              through dongle: UUID? = nil, now: Date = Date())
        -> (pairing: ContextPairing, message: ContextMessage)? {
        for i in pairings.indices {
            guard let message = decode(data, pairingKey: pairings[i].key) else { continue }
            let pairing = pairings[i]
            if let bound = pairing.dongleID, bound != dongle { return nil }
            if !pairing.confirmed {
                guard message.kind == .hello, now.timeIntervalSince(pairing.createdAt) <= helloWindow else { return nil }
            }
            let delta = now.timeIntervalSince1970 - TimeInterval(message.timestamp)
            guard abs(delta) <= clockTolerance, message.counter > pairing.lastCounter else { return nil }
            var offset = offsets[pairing.id] ?? ClockOffset(best: delta, bestAt: now)
            if now.timeIntervalSince(offset.bestAt) > 600 || delta < offset.best { offset = ClockOffset(best: delta, bestAt: now) }
            offsets[pairing.id] = offset
            guard delta - offset.best <= lateTolerance else { return nil }
            pairings[i].lastCounter = message.counter
            pairings[i].confirmed = true
            return (pairings[i], message)
        }
        return nil
    }

    static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        return zip(a, b).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    // MARK: Lines on the serial port

    static let chunkLength = 38

    /// The serial lines that carry `message`. The dongle relays at most 62
    /// bytes per line to the phone, so a message is split and each part says
    /// which message it belongs to (`tag`), its index and the part count.
    public static func lines(for message: Data, tag: Character) -> [String] {
        let text = Array(base64URL(message))
        let parts = stride(from: 0, to: text.count, by: chunkLength).map { String(text[$0..<min($0 + chunkLength, text.count)]) }
        return parts.enumerated().map { "{\"to\":\"phone\",\"c\":\"\(tag)\($0.offset)\(parts.count)\($0.element)\"}" }
    }

    public static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func fromBase64URL(_ text: String) -> Data? {
        var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s.append("=") }
        return Data(base64Encoded: s)
    }

    // MARK: Pairing key as typed text

    /// The pairing key as the phone types it into the extension: 64 hex
    /// characters and 8 check characters. The check lets the extension refuse
    /// a key that did not arrive whole.
    public static func pairingText(_ key: Data) -> String {
        (key + Data(SHA256.hash(data: key).prefix(4))).map { String(format: "%02x", $0) }.joined()
    }

    /// What the phone types back through the dongle once it has verified the
    /// browser's hello: eight hex characters only a holder of the key can
    /// produce. The browser cannot hear the phone any other way, so this is
    /// how its pairing page learns the phone kept the pairing. The zero byte
    /// keeps it apart from message MACs, whose input starts with the version.
    public static func pairingConfirmation(pairingKey: Data) -> String {
        HMAC<SHA256>.authenticationCode(for: Data([0]) + Data("paired".utf8), using: Keys(pairingKey).mac).prefix(4)
            .map { String(format: "%02x", $0) }.joined()
    }

    public static func parsePairingText(_ text: String) -> Data? {
        let hex = Array(text.lowercased().filter { !$0.isWhitespace })
        guard hex.count == 72 else { return nil }
        var bytes = [UInt8]()
        for i in stride(from: 0, to: 72, by: 2) {
            guard let b = UInt8(String(hex[i...i + 1]), radix: 16) else { return nil }
            bytes.append(b)
        }
        let key = Data(bytes.prefix(32))
        return Data(SHA256.hash(data: key).prefix(4)) == Data(bytes.suffix(4)) ? key : nil
    }
}

/// Joins the parts of split messages as they arrive from the dongle.
///
/// Anything on the computer can write lines to the dongle's serial port, so
/// junk and half messages are expected here. Parts are kept per tag, for a
/// few tags at once, so a stray line cannot knock out a real message that is
/// halfway in; whatever is assembled still has to pass the MAC.
public struct ContextReassembler {
    private struct Pending {
        var count: Int
        var parts: [Int: String]
        var startedAt: Date
    }

    private var pending: [Character: Pending] = [:]
    static let maxTags = 8
    static let lifetime: TimeInterval = 1

    public init() {}

    /// Feed the `c` value of one relayed line. Returns the whole message once
    /// its last part has arrived.
    public mutating func accept(_ payload: String, now: Date = Date()) -> Data? {
        let chars = Array(payload)
        guard chars.count >= 3, let index = chars[1].wholeNumberValue, let total = chars[2].wholeNumberValue,
              (1...8).contains(total), index < total else { return nil }
        pending = pending.filter { now.timeIntervalSince($0.value.startedAt) <= Self.lifetime }
        let tag = chars[0]
        var entry = pending[tag] ?? Pending(count: total, parts: [:], startedAt: now)
        if entry.count != total { entry = Pending(count: total, parts: [:], startedAt: now) }
        entry.parts[index] = String(chars[3...])
        guard entry.parts.count == total else {
            if pending[tag] == nil, pending.count >= Self.maxTags,
               let oldest = pending.min(by: { $0.value.startedAt < $1.value.startedAt })?.key { pending[oldest] = nil }
            pending[tag] = entry
            return nil
        }
        pending[tag] = nil
        return ContextCodec.fromBase64URL((0..<total).compactMap { entry.parts[$0] }.joined())
    }
}

// MARK: - Matching a message against the vault

public struct ContextMatch: Hashable, Sendable {
    public let itemID: UUID
    /// The page's host (and port) is exactly one saved on the item. Otherwise
    /// the page is only on the same site, which is not enough to type
    /// without asking.
    public let exactHost: Bool
    /// The matching address is https.
    public let secure: Bool
    /// The login is saved for the site's own name or its `www.` host, which
    /// is how a login for a whole site is saved. A login saved for one named
    /// host (`tenant.example.com`) is for that host: on a service that gives
    /// each customer a host under its own domain, the other hosts belong to
    /// other people.
    public let siteWide: Bool

    public init(itemID: UUID, exactHost: Bool, secure: Bool = true, siteWide: Bool = false) {
        self.itemID = itemID
        self.exactHost = exactHost
        self.secure = secure
        self.siteWide = siteWide
    }
}

/// What the phone needs to recognise the sites of its own logins in a
/// message, without the vault being unlocked: per pairing and per item, the
/// keyed digests of the item's hosts and site names. It holds no addresses.
public struct MatchIndex: Codable, Equatable, Sendable {
    public struct Address: Codable, Equatable, Sendable {
        /// Digest of "scheme://host[:port]".
        public var host: Data
        /// Digest of "scheme://site" where the login may be offered on any
        /// host of that site.
        public var site: Data?
        public var secure: Bool
        /// The saved host is the site's own name or its `www.` host.
        public var siteWide: Bool
    }

    public struct Entry: Codable, Equatable, Sendable {
        public var itemID: UUID
        public var addresses: [Address]
    }

    public var entries: [UUID: [Entry]] = [:]

    public init() {}

    public init(items: [VaultItem], pairings: [ContextPairing]) {
        // Only items that have something to type.
        let fillable = items.filter { !$0.archived && (!$0.password.isEmpty || !$0.username.isEmpty || !$0.totp.isEmpty) }
        for pairing in pairings {
            let keys = ContextCodec.Keys(pairing.key)
            entries[pairing.id] = fillable.compactMap { item in
                let addresses = item.siteAddresses
                guard !addresses.isEmpty else { return nil }
                return Entry(itemID: item.id, addresses: addresses.map { a in
                    Address(host: keys.digest(a.named(a.hostWithPort)), site: a.sharedSiteName.map { keys.digest(a.named($0)) },
                            secure: a.scheme == "https",
                            siteWide: a.sharedSiteName.map { a.host == $0 || a.host == "www." + $0 } ?? false)
                })
            }
        }
    }

    /// Items whose site the message is about, exact-host matches first.
    public func matches(_ message: ContextMessage, pairing: ContextPairing) -> [ContextMatch] {
        guard let first = message.fingerprints.first, let list = entries[pairing.id] else { return [] }
        let keys = ContextCodec.Keys(pairing.key)
        let all = Set(message.fingerprints)
        func wire(_ digest: Data) -> Data {
            ContextCodec.fingerprint(keys, message.timestamp, message.counter, digest)
        }
        var exact: [ContextMatch] = [], site: [ContextMatch] = []
        for entry in list {
            // A saved host must be the page's own host, which is the first
            // slot. A saved site may be any of the names reported.
            if let a = entry.addresses.first(where: { wire($0.host) == first }) {
                exact.append(ContextMatch(itemID: entry.itemID, exactHost: true, secure: a.secure, siteWide: a.siteWide))
            } else if let a = entry.addresses.first(where: { $0.site.map { all.contains(wire($0)) } ?? false }) {
                site.append(ContextMatch(itemID: entry.itemID, exactHost: false, secure: a.secure, siteWide: a.siteWide))
            }
        }
        return exact + site
    }
}
