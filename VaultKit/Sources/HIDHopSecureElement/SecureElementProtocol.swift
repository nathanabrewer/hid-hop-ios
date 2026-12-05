import Foundation

// The app side of the secure-element commands in the firmware repository's
// docs/SECURE-ELEMENT-BLE.md. Everything here works on the payload of a frame
// (the bytes after the two-byte `type`, `length` header) and has no Bluetooth
// or UI dependency, so it is tested with `swift test`.
//
// Payload lengths are exact, as the document states them: 48 bytes for the
// info reply, 2 for a refusal, 35 for each of the two parts of a successful
// challenge or public-key answer. Anything else is rejected whole and never
// half-read: the caller sees "no usable answer" and shows nothing.

/// The status byte that opens every secure-element reply.
public enum SecureElementStatus: Equatable, Sendable {
    case ok
    /// No secure element on this board, or it did not answer the wake pulse.
    case noElement
    /// The element holds no challenge key.
    case notProvisioned
    /// An earlier secure-element request is still being answered; retry.
    case busy
    /// The required button press did not come.
    case declined
    /// The bus is not ready or stuck, or an exchange with the element failed.
    case elementError
    /// Bad request (length, slot).
    case badRequest
    /// A value this build does not know. Kept so it can be shown, and so a
    /// newer firmware's status is never mistaken for one of the above.
    case unrecognized(UInt8)

    public init(rawValue: UInt8) {
        switch rawValue {
        case 0x00: self = .ok
        case 0x01: self = .noElement
        case 0x02: self = .notProvisioned
        case 0x03: self = .busy
        case 0x04: self = .declined
        case 0x05: self = .elementError
        case 0x06: self = .badRequest
        default: self = .unrecognized(rawValue)
        }
    }

    public var rawValue: UInt8 {
        switch self {
        case .ok: return 0x00
        case .noElement: return 0x01
        case .notProvisioned: return 0x02
        case .busy: return 0x03
        case .declined: return 0x04
        case .elementError: return 0x05
        case .badRequest: return 0x06
        case .unrecognized(let value): return value
        }
    }
}

/// The `flags` byte of `CMD_SE_INFO_RESP`.
public struct SecureElementFlags: OptionSet, Equatable, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let present = SecureElementFlags(rawValue: 1 << 0)
    public static let configurationLocked = SecureElementFlags(rawValue: 1 << 1)
    public static let dataZoneLocked = SecureElementFlags(rawValue: 1 << 2)
    /// Every public value the firmware checked matches an unused ATECC608B.
    /// It does not prove the part is genuine: anything on the bus could give
    /// the same answers.
    public static let matchesBlank608B = SecureElementFlags(rawValue: 1 << 3)
    public static let challengeKeyProvisioned = SecureElementFlags(rawValue: 1 << 4)
    /// The element's random output is the fixed pattern it gives before its
    /// configuration is locked.
    public static let randomIsTestPattern = SecureElementFlags(rawValue: 1 << 5)
}

/// `CMD_SE_INFO_RESP` (0xE9). Everything in it is public.
public struct SecureElementInfo: Equatable, Sendable {
    public static let payloadLength = 48
    public static let revisionLength = 4
    public static let serialLength = 9
    public static let configurationHashLength = 32

    public let status: SecureElementStatus
    public let flags: SecureElementFlags
    /// As returned by the element's Info command, e.g. `00 00 60 03`.
    public let revision: Data
    public let serial: Data
    /// SHA-256 of the 128-byte configuration zone.
    public let configurationHash: Data
    /// The slot holding the challenge key; nil unless the firmware says one
    /// is provisioned (the byte is `0xFF` and carries no meaning otherwise).
    public let challengeSlot: UInt8?

    /// The payload is always 48 bytes. With a status other than OK the other
    /// fields carry nothing (zero, slot `0xFF`), so they are not read: a
    /// refusal can never be shown as an element.
    public static func parse(_ payload: Data) -> SecureElementInfo? {
        let b = [UInt8](payload)
        guard b.count == payloadLength else { return nil }
        let status = SecureElementStatus(rawValue: b[0])
        guard status == .ok else {
            return SecureElementInfo(status: status, flags: [], revision: Data(count: revisionLength),
                                     serial: Data(count: serialLength),
                                     configurationHash: Data(count: configurationHashLength), challengeSlot: nil)
        }
        let flags = SecureElementFlags(rawValue: b[1])
        return SecureElementInfo(status: status, flags: flags, revision: Data(b[2..<6]), serial: Data(b[6..<15]),
                                 configurationHash: Data(b[15..<47]),
                                 challengeSlot: flags.contains(.challengeKeyProvisioned) ? b[47] : nil)
    }

    /// The one test the app uses to offer secure-element features: the dongle
    /// answered OK and says an element is there.
    public var elementPresent: Bool { status == .ok && flags.contains(.present) }

    /// The slot a challenge goes to: the one the firmware names, else slot 0.
    /// A named slot outside 0...15 is passed on as it came so the request
    /// builder can refuse it; it is never quietly replaced.
    public var slotForChallenge: UInt8 { challengeSlot ?? 0 }

    /// The part, from the revision alone (the only field the maker says
    /// identifies it). An unknown revision is shown as it came.
    public var partName: String {
        switch [UInt8](revision) {
        case [0x00, 0x00, 0x60, 0x03]: return "ATECC608B"
        case [0x00, 0x00, 0x60, 0x02]: return "ATECC608A"
        default: return "Revision " + revision.map { String(format: "%02X", $0) }.joined(separator: " ")
        }
    }
}

/// One frame of `CMD_SE_CHALLENGE_RESP` (0xEB) or `CMD_SE_PUBKEY_RESP`
/// (0xED); the two share a layout. A refusal is one 2-byte frame. A
/// successful answer is two 35-byte frames, because 64 bytes do not fit in
/// one notification on this link: part 0 carries `r` (or `X`), part 1 `s`
/// (or `Y`).
public enum SecureElementSlotFrame: Equatable, Sendable {
    public static let refusalLength = 2
    public static let partLength = 35
    public static let halfLength = 32
    /// The slot a refusal echoes when the request was too short to carry one.
    public static let noSlot: UInt8 = 0xFF

    /// `status` is never `.ok` here.
    case refused(status: SecureElementStatus, slot: UInt8)
    case part(slot: UInt8, index: UInt8, bytes: Data)

    public static func parse(_ payload: Data) -> SecureElementSlotFrame? {
        let b = [UInt8](payload)
        guard let first = b.first else { return nil }
        let status = SecureElementStatus(rawValue: first)
        // The two forms are told apart by status, and each has one length.
        if status == .ok {
            guard b.count == partLength, b[2] <= 1 else { return nil }
            return .part(slot: b[1], index: b[2], bytes: Data(b[3...]))
        }
        guard b.count == refusalLength else { return nil }
        return .refused(status: status, slot: b[1])
    }
}

/// A whole answer to a challenge or public-key request: the refusal, or the
/// two halves of a successful answer joined in order.
public struct SecureElementSlotReply: Equatable, Sendable {
    public let status: SecureElementStatus
    public let slot: UInt8
    /// 64 bytes, present only when `status` is OK.
    public let body: Data?
}

/// Joins the frames of one answer. One request is in flight per dongle, so
/// one of these lives for exactly one request. The time limit on the second
/// part belongs to whoever feeds it frames.
public struct SecureElementSlotReplyAssembler: Sendable {
    public enum Step: Equatable, Sendable {
        /// Part 0 is held; part 1 must follow within a few seconds.
        case needMore
        /// A part 1 with no part 0 before it: discarded, keep waiting.
        case ignored
        case finished(SecureElementSlotReply)
        /// Not an answer that can be used: a malformed frame, or part 0
        /// followed by anything other than its own part 1.
        case failed
    }

    private var first: (slot: UInt8, bytes: Data)?

    public init() {}

    public mutating func accept(_ payload: Data) -> Step {
        guard let frame = SecureElementSlotFrame.parse(payload) else { first = nil; return .failed }
        switch frame {
        case .refused(let status, let slot):
            guard first == nil else { first = nil; return .failed }
            return .finished(SecureElementSlotReply(status: status, slot: slot, body: nil))
        case .part(let slot, 0, let bytes):
            guard first == nil else { first = nil; return .failed }
            first = (slot, bytes)
            return .needMore
        case .part(let slot, _, let bytes):
            guard let held = first else { return .ignored }
            first = nil
            guard held.slot == slot else { return .failed }
            return .finished(SecureElementSlotReply(status: .ok, slot: slot, body: held.bytes + bytes))
        }
    }
}

/// The answer to `CMD_SE_CHALLENGE`.
public struct SecureElementChallengeResponse: Equatable, Sendable {
    public static let signatureLength = 64

    public let status: SecureElementStatus
    /// The slot as the dongle echoed it (`0xFF` if the request carried none).
    public let slot: UInt8
    /// `r` then `s`, big-endian. Present only when `status` is OK.
    public let signature: Data?

    public init(_ reply: SecureElementSlotReply) {
        status = reply.status
        slot = reply.slot
        signature = reply.body
    }
}

/// The answer to `CMD_SE_PUBKEY`.
public struct SecureElementPublicKeyResponse: Equatable, Sendable {
    public static let publicKeyLength = 64

    public let status: SecureElementStatus
    public let slot: UInt8
    /// `X` then `Y`, big-endian. Present only when `status` is OK.
    public let publicKey: Data?

    public init(_ reply: SecureElementSlotReply) {
        status = reply.status
        slot = reply.slot
        publicKey = reply.body
    }
}
