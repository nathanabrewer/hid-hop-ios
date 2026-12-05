import Foundation

// The app side of the status light commands in the firmware repository's
// docs/STATUS-LIGHT.md. Everything here works on values and on the payload of
// a frame (the bytes after the two-byte `type`, `length` header) and has no
// Bluetooth or UI dependency, so it is tested with `swift test`.
//
// The settings are kept on the dongle, not in the app: what the app shows is
// always what the dongle last reported, never what was asked for.

/// How much light the dongle shows. Raw values are the firmware's.
public enum StatusLightMode: UInt8, CaseIterable, Equatable, Sendable, Identifiable {
    /// One steady, dim light per state; movement only when it needs you.
    case normal = 0
    /// The same patterns at half the level.
    case dim = 1
    /// Nothing while idle or connected; lights only for pairing, a wanted
    /// button press, or an error.
    case quiet = 2
    /// Nothing, ever.
    case dark = 3

    public var id: UInt8 { rawValue }
}

/// The two things a person can choose.
public struct StatusLightSettings: Equatable, Sendable {
    public var mode: StatusLightMode
    /// No blinking, breathing or alternating: every state is a steady light.
    public var reduceMotion: Bool

    public init(mode: StatusLightMode = .normal, reduceMotion: Bool = false) {
        self.mode = mode
        self.reduceMotion = reduceMotion
    }

    /// The firmware's `motion` byte: 0 on, 1 reduced.
    public var motionByte: UInt8 { reduceMotion ? 1 : 0 }

    /// The two payload bytes of a set request: mode, motion.
    public var requestBytes: [UInt8] { [mode.rawValue, motionByte] }

    /// True when the change must be confirmed first: going dark from any
    /// other mode takes away the light that says the dongle is waiting for a
    /// button press or is ready to pair, and a person should agree to that
    /// knowingly. Staying dark (changing only the motion setting) does not
    /// ask again.
    public func needsConfirmation(toChangeTo wanted: StatusLightSettings) -> Bool {
        wanted.mode == .dark && mode != .dark
    }
}

/// The status byte that opens the reply.
public enum StatusLightReplyStatus: Equatable, Sendable {
    case ok
    /// The dongle could not store the change. Nothing changed.
    case notSaved
    /// The dongle refused the request (length or value). Nothing changed.
    case badRequest
    /// A value this build does not know. Kept so a newer firmware's status is
    /// never mistaken for success.
    case unrecognized(UInt8)

    public init(rawValue: UInt8) {
        switch rawValue {
        case 0x00: self = .ok
        case 0x05: self = .notSaved
        case 0x06: self = .badRequest
        default: self = .unrecognized(rawValue)
        }
    }

    public var rawValue: UInt8 {
        switch self {
        case .ok: return 0x00
        case .notSaved: return 0x05
        case .badRequest: return 0x06
        case .unrecognized(let value): return value
        }
    }
}

/// `CMD_LIGHT_STATE` (0xF0): the answer to both the get and the set request.
public struct StatusLightReply: Equatable, Sendable {
    public static let payloadLength = 3

    public let status: StatusLightReplyStatus
    /// The settings in force on the dongle now, whatever the status: after a
    /// refused or unsaved change these are the old ones.
    public let settings: StatusLightSettings

    /// Exactly three bytes: status, mode, motion. A mode or motion value this
    /// build does not know makes the whole reply unusable: the app cannot
    /// show a setting it has no name for, and must not show a guess.
    public static func parse(_ payload: Data) -> StatusLightReply? {
        let b = [UInt8](payload)
        guard b.count == payloadLength, let mode = StatusLightMode(rawValue: b[1]), b[2] <= 1 else { return nil }
        return StatusLightReply(status: StatusLightReplyStatus(rawValue: b[0]),
                                settings: StatusLightSettings(mode: mode, reduceMotion: b[2] == 1))
    }
}

/// What a set request led to, for the screen.
public enum StatusLightChangeOutcome: Equatable, Sendable {
    /// The dongle now reports exactly what was asked for.
    case applied
    /// The dongle answered, and its settings are not the ones asked for.
    case notApplied(StatusLightReplyStatus)

    public init(wanted: StatusLightSettings, reply: StatusLightReply) {
        self = reply.status == .ok && reply.settings == wanted ? .applied : .notApplied(reply.status)
    }
}
