import Foundation

// What the screen says about an element, derived only from what the dongle
// reported. It lives here, away from the views, so tests can hold it to the
// rule the product follows: say what has been seen, and never describe
// protection that is not there. In particular, an element that holds no key
// protects nothing, and a passing challenge shows only that the dongle can
// sign with the key it handed over.

public extension Data {
    /// Lower-case hex, no separators.
    var secureElementHex: String { map { String(format: "%02x", $0) }.joined() }
}

public extension SecureElementInfo {
    var serialText: String { serial.map { String(format: "%02X", $0) }.joined(separator: " ") }

    var configurationFingerprint: String { configurationHash.secureElementHex }

    /// First and last four bytes; the full value is one tap away.
    var configurationFingerprintShort: String {
        let hex = configurationFingerprint
        guard hex.count > 16 else { return hex }
        return "\(hex.prefix(8))\u{2026}\(hex.suffix(8))"
    }

    var configurationLocked: Bool { flags.contains(.configurationLocked) }
    var dataZoneLocked: Bool { flags.contains(.dataZoneLocked) }

    /// One paragraph on what this element does and does not do today.
    var statusSummary: String {
        if let slot = challengeSlot {
            return "This element reports a key for challenges in slot \(slot). Send a challenge below to see whether "
                + "the dongle can sign with it. That is all a challenge shows: this app has no evidence yet about "
                + "where the dongle's other keys are kept."
        }
        if !configurationLocked {
            var text = "The secure element is present and answering, but it holds no keys yet. This dongle's keys are "
                + "still kept in the main chip's memory, the same as on a dongle without a secure element. Making a "
                + "key in the element requires locking its configuration first, and that is permanent."
            if !flags.contains(.matchesBlank608B) {
                text += " Some of its answers differ from what an unused ATECC608B gives, which is worth checking "
                    + "before anything is locked."
            }
            return text
        }
        return "This element's configuration is locked" + (dataZoneLocked ? ", and so is its data zone" : "")
            + ", but the dongle reports no key in it that this app can test. This app has no evidence that any of "
            + "the dongle's keys are kept in the element."
    }
}

public extension SecureElementChallenge.Outcome {
    /// True for outcomes that are an ordinary answer, not a fault.
    var isExpected: Bool {
        switch self {
        case .verified, .refused(.notProvisioned): return true
        default: return false
        }
    }

    var title: String {
        switch self {
        case .verified: return "Verified by this phone"
        case .notVerified: return "Signature did not verify"
        case .wrongSlot: return "The answer was for a different slot"
        case .refused(.notProvisioned): return "This element has no key yet"
        case .refused(.declined): return "A button press was needed"
        case .refused(.busy): return "The dongle is busy"
        case .refused(.noElement): return "The element did not answer"
        case .refused(.elementError): return "The dongle could not reach the element"
        case .refused(.badRequest): return "The dongle did not accept the request"
        case .refused(let status): return "The dongle gave an answer this app does not know (\(status.rawValue))"
        }
    }

    var detail: String {
        switch self {
        case .verified:
            return "The signature matches the public key this dongle gave for the slot, over this exact challenge. "
                + "This phone has no separate record of that key, so this shows the dongle can sign with it, not "
                + "which chip did the signing."
        case .notVerified:
            return "The signature that came back does not match the dongle's public key for this challenge. Do not "
                + "rely on this element until that is explained."
        case .wrongSlot:
            return "The dongle answered for a slot this phone did not ask about, so the answer was not checked."
        case .refused(.notProvisioned):
            return "Nothing went wrong. The dongle answered that the element holds no key to sign with. A key can "
                + "only be made after the element's configuration is locked, which is permanent."
        case .refused(.declined):
            return "The dongle waited for its button and no press came. Send the challenge again and press the "
                + "button when the dongle asks."
        case .refused(.busy):
            return "It is still answering an earlier request. Send the challenge again in a moment."
        case .refused(.noElement):
            return "The dongle says the secure element is missing or did not wake."
        case .refused(.elementError):
            return "The connection between the main chip and the element is not working, or an exchange with the "
                + "element failed."
        case .refused(.badRequest):
            return "It refused the slot or the length of what was sent."
        case .refused:
            return "The firmware may be newer than this app."
        }
    }
}
