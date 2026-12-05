import Foundation

/// What the dongle can type today: it maps characters to keys with a fixed
/// US-layout table and silently skips anything outside it. A password with a
/// skipped character would be typed wrong with no sign of it, so text is
/// checked here first and refused whole if any character cannot be typed.
public enum KeyboardText {
    /// Characters per command. Small, so a fill can stop between chunks when
    /// the browser reports that focus has moved.
    public static let chunkSize = 16

    /// The first character the dongle cannot type, or nil when all can be.
    public static func firstUntypeable(in text: String) -> Character? {
        for ch in text {
            guard ch.unicodeScalars.count == 1, let scalar = ch.unicodeScalars.first,
                  scalar.value >= 0x20, scalar.value <= 0x7e else { return ch }
        }
        return nil
    }

    public static func chunks(_ text: String, size: Int = chunkSize) -> [String] {
        var out: [String] = []
        var current = ""
        for ch in text {
            current.append(ch)
            if current.count == size { out.append(current); current = "" }
        }
        if !current.isEmpty { out.append(current) }
        return out
    }
}

public struct PasswordGenerator: Equatable, Sendable {
    public var length: Int
    public var digits: Bool
    public var symbols: Bool

    /// Letters and digits by default: about 119 bits at 20 characters, and
    /// every character types the same on any Latin keyboard layout.
    public init(length: Int = 20, digits: Bool = true, symbols: Bool = false) {
        self.length = length; self.digits = digits; self.symbols = symbols
    }

    public func generate() -> String {
        let letters = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
        let digitSet = Array("0123456789")
        let symbolSet = Array("!@#$%^&*-_=+?")
        var pool = letters
        if digits { pool += digitSet }
        if symbols { pool += symbolSet }
        var generator = SystemRandomNumberGenerator()
        let n = max(4, length)
        while true {
            let chars = (0..<n).map { _ in pool.randomElement(using: &generator)! }
            // Keep only results that hold every requested class, so a site's
            // "must contain a digit" rule is met without biasing positions.
            if digits, !chars.contains(where: { digitSet.contains($0) }) { continue }
            if symbols, !chars.contains(where: { symbolSet.contains($0) }) { continue }
            return String(chars)
        }
    }
}
