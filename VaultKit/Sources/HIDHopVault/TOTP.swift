import CryptoKit
import Foundation

/// Time-based one-time codes (RFC 6238). The seed stays on the phone, which
/// has a network-synced clock; the dongle only ever types the digits.
public struct TOTP: Equatable, Sendable {
    public enum Algorithm: String, Sendable { case sha1 = "SHA1", sha256 = "SHA256", sha512 = "SHA512" }

    public var secret: Data
    public var algorithm: Algorithm
    public var digits: Int
    public var period: Int
    public var issuer: String
    public var account: String

    public init(secret: Data, algorithm: Algorithm = .sha1, digits: Int = 6, period: Int = 30, issuer: String = "",
                account: String = "") {
        self.secret = secret; self.algorithm = algorithm; self.digits = digits; self.period = period
        self.issuer = issuer; self.account = account
    }

    /// Reads an `otpauth://totp/...` URI or a bare base32 secret.
    public init?(_ text: String) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.lowercased().hasPrefix("otpauth://") {
            guard let c = URLComponents(string: trimmed), c.host?.lowercased() == "totp" else { return nil }
            var q: [String: String] = [:]
            for item in c.queryItems ?? [] { q[item.name.lowercased()] = item.value ?? "" }
            // An algorithm this code does not know is refused, not guessed:
            // codes made with the wrong one are simply wrong.
            guard let secret = Base32.decode(q["secret"] ?? ""), !secret.isEmpty,
                  let algorithm = Algorithm(rawValue: (q["algorithm"] ?? "SHA1").uppercased()) else { return nil }
            let label = String(c.path.dropFirst())
            let parts = label.split(separator: ":", maxSplits: 1).map(String.init)
            self.init(secret: secret,
                      algorithm: algorithm,
                      digits: Int(q["digits"] ?? "") ?? 6, period: Int(q["period"] ?? "") ?? 30,
                      issuer: q["issuer"] ?? (parts.count == 2 ? parts[0] : ""),
                      account: (parts.last ?? "").trimmingCharacters(in: .whitespaces))
            guard (6...10).contains(digits), period > 0 else { return nil }
        } else {
            guard let secret = Base32.decode(trimmed), secret.count >= 10 else { return nil }
            self.init(secret: secret)
        }
    }

    /// Whether `text` is a one-time-code setup link, which is what a setup QR
    /// code holds. A QR code that merely happens to read as base32 is not one.
    public static func isSetupLink(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("otpauth://totp/") && TOTP(text) != nil
    }

    public func code(at date: Date = Date()) -> String {
        let counter = UInt64(max(0, date.timeIntervalSince1970)) / UInt64(period)
        let message = counter.bigEndianBytes
        let key = SymmetricKey(data: secret)
        let mac: [UInt8]
        switch algorithm {
        case .sha1: mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        case .sha256: mac = Array(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case .sha512: mac = Array(HMAC<SHA512>.authenticationCode(for: message, using: key))
        }
        let offset = Int(mac[mac.count - 1] & 0x0f)
        let value = (UInt32(mac[offset] & 0x7f) << 24) | (UInt32(mac[offset + 1]) << 16)
            | (UInt32(mac[offset + 2]) << 8) | UInt32(mac[offset + 3])
        var modulus: UInt64 = 1
        for _ in 0..<digits { modulus *= 10 }
        let text = String(UInt64(value) % modulus)
        return String(repeating: "0", count: max(0, digits - text.count)) + text
    }

    /// Seconds until the current code stops being valid.
    public func secondsRemaining(at date: Date = Date()) -> Int {
        period - Int(max(0, date.timeIntervalSince1970)) % period
    }
}

public enum Base32 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    /// RFC 4648 base32, ignoring case, spaces, dashes and padding.
    public static func decode(_ text: String) -> Data? {
        var bits = 0, value = 0
        var out = [UInt8]()
        for ch in text.uppercased() where ch != "=" && ch != " " && ch != "-" {
            guard let v = alphabet.firstIndex(of: ch) else { return nil }
            value = value << 5 | v
            bits += 5
            if bits >= 8 {
                out.append(UInt8(value >> (bits - 8) & 0xff))
                bits -= 8
            }
        }
        return Data(out)
    }
}
