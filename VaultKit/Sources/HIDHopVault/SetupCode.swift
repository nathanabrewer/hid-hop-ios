import Foundation

// A site's one-time-code setup: the `otpauth://` link behind the QR code it
// shows when two-step sign-in is switched on. Keeping it in a login is what
// lets the phone make that site's codes.

public extension VaultItem {
    /// Puts a setup link in the item. A secret already there is not thrown
    /// away: if the new one turns out to be a mistake, the old one is the
    /// only way back into the account, so it is kept in a "Replaced" section.
    mutating func setOneTimeCode(_ link: String, now: Date = Date()) {
        let new = link.trimmingCharacters(in: .whitespacesAndNewlines)
        if !totp.isEmpty, totp != new {
            let day = ISO8601DateFormatter.string(from: now, timeZone: .current, formatOptions: [.withFullDate])
            let kept = ItemField(title: "one-time-code secret replaced \(day)", value: totp, kind: .concealed)
            if let i = sections.firstIndex(where: { $0.title == "Replaced" }) {
                sections[i].fields.append(kept)
                sections[i].fields = Array(sections[i].fields.suffix(3))
            } else {
                sections.append(ItemSection(title: "Replaced", fields: [kept]))
            }
        }
        totp = new
    }
}

public enum SetupCodeMatcher {
    /// The logins a setup code most likely belongs to, best first: the site
    /// named in the code and the same account, then the site, then the account.
    public static func suggestions(for code: TOTP, in items: [VaultItem], limit: Int = 8) -> [VaultItem] {
        let issuer = code.issuer.lowercased().trimmingCharacters(in: .whitespaces)
        let account = code.account.lowercased().trimmingCharacters(in: .whitespaces)
        var scored: [(VaultItem, Int)] = []
        for item in items where !item.archived {
            let title = item.title.lowercased()
            let hosts = item.siteAddresses.map(\.host)
            var score = 0
            if issuer.count >= 2 {
                let squeezed = issuer.replacingOccurrences(of: " ", with: "")
                if title == issuer { score += 6 }
                else if title.contains(issuer) || (title.count >= 3 && issuer.contains(title)) { score += 4 }
                else if hosts.contains(where: { $0.contains(squeezed) }) { score += 4 }
            }
            if !account.isEmpty, item.username.lowercased() == account { score += score > 0 ? 3 : 1 }
            if score > 0 { scored.append((item, score)) }
        }
        return scored.sorted { a, b in
            a.1 != b.1 ? a.1 > b.1 : a.0.title.localizedCaseInsensitiveCompare(b.0.title) == .orderedAscending
        }.prefix(limit).map(\.0)
    }
}
