import Foundation

/// The part of a web address that decides which logins belong to it: the
/// scheme, the host, and the port when it is not the scheme's own. Paths,
/// queries and fragments are ignored.
public struct SiteAddress: Hashable, Sendable {
    public let scheme: String      // "https" or "http"
    public let host: String        // lowercase ASCII, no brackets, no trailing dot
    public let port: Int?          // nil for 443 on https and 80 on http

    /// Reads what a person saves as a website: a full URL or a bare host.
    /// Anything that is not an http(s) address is nil.
    public init?(_ text: String) {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if !s.contains("://") { s = "https://" + s }
        guard let c = URLComponents(string: s), let scheme = c.scheme?.lowercased(),
              scheme == "https" || scheme == "http", var host = c.host, !host.isEmpty else { return nil }
        host = host.removingPercentEncoding ?? host
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        while host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty, let ascii = Punycode.asciiHost(host) else { return nil }
        self.scheme = scheme
        self.host = ascii
        self.port = c.port.flatMap { $0 == (scheme == "https" ? 443 : 80) ? nil : $0 }
    }

    public init(scheme: String, host: String, port: Int? = nil) {
        self.scheme = scheme
        self.host = host
        self.port = port
    }

    /// The host as a browser reports the page's own address: with the port
    /// when it is not the default. A different port is a different program
    /// on the same machine, so it is never an exact match for the plain host.
    public var hostWithPort: String { port.map { "\(host):\($0)" } ?? host }

    /// An IP address or a single-label name such as `localhost`: there is no
    /// "site" above it, only the exact host.
    public var isBareHost: Bool {
        if host.contains(":") { return true }                              // IPv6
        let labels = host.split(separator: ".")
        if labels.count < 2 { return true }
        return labels.count == 4 && labels.allSatisfy { UInt8($0) != nil }  // IPv4
    }

    public var registrableDomain: String? {
        isBareHost ? nil : PublicSuffixList.shared.registrableDomain(of: host)
    }

    /// The names a browser reports for this address, four at most: its own
    /// host (with the port) first, then the host cut to its last four, three
    /// and two labels. With a port, the plain host is one of those cuts. The
    /// browser side does not know which of them is the site; the phone does.
    public var browserCandidates: [String] {
        var out = [hostWithPort]
        if isBareHost { return out }
        let labels = host.split(separator: ".")
        for k in [4, 3, 2] where k < labels.count || (k == labels.count && port != nil) {
            out.append(labels[(labels.count - k)...].joined(separator: "."))
        }
        return Array(out.prefix(4))
    }

    /// The name under which a login for this address may be offered on other
    /// hosts of the same site, or nil when only the exact host may match:
    /// bare hosts, sites the suffix list has rules below, and names too long
    /// for the browser to report.
    public var sharedSiteName: String? {
        guard let domain = registrableDomain, !PublicSuffixList.shared.hasRulesBelow(domain),
              domain.split(separator: ".").count <= 4 else { return nil }
        return domain
    }

    public func named(_ name: String) -> String { scheme + "://" + name }
}

public extension VaultItem {
    /// Every distinct site address saved on the item.
    var siteAddresses: [SiteAddress] {
        var seen = Set<SiteAddress>()
        return urls.compactMap { SiteAddress($0.url) }.filter { seen.insert($0).inserted }
    }

    /// The value typed for a browser field kind, or nil when the item has none.
    func hasFillValue(_ field: FillField) -> Bool {
        switch field {
        case .username: return !username.isEmpty
        case .password: return !password.isEmpty
        case .otp: return TOTP(totp) != nil
        }
    }
}

/// Finding items by what the user types.
public enum VaultSearch {
    /// Items matching every word of `query`, best first. An empty query
    /// returns everything, favourites and recently used first.
    public static func search(_ items: [VaultItem], query: String, includeArchived: Bool = false) -> [VaultItem] {
        let words = query.lowercased().split(whereSeparator: \.isWhitespace).map(String.init)
        let pool = items.filter { includeArchived || !$0.archived }
        if words.isEmpty {
            return pool.sorted { a, b in
                if a.favorite != b.favorite { return a.favorite }
                let au = a.lastUsedAt ?? .distantPast, bu = b.lastUsedAt ?? .distantPast
                if au != bu { return au > bu }
                return a.title.localizedCaseInsensitiveCompare(b.title) == .orderedAscending
            }
        }
        var scored: [(VaultItem, Int)] = []
        for item in pool {
            let title = item.title.lowercased()
            let rest = ([item.username, item.subtitle, item.vault] + item.urls.map(\.url) + item.tags)
                .joined(separator: "\n").lowercased()
            var score = 0
            var all = true
            for w in words {
                if title.hasPrefix(w) { score += 100 }
                else if title.split(whereSeparator: { !$0.isLetter && !$0.isNumber }).contains(where: { $0.hasPrefix(w) }) { score += 60 }
                else if title.contains(w) { score += 40 }
                else if rest.contains(w) { score += 10 }
                else { all = false; break }
            }
            guard all else { continue }
            if item.favorite { score += 5 }
            if item.lastUsedAt != nil { score += 3 }
            scored.append((item, score))
        }
        return scored.sorted { a, b in
            if a.1 != b.1 { return a.1 > b.1 }
            return a.0.title.localizedCaseInsensitiveCompare(b.0.title) == .orderedAscending
        }.map(\.0)
    }
}
