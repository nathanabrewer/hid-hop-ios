import CryptoKit
import XCTest
@testable import HIDHopVault

func hex(_ s: String) -> Data {
    var out = Data()
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        out.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return out
}

final class ContextCodecTests: XCTestCase {
    // Computed by Tests/.../Fixtures/make_fixtures.py, independently of this
    // code. The extension's tests check the same bytes.
    let key = Data(0..<32)
    let vector = hex("026af82f90000004127003039c1f51a704836e1ebbba42d19d354feab089b799656dd73f17f7870cf3a0a1a2a3a4a5a6a7d04496bc770dbffd")
    let sites = ["https://login.example.co.uk", "https://example.co.uk", "https://co.uk"]
    let now = Date(timeIntervalSince1970: 1794650000.4)

    func message(counter: UInt32, at time: Date? = nil, kind: BrowserFieldKind = .password, key: Data? = nil) -> Data {
        ContextCodec.encode(timestamp: UInt32((time ?? now).timeIntervalSince1970), counter: counter, kind: kind,
                            sites: kind == .hello || kind == .none ? [] : sites, pairingKey: key ?? self.key)
    }

    func testMatchesTheIndependentVector() throws {
        let made = ContextCodec.encode(timestamp: 1794650000, counter: 1042, kind: .password,
                                       flags: [.hasUsernameField, .hasPasswordField], state: [.userDirected, .nativePassword],
                                       element: 0x9c1f, tab: 0x51a7, sites: sites, filler: Data(0xa0...0xa7), pairingKey: key)
        XCTAssertEqual(made, vector)
        XCTAssertEqual(ContextCodec.siteDigest(pairingKey: key, site: sites[1]), hex("5d7e900e1bc41c04c2cb113e1318cdf8"))
        let m = try XCTUnwrap(ContextCodec.decode(vector, pairingKey: key))
        XCTAssertEqual(m.timestamp, 1794650000)
        XCTAssertEqual(m.counter, 1042)
        XCTAssertEqual(m.kind, .password)
        XCTAssertEqual(m.flags, [.hasUsernameField, .hasPasswordField])
        XCTAssertEqual(m.state, [.userDirected, .nativePassword])
        XCTAssertEqual(m.element, 0x9c1f)
        XCTAssertEqual(m.tab, 0x51a7)
        XCTAssertEqual(m.fingerprints.count, 4)
        XCTAssertEqual(m.fingerprints[3], Data(0xa0...0xa7))
        XCTAssertEqual(ContextCodec.pairingText(key),
                       "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f630dcd29")
        // What the phone types back at pairing; the extension checks the same value.
        XCTAssertEqual(ContextCodec.pairingConfirmation(pairingKey: key), "ae3d93d1")
        XCTAssertNotEqual(ContextCodec.pairingConfirmation(pairingKey: Data(repeating: 1, count: 32)), "ae3d93d1")
    }

    func testAnyChangedBitOrOtherKeyIsRefused() {
        for i in 0..<vector.count {
            var changed = vector
            changed[i] ^= 0x01
            XCTAssertNil(ContextCodec.decode(changed, pairingKey: key), "byte \(i)")
        }
        XCTAssertNil(ContextCodec.decode(vector, pairingKey: Data(repeating: 1, count: 32)))
        XCTAssertNil(ContextCodec.decode(vector.dropLast(), pairingKey: key))
        XCTAssertNil(ContextCodec.decode(vector + Data([0]), pairingKey: key))
        XCTAssertNil(ContextCodec.decode(Data(), pairingKey: key))
    }

    func testAMessageFromAnOlderExtensionIsDroppedEvenWithAValidMAC() {
        // Version 1 had a tab token that did not change with the origin. The
        // phone's rules now rely on that, so version 1 is not accepted.
        var body = Data(vector.dropLast(8))
        body[0] = 1
        let mac = Data(HMAC<SHA256>.authenticationCode(for: body, using: ContextCodec.Keys(key).mac).prefix(8))
        XCTAssertNil(ContextCodec.decode(body + mac, pairingKey: key))
        body[0] = 2
        let mac2 = Data(HMAC<SHA256>.authenticationCode(for: body, using: ContextCodec.Keys(key).mac).prefix(8))
        XCTAssertNotNil(ContextCodec.decode(body + mac2, pairingKey: key))
    }

    func testEveryFocusMessageIsTheSameSizeAndNeverRepeats() {
        // The number of labels in the host does not show: always four slots.
        let short = ContextCodec.encode(timestamp: 100, counter: 1, kind: .password, sites: ["https://a.com"], pairingKey: key)
        let long = ContextCodec.encode(timestamp: 100, counter: 2, kind: .password, sites: sites + ["https://x"], pairingKey: key)
        XCTAssertEqual(short.count, 57)
        XCTAssertEqual(long.count, 57)
        // The same site gives different bytes each time.
        let a = ContextCodec.decode(message(counter: 1), pairingKey: key)!.fingerprints
        let b = ContextCodec.decode(message(counter: 2), pairingKey: key)!.fingerprints
        XCTAssertTrue(Set(a).isDisjoint(with: b))
        XCTAssertEqual(ContextCodec.encode(timestamp: 1, counter: 1, kind: .none, pairingKey: key).count, 25)
    }

    func testReplayedOlderAndLateMessagesAreDropped() {
        var pairings = [ContextPairing(name: "Other", key: Data(repeating: 7, count: 32), confirmed: true),
                        ContextPairing(name: "Mac", key: key, confirmed: true)]
        var offsets: [UUID: ClockOffset] = [:]
        let first = message(counter: 10)
        XCTAssertEqual(ContextCodec.accept(first, pairings: &pairings, offsets: &offsets, now: now)?.pairing.name, "Mac")
        XCTAssertEqual(pairings[1].lastCounter, 10)
        // The same line again, or an older one.
        XCTAssertNil(ContextCodec.accept(first, pairings: &pairings, offsets: &offsets, now: now))
        XCTAssertNil(ContextCodec.accept(message(counter: 9), pairings: &pairings, offsets: &offsets, now: now))
        // A genuine line held back and released ten seconds later.
        XCTAssertNil(ContextCodec.accept(message(counter: 11), pairings: &pairings, offsets: &offsets, now: now.addingTimeInterval(10)))
        XCTAssertEqual(pairings[1].lastCounter, 10)
        // A second later is normal.
        XCTAssertNotNil(ContextCodec.accept(message(counter: 11), pairings: &pairings, offsets: &offsets, now: now.addingTimeInterval(1)))
        // No pairing holds the key.
        var none = [ContextPairing(name: "Other", key: Data(repeating: 7, count: 32), confirmed: true)]
        XCTAssertNil(ContextCodec.accept(first, pairings: &none, offsets: &offsets, now: now))
    }

    func testAComputerClockThatIsOffStillWorksButNotWildly() {
        var pairings = [ContextPairing(name: "Mac", key: key, confirmed: true)]
        var offsets: [UUID: ClockOffset] = [:]
        // The computer runs a minute behind: accepted, and it stays usable.
        let slow = now.addingTimeInterval(-60)
        XCTAssertNotNil(ContextCodec.accept(message(counter: 1, at: slow), pairings: &pairings, offsets: &offsets, now: now))
        XCTAssertNotNil(ContextCodec.accept(message(counter: 2, at: slow.addingTimeInterval(5)), pairings: &pairings, offsets: &offsets,
                                            now: now.addingTimeInterval(5.2)))
        // A line from that computer delivered five seconds late.
        XCTAssertNil(ContextCodec.accept(message(counter: 3, at: slow.addingTimeInterval(6)), pairings: &pairings, offsets: &offsets,
                                         now: now.addingTimeInterval(11)))
        // Ten minutes off is refused outright.
        var fresh = [ContextPairing(name: "Mac", key: key, confirmed: true)]
        var none: [UUID: ClockOffset] = [:]
        XCTAssertNil(ContextCodec.accept(message(counter: 1, at: now.addingTimeInterval(-600)), pairings: &fresh, offsets: &none, now: now))
    }

    func testMessagesCountOnlyThroughTheDongleThatWasPaired() {
        let mine = UUID(), other = UUID()
        var pairings = [ContextPairing(name: "Mac", key: key, dongleID: mine, confirmed: true)]
        var offsets: [UUID: ClockOffset] = [:]
        XCTAssertNil(ContextCodec.accept(message(counter: 1), pairings: &pairings, offsets: &offsets, through: other, now: now))
        XCTAssertNil(ContextCodec.accept(message(counter: 1), pairings: &pairings, offsets: &offsets, through: nil, now: now))
        XCTAssertEqual(pairings[0].lastCounter, 0)
        XCTAssertNotNil(ContextCodec.accept(message(counter: 1), pairings: &pairings, offsets: &offsets, through: mine, now: now))
    }

    func testANewPairingCountsOnlyAfterItsHelloAndOnlyInTime() {
        var offsets: [UUID: ClockOffset] = [:]
        var pairings = [ContextPairing(name: "Mac", key: key, createdAt: now.addingTimeInterval(-3))]
        // A focus message under a key the browser has not answered for yet.
        XCTAssertNil(ContextCodec.accept(message(counter: 1), pairings: &pairings, offsets: &offsets, now: now))
        XCTAssertFalse(pairings[0].confirmed)
        XCTAssertNotNil(ContextCodec.accept(message(counter: 2, kind: .hello), pairings: &pairings, offsets: &offsets, now: now))
        XCTAssertTrue(pairings[0].confirmed)
        XCTAssertNotNil(ContextCodec.accept(message(counter: 3), pairings: &pairings, offsets: &offsets, now: now))
        // A hello that turns up long after the key was typed.
        var late = [ContextPairing(name: "Mac", key: key, createdAt: now.addingTimeInterval(-60))]
        XCTAssertNil(ContextCodec.accept(message(counter: 1, kind: .hello), pairings: &late, offsets: &offsets, now: now))
        XCTAssertFalse(late[0].confirmed)
    }

    func payload(_ line: String) -> String { String(line.dropFirst(19).dropLast(2)) }

    func testLinesFitTheDongleAndReassemble() {
        let lines = ContextCodec.lines(for: vector, tag: "k")
        XCTAssertEqual(lines.count, 2)
        for line in lines {
            XCTAssertLessThanOrEqual(line.utf8.count, 62)
            XCTAssertTrue(line.hasPrefix("{\"to\":\"phone\",\"c\":\""))
        }
        var r = ContextReassembler()
        XCTAssertNil(r.accept(payload(lines[0])))
        XCTAssertEqual(r.accept(payload(lines[1])), vector)
        // Out of order.
        var r2 = ContextReassembler()
        XCTAssertNil(r2.accept(payload(lines[1])))
        XCTAssertEqual(r2.accept(payload(lines[0])), vector)
        // A part that arrives too late to belong.
        var r4 = ContextReassembler()
        let t0 = Date()
        XCTAssertNil(r4.accept(payload(lines[0]), now: t0))
        XCTAssertNil(r4.accept(payload(lines[1]), now: t0.addingTimeInterval(5)))
        XCTAssertNil(r4.accept("", now: t0))
        XCTAssertNil(r4.accept("k99zzz", now: t0))
        XCTAssertEqual(ContextCodec.lines(for: message(counter: 1, kind: .none), tag: "a").count, 1)
    }

    func testStrayLinesDoNotKnockOutAMessageInProgress() {
        let real = ContextCodec.lines(for: vector, tag: "k").map(payload)
        let other = ContextCodec.lines(for: message(counter: 5), tag: "m").map(payload)
        var r = ContextReassembler()
        XCTAssertNil(r.accept(real[0]))
        XCTAssertNil(r.accept(other[0]))                    // another message starts
        for tag in "abcdef" { XCTAssertNil(r.accept("\(tag)02junkjunkjunk")) }   // junk from something else on the port
        XCTAssertEqual(r.accept(real[1]), vector)
        XCTAssertEqual(r.accept(other[1]), message(counter: 5).count == 57 ? ContextCodec.fromBase64URL(other.map { String($0.dropFirst(3)) }.joined()) : nil)
        // Junk with the same tag and a different part count is not mixed in.
        var r2 = ContextReassembler()
        XCTAssertNil(r2.accept(real[0]))
        XCTAssertNil(r2.accept("k03junk"))
        XCTAssertNil(r2.accept(real[1]))                     // the real message was displaced: dropped, never corrupted
    }

    func testPairingText() {
        let text = ContextCodec.pairingText(key)
        XCTAssertEqual(ContextCodec.parsePairingText(text), key)
        XCTAssertEqual(ContextCodec.parsePairingText(text.uppercased()), key)
        var wrong = Array(text)
        wrong[10] = wrong[10] == "0" ? "1" : "0"
        XCTAssertNil(ContextCodec.parsePairingText(String(wrong)))
        XCTAssertNil(ContextCodec.parsePairingText(String(text.dropLast())))
        XCTAssertNil(ContextCodec.parsePairingText(text.replacingOccurrences(of: "a", with: "q")))
    }
}

final class MatchIndexTests: XCTestCase {
    let pairing = ContextPairing(name: "Mac", key: Data(0..<32), confirmed: true)

    func login(_ title: String, _ urls: String...) -> VaultItem {
        VaultItem(title: title, urls: urls.map { ItemURL(url: $0) }, username: "u", password: "p")
    }

    /// What the extension would send with focus on `page`.
    func message(_ page: String, counter: UInt32 = 1, key: Data? = nil) -> ContextMessage {
        let a = SiteAddress(page)!
        let data = ContextCodec.encode(timestamp: 1000, counter: counter, kind: .password, element: 1,
                                       sites: a.browserCandidates.map { a.named($0) }, pairingKey: key ?? pairing.key)
        return ContextCodec.decode(data, pairingKey: key ?? pairing.key)!
    }

    func found(_ items: [VaultItem], on page: String) -> [ContextMatch] {
        MatchIndex(items: items, pairings: [pairing]).matches(message(page), pairing: pairing)
    }

    func titles(_ items: [VaultItem], on page: String) -> [String] {
        found(items, on: page).map { m in items.first { $0.id == m.itemID }!.title }
    }

    func testSameSiteMatchesAndExactHostComesFirst() {
        let items = [login("GitHub", "https://github.com/login"), login("Gist", "https://gist.github.com"), login("Other", "https://example.com")]
        XCTAssertEqual(titles(items, on: "https://github.com/session"), ["GitHub", "Gist"])
        XCTAssertEqual(titles(items, on: "https://gist.github.com"), ["Gist", "GitHub"])
        XCTAssertEqual(titles(items, on: "https://deep.sub.github.com"), ["GitHub", "Gist"])
        XCTAssertEqual(titles(items, on: "https://example.org"), [])
        XCTAssertEqual(found(items, on: "https://gist.github.com").map(\.exactHost), [true, false])
        XCTAssertEqual(found(items, on: "https://deep.sub.github.com").map(\.exactHost), [false, false])
    }

    func testLookAlikesAndOtherTenantsNeverMatch() {
        let items = [
            login("Mine", "https://someone.github.io"), login("Bank", "https://www.examplebank.co.uk"),
            login("Bucket", "https://mybucket.s3.amazonaws.com"), login("Console", "https://console.amazonaws.com"),
        ]
        XCTAssertEqual(titles(items, on: "https://evil.github.io"), [])
        XCTAssertEqual(titles(items, on: "https://github.io"), [])
        XCTAssertEqual(titles(items, on: "https://sub.someone.github.io"), ["Mine"])
        XCTAssertEqual(titles(items, on: "https://evil.co.uk"), [])
        XCTAssertEqual(titles(items, on: "https://examplebank.co.uk.evil.com"), [])
        XCTAssertEqual(titles(items, on: "https://www.examplebank.co.uk.evil.com"), [])
        XCTAssertEqual(titles(items, on: "https://login.examplebank.co.uk"), ["Bank"])
        XCTAssertEqual(titles(items, on: "https://evilexamplebank.co.uk"), [])
        // amazonaws.com has registry rules below it: only the exact host counts.
        XCTAssertEqual(titles(items, on: "https://evil.s3.amazonaws.com"), [])
        XCTAssertEqual(titles(items, on: "https://other.amazonaws.com"), [])
        XCTAssertEqual(titles(items, on: "https://console.amazonaws.com"), ["Console"])
        XCTAssertEqual(titles(items, on: "https://mybucket.s3.amazonaws.com"), ["Bucket"])
    }

    func testSchemePortsAndBareHosts() {
        let items = [login("Secure", "https://example.com"), login("Router", "http://192.168.1.1"), login("Dev", "http://localhost:3000"),
                     login("Admin", "https://example.com:8443")]
        XCTAssertEqual(titles(items, on: "http://example.com"), [])                 // never downgrade to http
        XCTAssertEqual(found(items, on: "https://example.com"), [ContextMatch(itemID: items[0].id, exactHost: true, secure: true, siteWide: true),
                                                                  ContextMatch(itemID: items[3].id, exactHost: false, secure: true, siteWide: true)])
        // Another port is another program: the same site, not the same host.
        XCTAssertEqual(found(items, on: "https://example.com:8443").map(\.exactHost), [true, false])
        XCTAssertEqual(titles(items, on: "https://example.com:8443"), ["Admin", "Secure"])
        XCTAssertEqual(found(items, on: "https://example.com:9000").map(\.exactHost), [false, false])
        XCTAssertEqual(found(items, on: "http://192.168.1.1/admin"), [ContextMatch(itemID: items[1].id, exactHost: true, secure: false)])
        XCTAssertEqual(titles(items, on: "http://192.168.1.2"), [])
        XCTAssertEqual(titles(items, on: "http://192.168.1.1:8080"), [])
        XCTAssertEqual(titles(items, on: "http://localhost:3000"), ["Dev"])
        XCTAssertEqual(titles(items, on: "http://localhost:8080"), [])
        XCTAssertEqual(titles(items, on: "http://localhost"), [])
        XCTAssertEqual(titles(items, on: "https://192.168.1.1"), [])
    }

    func testALoginForTheWholeSiteIsToldFromALoginForOneNamedHost() {
        let items = [login("Whole site", "https://www.example.co.uk/account"), login("Apex", "https://example.org"),
                     login("My tenant", "https://mytenant.zendesk.com"), login("One host", "https://billing.example.net")]
        func wide(_ page: String) -> [Bool] { found(items, on: page).map(\.siteWide) }
        XCTAssertEqual(wide("https://login.example.co.uk"), [true])
        XCTAssertEqual(wide("https://auth.example.org"), [true])
        // Another customer's host on the same service matches as the same
        // site, and is marked as not being a login for the whole site.
        XCTAssertEqual(titles(items, on: "https://someone-else.zendesk.com"), ["My tenant"])
        XCTAssertEqual(wide("https://someone-else.zendesk.com"), [false])
        XCTAssertEqual(wide("https://www.example.net"), [false])
        XCTAssertEqual(found(items, on: "https://mytenant.zendesk.com").map(\.exactHost), [true])
    }

    func testIndexHoldsNoAddressesAndIsPerPairing() throws {
        let items = [login("GitHub", "https://github.com"), VaultItem(title: "Note", urls: [ItemURL(url: "https://notes.example")]),
                     VaultItem(title: "Archived", urls: [ItemURL(url: "https://old.example")], password: "p", archived: true)]
        let index = MatchIndex(items: items, pairings: [pairing])
        XCTAssertEqual(index.entries[pairing.id]?.count, 1)          // nothing to type in a note; archived is left out
        let stored = String(decoding: try JSONEncoder().encode(index), as: UTF8.self)
        XCTAssertFalse(stored.contains("github"))
        // Another browser's key cannot use this browser's entries.
        let other = ContextPairing(name: "Other", key: Data(repeating: 3, count: 32), confirmed: true)
        XCTAssertEqual(index.matches(message("https://github.com"), pairing: other), [])
        let both = MatchIndex(items: items, pairings: [pairing, other])
        XCTAssertEqual(both.matches(message("https://github.com", key: other.key), pairing: other).count, 1)
    }

    func testThousandsOfItemsIsQuick() {
        let items = (0..<3000).map { login("Site \($0)", "https://www.site\($0).com") }
        let index = MatchIndex(items: items, pairings: [pairing])
        let m = message("https://login.site2999.com")
        let start = Date()
        XCTAssertEqual(index.matches(m, pairing: pairing).count, 1)
        XCTAssertLessThan(Date().timeIntervalSince(start), 0.25)
    }
}
