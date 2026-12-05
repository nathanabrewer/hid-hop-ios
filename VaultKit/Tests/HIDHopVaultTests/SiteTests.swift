import XCTest
@testable import HIDHopVault

final class PublicSuffixTests: XCTestCase {
    let psl = PublicSuffixList.shared

    func testListIsLoaded() { XCTAssertFalse(psl.isEmpty) }

    func testRegistrableDomain() {
        XCTAssertEqual(psl.registrableDomain(of: "www.example.com"), "example.com")
        XCTAssertEqual(psl.registrableDomain(of: "example.com"), "example.com")
        XCTAssertNil(psl.registrableDomain(of: "com"))
        XCTAssertEqual(psl.registrableDomain(of: "a.b.example.co.uk"), "example.co.uk")
        XCTAssertNil(psl.registrableDomain(of: "co.uk"))
        // Shared hosting: each customer name is its own site.
        XCTAssertEqual(psl.registrableDomain(of: "someone.github.io"), "someone.github.io")
        XCTAssertEqual(psl.registrableDomain(of: "x.someone.github.io"), "someone.github.io")
        XCTAssertNil(psl.registrableDomain(of: "github.io"))
        // Wildcard and exception rules (*.ck, !www.ck).
        XCTAssertEqual(psl.registrableDomain(of: "www.ck"), "www.ck")
        XCTAssertEqual(psl.registrableDomain(of: "a.www.ck"), "www.ck")
        XCTAssertEqual(psl.registrableDomain(of: "a.b.ck"), "a.b.ck")
        XCTAssertNil(psl.registrableDomain(of: "b.ck"))
        // A name the list has no rule for: the last label is the registry.
        XCTAssertEqual(psl.registrableDomain(of: "a.b.example"), "b.example")
        // Internationalised registry, as the browser reports it.
        XCTAssertEqual(Punycode.asciiHost("食狮.公司.cn"), "xn--85x722f.xn--55qx5d.cn")
        XCTAssertEqual(psl.registrableDomain(of: "www.xn--85x722f.xn--55qx5d.cn"), "xn--85x722f.xn--55qx5d.cn")
        XCTAssertNil(psl.registrableDomain(of: "xn--55qx5d.cn"))
    }

    func testRulesBelow() {
        XCTAssertTrue(psl.hasRulesBelow("amazonaws.com"))
        XCTAssertTrue(psl.hasRulesBelow("ck"))
        XCTAssertFalse(psl.hasRulesBelow("example.com"))
        XCTAssertFalse(psl.hasRulesBelow("someone.github.io"))
    }

    func testPunycode() {
        XCTAssertEqual(Punycode.asciiHost("Bücher.DE"), "xn--bcher-kva.de")
        XCTAssertEqual(Punycode.asciiHost("example.com"), "example.com")
        XCTAssertEqual(Punycode.encode("münchen"), "mnchen-3ya")
    }
}

final class SiteAddressTests: XCTestCase {
    func testParsing() {
        XCTAssertEqual(SiteAddress("https://GitHub.com/login?x=1#y"), SiteAddress(scheme: "https", host: "github.com"))
        XCTAssertEqual(SiteAddress("github.com"), SiteAddress(scheme: "https", host: "github.com"))
        XCTAssertEqual(SiteAddress(" http://example.com:8080/a "), SiteAddress(scheme: "http", host: "example.com", port: 8080))
        XCTAssertNil(SiteAddress("https://example.com:443/")?.port)          // the scheme's own port is no port
        XCTAssertNil(SiteAddress("http://example.com:80/")?.port)
        XCTAssertEqual(SiteAddress("https://example.com:80/")?.port, 80)
        XCTAssertEqual(SiteAddress("https://example.com./")?.host, "example.com")
        XCTAssertEqual(SiteAddress("https://bücher.de/")?.host, "xn--bcher-kva.de")
        XCTAssertEqual(SiteAddress("http://[::1]:3000/")?.host, "::1")
        XCTAssertNil(SiteAddress(""))
        XCTAssertNil(SiteAddress("ftp://example.com"))
        XCTAssertNil(SiteAddress("file:///etc/passwd"))
        XCTAssertNil(SiteAddress("javascript:alert(1)"))
    }

    func testBrowserCandidates() {
        XCTAssertEqual(SiteAddress("https://github.com")?.browserCandidates, ["github.com"])
        XCTAssertEqual(SiteAddress("https://gist.github.com")?.browserCandidates, ["gist.github.com", "github.com"])
        XCTAssertEqual(SiteAddress("https://a.b.c.d.example.co.uk")?.browserCandidates,
                       ["a.b.c.d.example.co.uk", "d.example.co.uk", "example.co.uk", "co.uk"])
        XCTAssertEqual(SiteAddress("http://192.168.1.10")?.browserCandidates, ["192.168.1.10"])
        XCTAssertEqual(SiteAddress("http://localhost:3000")?.browserCandidates, ["localhost:3000"])
        XCTAssertEqual(SiteAddress("http://[::1]:3000")?.browserCandidates, ["::1:3000"])
        // With a port, the plain host is reported too, as a site-level name.
        XCTAssertEqual(SiteAddress("https://example.com:8443")?.browserCandidates, ["example.com:8443", "example.com"])
        XCTAssertEqual(SiteAddress("https://a.b.example.com:8443")?.browserCandidates,
                       ["a.b.example.com:8443", "a.b.example.com", "b.example.com", "example.com"])
        XCTAssertEqual(SiteAddress("https://a.b.c.d.example.com:8443")?.browserCandidates.count, 4)
    }

    func testSharedSiteName() {
        XCTAssertEqual(SiteAddress("https://www.example.co.uk")?.sharedSiteName, "example.co.uk")
        XCTAssertEqual(SiteAddress("https://someone.github.io")?.sharedSiteName, "someone.github.io")
        XCTAssertNil(SiteAddress("https://foo.amazonaws.com")?.sharedSiteName)   // rules below: exact host only
        XCTAssertNil(SiteAddress("http://10.0.0.1")?.sharedSiteName)
        XCTAssertNil(SiteAddress("http://localhost")?.sharedSiteName)
        XCTAssertNil(SiteAddress("https://github.io")?.sharedSiteName)
    }

    func testSearch() {
        var github = VaultItem(title: "GitHub", urls: [ItemURL(url: "https://github.com")], username: "octo")
        github.lastUsedAt = Date()
        let items = [
            VaultItem(title: "Bank of Git", username: "n"), github,
            VaultItem(title: "Email", urls: [ItemURL(url: "https://mail.example.com")], username: "hub@example.com"),
            VaultItem(title: "Zed", archived: true),
            VaultItem(title: "Acme", favorite: true),
        ]
        XCTAssertEqual(VaultSearch.search(items, query: "git").map(\.title), ["GitHub", "Bank of Git"])
        XCTAssertEqual(VaultSearch.search(items, query: "hub").map(\.title), ["GitHub", "Email"])
        XCTAssertEqual(VaultSearch.search(items, query: "git bank").map(\.title), ["Bank of Git"])
        XCTAssertEqual(VaultSearch.search(items, query: "").map(\.title), ["Acme", "GitHub", "Bank of Git", "Email"])
        XCTAssertEqual(VaultSearch.search(items, query: "zed").count, 0)
        XCTAssertEqual(VaultSearch.search(items, query: "zed", includeArchived: true).count, 1)
    }
}
