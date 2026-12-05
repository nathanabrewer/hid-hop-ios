import XCTest
@testable import HIDHopVault

final class SetupCodeTests: XCTestCase {
    let first = "otpauth://totp/GitHub:octo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
    let second = "otpauth://totp/GitHub:octo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub"

    func testAReplacedSecretIsKeptNotLost() {
        var item = VaultItem(title: "GitHub")
        item.setOneTimeCode(first)
        XCTAssertEqual(item.totp, first)
        XCTAssertTrue(item.sections.isEmpty)                       // nothing was replaced
        item.setOneTimeCode(first)
        XCTAssertTrue(item.sections.isEmpty)                       // the same one again changes nothing
        item.setOneTimeCode("  " + second + "\n", now: Date(timeIntervalSince1970: 1_800_000_000))
        XCTAssertEqual(item.totp, second)
        let kept = item.sections.first { $0.title == "Replaced" }?.fields
        XCTAssertEqual(kept?.map(\.value), [first])
        XCTAssertEqual(kept?.first?.kind, .concealed)
        XCTAssertTrue(kept?.first?.title.contains("2027-01-1") == true)
        // Only the last few are kept.
        for i in 0..<5 { item.setOneTimeCode(i % 2 == 0 ? first : second) }
        XCTAssertEqual(item.sections.filter { $0.title == "Replaced" }.count, 1)
        XCTAssertEqual(item.sections.first { $0.title == "Replaced" }?.fields.count, 3)
    }

    func testWhichLoginsASetupCodeIsOfferedFor() throws {
        let items = [
            VaultItem(title: "GitHub", urls: [ItemURL(url: "https://github.com")], username: "octo"),
            VaultItem(title: "GitHub (work)", urls: [ItemURL(url: "https://github.com")], username: "octo-work"),
            VaultItem(title: "Code hosting", urls: [ItemURL(url: "https://github.com/login")], username: "third"),
            VaultItem(title: "Bank", urls: [ItemURL(url: "https://bank.example")], username: "octo"),
            VaultItem(title: "Unrelated", username: "someone"),
            VaultItem(title: "GitHub old", username: "octo", archived: true),
        ]
        let code = try XCTUnwrap(TOTP(first))
        XCTAssertEqual(SetupCodeMatcher.suggestions(for: code, in: items).map(\.title), ["GitHub", "Code hosting", "GitHub (work)", "Bank"])
        // A code that names no site is matched on the account alone.
        let bare = try XCTUnwrap(TOTP("otpauth://totp/octo?secret=JBSWY3DPEHPK3PXP"))
        XCTAssertEqual(SetupCodeMatcher.suggestions(for: bare, in: items).map(\.title), ["Bank", "GitHub"])
        let spaced = try XCTUnwrap(TOTP("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=Git%20Hub"))
        XCTAssertEqual(SetupCodeMatcher.suggestions(for: spaced, in: items).count, 3)        // by address
        XCTAssertEqual(SetupCodeMatcher.suggestions(for: code, in: []).count, 0)
    }
}
