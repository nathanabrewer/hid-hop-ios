import XCTest
@testable import HIDHopVault

final class VaultMigrationTests: XCTestCase {
    /// A real vault with items and an attached file, as the app would have made it.
    func makeVault(at dir: URL) throws -> (key: SoftwareRecipientKey, titles: [String]) {
        let key = SoftwareRecipientKey()
        let store = VaultStore(directory: dir)
        try store.create(deviceKey: key, deviceID: "phone", deviceName: "Phone")
        var passport = VaultItem(title: "Passport")
        passport.attachments = [try store.storeAttachment(name: "scan.pdf", data: Data((0..<9000).map { UInt8($0 % 251) }))]
        try store.save([VaultItem(title: "GitHub", urls: [ItemURL(url: "https://github.com")], username: "octo", password: "pw"), passport])
        try Data("index".utf8).write(to: dir.appendingPathComponent("match-index.json"))
        return (key, ["GitHub", "Passport"])
    }

    func testAVaultIsMovedWholeAndStillOpens() throws {
        let root = temporaryDirectory()
        let old = root.appendingPathComponent("app/Vault"), new = root.appendingPathComponent("group/Vault")
        let made = try makeVault(at: old)
        XCTAssertEqual(VaultMigration.move(from: old, to: new), .moved)
        XCTAssertFalse(FileManager.default.fileExists(atPath: old.path))
        let store = VaultStore(directory: new)
        try store.unlock(with: made.key, deviceID: "phone")
        XCTAssertEqual(store.items.map(\.title), made.titles)
        let file = try XCTUnwrap(store.items.last?.attachments.first)
        XCTAssertEqual(try store.attachmentData(file).count, 9000)
        XCTAssertTrue(FileManager.default.fileExists(atPath: new.appendingPathComponent("match-index.json").path))
        // Nothing left over beside it.
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: new.deletingLastPathComponent().path), ["Vault"])
        // Asked again, there is nothing to do.
        XCTAssertEqual(VaultMigration.move(from: old, to: new), .alreadyThere)
    }

    func testNothingIsTouchedWhenThereIsNothingToMoveOrAVaultIsAlreadyThere() throws {
        let root = temporaryDirectory()
        let old = root.appendingPathComponent("app/Vault"), new = root.appendingPathComponent("group/Vault")
        XCTAssertEqual(VaultMigration.move(from: old, to: new), .nothingToMove)
        XCTAssertFalse(FileManager.default.fileExists(atPath: new.path))
        // A vault at both places: the one already in place wins and the other is left alone.
        let first = try makeVault(at: new)
        _ = try makeVault(at: old)
        XCTAssertEqual(VaultMigration.move(from: old, to: new), .alreadyThere)
        XCTAssertTrue(FileManager.default.fileExists(atPath: old.appendingPathComponent("header.json").path))
        let store = VaultStore(directory: new)
        try store.unlock(with: first.key, deviceID: "phone")
    }

    func testAFailedMoveLeavesTheOriginalWholeAndNothingAtTheDestination() throws {
        let root = temporaryDirectory()
        let old = root.appendingPathComponent("app/Vault")
        let made = try makeVault(at: old)
        // The destination's parent cannot be made: a file is where the folder should be.
        try Data().write(to: root.appendingPathComponent("blocked"))
        let new = root.appendingPathComponent("blocked/Vault")
        guard case .failed = VaultMigration.move(from: old, to: new) else { return XCTFail("expected a failure") }
        let store = VaultStore(directory: old)
        try store.unlock(with: made.key, deviceID: "phone")
        XCTAssertEqual(store.items.map(\.title), made.titles)
    }

    func testSomethingElseInTheWayIsSetAsideNotDeleted() throws {
        let root = temporaryDirectory()
        let old = root.appendingPathComponent("app/Vault"), new = root.appendingPathComponent("group/Vault")
        _ = try makeVault(at: old)
        try FileManager.default.createDirectory(at: new, withIntermediateDirectories: true)
        try Data("keep me".utf8).write(to: new.appendingPathComponent("stray.txt"))
        XCTAssertEqual(VaultMigration.move(from: old, to: new), .moved)
        let beside = try FileManager.default.contentsOfDirectory(atPath: new.deletingLastPathComponent().path)
        let aside = try XCTUnwrap(beside.first { $0.hasPrefix("Vault.aside-") })
        XCTAssertEqual(try String(contentsOf: new.deletingLastPathComponent().appendingPathComponent(aside).appendingPathComponent("stray.txt")), "keep me")
    }

    func testACopyThatDiffersIsNoticed() throws {
        let root = temporaryDirectory()
        let a = root.appendingPathComponent("a"), b = root.appendingPathComponent("b")
        _ = try makeVault(at: a)
        try FileManager.default.copyItem(at: a, to: b)
        XCTAssertTrue(VaultMigration.sameContents(a, b))
        var items = try Data(contentsOf: b.appendingPathComponent("items.json"))
        items[items.count / 2] ^= 1
        try items.write(to: b.appendingPathComponent("items.json"))
        XCTAssertFalse(VaultMigration.sameContents(a, b))
        try FileManager.default.removeItem(at: b.appendingPathComponent("match-index.json"))
        XCTAssertFalse(VaultMigration.sameContents(a, b))
    }

    func testTheExtensionOpensTheVaultWithTheKeyAlone() throws {
        let dir = temporaryDirectory()
        let made = try makeVault(at: dir)
        let store = VaultStore(directory: dir)
        try store.unlock(with: made.key)                       // no enrolment name needed
        XCTAssertEqual(store.items.count, 2)
        XCTAssertThrowsError(try VaultStore(directory: dir).unlock(with: SoftwareRecipientKey())) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
    }
}

final class AutoFillMatcherTests: XCTestCase {
    func login(_ title: String, _ url: String, password: String = "pw", totp: String = "") -> VaultItem {
        VaultItem(title: title, urls: [ItemURL(url: url)], username: "u", password: password, totp: totp)
    }

    func testLoginsForAWebPageOrAnApp() {
        var used = login("Used last", "https://github.com")
        used.lastUsedAt = Date()
        let items = [login("GitHub", "https://github.com/login"), used, login("Gist", "https://gist.github.com"),
                     login("Bank", "https://www.examplebank.co.uk"), login("Tenant", "https://mine.github.io"),
                     login("Router", "http://192.168.1.1"), login("No password", "https://github.com", password: ""),
                     VaultItem(title: "Archived", urls: [ItemURL(url: "https://github.com")], password: "p", archived: true)]
        func titles(_ services: String...) -> [String] { AutoFillMatcher.logins(in: items, for: services).map(\.title) }
        // A web page: iOS gives its address. Same host first (most recently used on top), then the rest of the site.
        XCTAssertEqual(titles("https://github.com/session?x=1"), ["Used last", "GitHub", "Gist"])
        // An app: iOS gives the domains the app is tied to.
        XCTAssertEqual(titles("examplebank.co.uk"), ["Bank"])
        XCTAssertEqual(titles("gist.github.com"), ["Gist", "Used last", "GitHub"])
        // Other people's sites on a shared host, look-alikes, and http are not offered.
        XCTAssertEqual(titles("https://someone-else.github.io"), [])
        XCTAssertEqual(titles("https://examplebank.co.uk.evil.com"), [])
        XCTAssertEqual(titles("http://github.com"), [])
        XCTAssertEqual(titles("http://192.168.1.1/admin"), ["Router"])
        XCTAssertEqual(titles(), [])
        XCTAssertEqual(titles("not a url at all ://"), [])
        XCTAssertEqual(AutoFillMatcher.label(for: ["https://www.examplebank.co.uk/login"]), "www.examplebank.co.uk")
    }

    func testCodesAreOfferedOnlyFromLoginsThatHaveOne() {
        let items = [login("With code", "https://github.com", totp: "JBSWY3DPEHPK3PXP"), login("Without", "https://github.com")]
        XCTAssertEqual(AutoFillMatcher.logins(in: items, for: ["https://github.com"], needing: .otp).map(\.title), ["With code"])
    }
}
