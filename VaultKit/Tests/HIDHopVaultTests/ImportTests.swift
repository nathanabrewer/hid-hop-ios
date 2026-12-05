import XCTest
@testable import HIDHopVault

final class ImportTests: XCTestCase {
    func fixture() throws -> Data {
        try Data(contentsOf: XCTUnwrap(Bundle.module.url(forResource: "sample", withExtension: "1pux")))
    }

    func testEverythingInTheExportIsKept() throws {
        let batch = try OnePasswordImporter.read1PUX(fixture())
        XCTAssertEqual(batch.items.count, 10)
        XCTAssertEqual(batch.vaultCounts.map(\.name), ["Family", "Personal"])
        XCTAssertEqual(batch.vaultCounts.map(\.count), [1, 9])
        XCTAssertTrue(batch.warnings.isEmpty, "\(batch.warnings)")
        func item(_ title: String) throws -> VaultItem { try XCTUnwrap(batch.items.first { $0.title == title }) }

        let github = try item("GitHub")
        XCTAssertEqual(github.category, .login)
        XCTAssertEqual(github.username, "octo-sam")
        XCTAssertEqual(github.password, "correct horse battery staple 9!")
        XCTAssertEqual(TOTP(github.totp)?.issuer, "GitHub")
        XCTAssertEqual(github.urls.map(\.url), ["https://github.com/login", "https://gist.github.com"])
        XCTAssertEqual(github.urls.map(\.label), ["website", "gist"])
        XCTAssertEqual(github.tags, ["dev", "work/code"])
        XCTAssertTrue(github.favorite)
        XCTAssertFalse(github.archived)
        XCTAssertEqual(github.notes, "Recovery codes are in the safe.\nSecond line.")
        XCTAssertEqual(github.passwordHistory.map(\.value), ["old-password-1", "old-password-2"])
        XCTAssertEqual(github.createdAt, Date(timeIntervalSince1970: 1700000000))
        XCTAssertEqual(github.source, ItemSource(importer: "1password", uuid: "login0001", account: "Example Family", vault: "Personal"))
        let fields = Dictionary(uniqueKeysWithValues: github.sections.flatMap(\.fields).map { ($0.title, $0) })
        XCTAssertEqual(fields["first pet"]?.value, "Biscuit")
        XCTAssertEqual(fields["first pet"]?.kind, .concealed)
        XCTAssertEqual(fields["recovery email"]?.value, "sam@example.org")
        XCTAssertEqual(fields["signed up"]?.value, "2010-01-01")
        XCTAssertEqual(fields["support line"]?.kind, .phone)
        XCTAssertEqual(fields["license file"]?.value, "license.key")
        XCTAssertEqual(fields["remember_me"]?.value, "on")        // the rest of the saved web form
        XCTAssertEqual(github.sections.map(\.title), ["", "Security questions", "Saved form details"])

        XCTAssertEqual(try item("Bücher Shop").password, "pässwört")
        XCTAssertEqual(try item("Garage door code").category, .password)
        XCTAssertEqual(try item("Garage door code").password, "4812")
        XCTAssertTrue(try item("Wi-Fi at the cabin").archived)
        XCTAssertEqual(try item("Wi-Fi at the cabin").category, .secureNote)

        let card = Dictionary(uniqueKeysWithValues: try item("Visa").sections.flatMap(\.fields).map { ($0.title, $0) })
        XCTAssertEqual(try item("Visa").category, .creditCard)
        XCTAssertEqual(card["number"]?.value, "4111111111111111")
        XCTAssertEqual(card["number"]?.kind, .creditCardNumber)
        XCTAssertEqual(card["expiry date"]?.value, "12/2029")
        XCTAssertEqual(card["verification number"]?.kind, .concealed)

        let address = try XCTUnwrap(try item("Sam Example").sections.first?.fields.first)
        XCTAssertEqual(address.value, "1 Main St\nSpringfield IL 12345\nUS")

        let ssh = Dictionary(uniqueKeysWithValues: try item("Deploy key").sections.flatMap(\.fields).map { ($0.title, $0) })
        XCTAssertTrue(ssh["private key"]?.value.contains("BEGIN PRIVATE KEY") == true)
        XCTAssertEqual(ssh["public key"]?.value, "ssh-ed25519 AAAAFAKE")
        XCTAssertEqual(try item("Deploy key").category, .sshKey)

        // A category and a value type newer than this build are kept, not dropped.
        let future = try item("Future category")
        XCTAssertEqual(future.category.rawValue, "1password-999")
        XCTAssertEqual(future.sections.first?.fields.first?.value, #"{"a":1}"#)

        XCTAssertEqual(try item("Streaming").vault, "Family")
        XCTAssertEqual(batch.attachments.map(\.name).sorted(), ["license.key", "passport.pdf"])
    }

    func testImportIntoTheVaultIsEncryptedAndRepeatable() throws {
        let dir = temporaryDirectory()
        let device = SoftwareRecipientKey()
        let store = VaultStore(directory: dir)
        try store.create(deviceKey: device, deviceID: "d", deviceName: "d")
        let first = try store.apply(OnePasswordImporter.read1PUX(fixture()))
        XCTAssertEqual(first.added, 10)
        XCTAssertEqual(first.updated, 0)
        XCTAssertEqual(first.attachments, 2)

        let passport = try XCTUnwrap(store.items.first { $0.title == "Passport scan" })
        XCTAssertEqual(passport.attachments.map(\.name), ["passport.pdf"])
        let pdf = try store.attachmentData(passport.attachments[0])
        XCTAssertEqual(pdf.count, passport.attachments[0].size)
        XCTAssertTrue(pdf.starts(with: Data("%PDF-1.4 fake passport scan".utf8)))
        let license = try XCTUnwrap(store.items.first { $0.title == "GitHub" }?.attachments.first)
        XCTAssertTrue(String(decoding: try store.attachmentData(license), as: UTF8.self).contains("FAKE LICENSE"))

        // Mark one as used, then import the same export again: nothing doubles,
        // identities and usage are kept, old attachment files are replaced.
        var github = try XCTUnwrap(store.items.first { $0.title == "GitHub" })
        github.lastUsedAt = Date(timeIntervalSince1970: 1_800_000_000)
        try store.save(github)
        let filesBefore = try FileManager.default.contentsOfDirectory(atPath: dir.appendingPathComponent("attachments").path).count
        let second = try store.apply(OnePasswordImporter.read1PUX(fixture()))
        XCTAssertEqual(second.added, 0)
        XCTAssertEqual(second.updated, 10)
        XCTAssertEqual(store.items.count, 10)
        let after = try XCTUnwrap(store.items.first { $0.title == "GitHub" })
        XCTAssertEqual(after.id, github.id)
        XCTAssertEqual(after.lastUsedAt, github.lastUsedAt)
        XCTAssertEqual(after.attachments.count, 1)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.appendingPathComponent("attachments").path).count, filesBefore)

        // And it all survives a lock and unlock.
        store.lock()
        try store.unlock(with: device, deviceID: "d")
        XCTAssertEqual(store.items.count, 10)
        XCTAssertEqual(store.items.first { $0.title == "GitHub" }?.password, "correct horse battery staple 9!")
        for file in try FileManager.default.subpathsOfDirectory(atPath: dir.path) {
            guard let data = try? Data(contentsOf: dir.appendingPathComponent(file)) else { continue }
            let text = String(decoding: data, as: UTF8.self)
            XCTAssertFalse(text.contains("battery staple"), file)
            XCTAssertFalse(text.contains("fake passport"), file)
            XCTAssertFalse(text.contains("FAKE LICENSE"), file)
        }
    }

    func testFilesThatAreNotExports() {
        XCTAssertThrowsError(try OnePasswordImporter.read1PUX(Data("hello".utf8)))
        XCTAssertThrowsError(try OnePasswordImporter.read1PUX(Data(count: 4096)))
        XCTAssertThrowsError(try ZipArchive(data: Data([0x50, 0x4b, 0x05, 0x06]))) { XCTAssertEqual($0 as? ZipArchive.ZipError, .notAZip) }
    }

    func testTruncatedZipIsRefusedNotCrashed() throws {
        let data = try fixture()
        for cut in [10, 100, data.count / 2, data.count - 30, data.count - 1] {
            XCTAssertThrowsError(try OnePasswordImporter.read1PUX(data.prefix(cut)), "cut at \(cut)")
        }
        // A flipped byte inside the compressed item data fails the checksum.
        let entry = try XCTUnwrap(ZipArchive(data: data).entry(named: "export.data"))
        var corrupt = data
        corrupt[entry.localHeaderOffset + 30 + "export.data".count + entry.compressedSize / 2] ^= 0xff
        XCTAssertThrowsError(try OnePasswordImporter.read1PUX(corrupt))
    }

    func testCSV() throws {
        let csv = "\u{FEFF}Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\r\n"
            + "GitHub,https://github.com,octo,\"p,a\"\"ss\",JBSWY3DPEHPK3PXP,true,false,\"dev;work\",\"line one\nline two\"\r\n"
            + ",https://example.com/login,me@example.com,pw2,,,,,\r\n"
            + ",,,,,,,,\r\n"
        let batch = try OnePasswordImporter.readCSV(csv, vault: "Imported")
        XCTAssertEqual(batch.items.count, 2)
        XCTAssertEqual(batch.items[0].password, "p,a\"ss")
        XCTAssertEqual(batch.items[0].notes, "line one\nline two")
        XCTAssertEqual(batch.items[0].tags, ["dev", "work"])
        XCTAssertTrue(batch.items[0].favorite)
        XCTAssertNotNil(TOTP(batch.items[0].totp))
        XCTAssertEqual(batch.items[1].title, "example.com")
        // Chrome's columns.
        let chrome = try OnePasswordImporter.readCSV("name,url,username,password,note\nSite,https://site.test,u,p,n\n", vault: "Chrome")
        XCTAssertEqual(chrome.items.first?.username, "u")
        XCTAssertEqual(chrome.items.first?.vault, "Chrome")
        XCTAssertThrowsError(try OnePasswordImporter.readCSV("a,b\n1,2\n", vault: "x"))
    }
}
