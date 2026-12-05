import CryptoKit
import XCTest
@testable import HIDHopVault

func temporaryDirectory() -> URL {
    FileManager.default.temporaryDirectory.appendingPathComponent("hidhop-vault-tests-" + UUID().uuidString)
}

final class CryptoTests: XCTestCase {
    func testBlobRoundTripAndBinding() throws {
        let key = SymmetricKey(size: .bits256)
        let aad = Blob.associatedData(vaultID: Data(count: 16), type: "item", name: "A", epoch: 0, schema: 0)
        let blob = try Blob.seal(Data("secret".utf8), key: key, epoch: 7, aad: aad)
        XCTAssertEqual(try Blob.open(blob, key: key, aad: aad), Data("secret".utf8))
        XCTAssertEqual(Blob.epoch(of: blob), 7)

        // Moved to another record, another vault, or changed: refused.
        let other = Blob.associatedData(vaultID: Data(count: 16), type: "item", name: "B", epoch: 0, schema: 0)
        XCTAssertThrowsError(try Blob.open(blob, key: key, aad: other))
        var tampered = blob
        tampered[tampered.count - 1] ^= 1
        XCTAssertThrowsError(try Blob.open(tampered, key: key, aad: aad))
        XCTAssertThrowsError(try Blob.open(blob, key: SymmetricKey(size: .bits256), aad: aad))
    }

    func testPaddingHidesLength() throws {
        XCTAssertEqual(Padding.pad(Data(count: 10)).count, 1024)
        XCTAssertEqual(Padding.pad(Data(count: 900)).count, 1024)
        XCTAssertEqual(Padding.pad(Data(count: 1021)).count, 1280)
        let data = Data((0..<3000).map { UInt8($0 % 251) })
        XCTAssertEqual(try Padding.unpad(Padding.pad(data)), data)
    }

    func testRecoveryCodeTextRoundTripAndChecksum() throws {
        let secret = Data((0..<16).map { UInt8($0 * 17) })
        let text = RecoveryCode.format(secret)
        XCTAssertTrue(text.hasPrefix("HH1-"))
        XCTAssertEqual(text.filter { $0 != "-" }.count, 31)
        XCTAssertEqual(RecoveryCode.parse(text), secret)
        XCTAssertEqual(RecoveryCode.parse(text.lowercased().replacingOccurrences(of: "-", with: " ")), secret)
        // One wrong character is caught by the checksum.
        var chars = Array(text)
        let i = chars.count - 6
        chars[i] = chars[i] == "A" ? "B" : "A"
        XCTAssertNil(RecoveryCode.parse(String(chars)))
        XCTAssertNil(RecoveryCode.parse("HH1-0000"))
        for _ in 0..<50 {
            let s = RecoveryCode.generate()
            XCTAssertEqual(RecoveryCode.parse(RecoveryCode.format(s)), s)
        }
    }

    func testWrapOpensOnlyForItsRecipient() throws {
        let keys = VaultKeys(vaultID: Data(repeating: 9, count: 16), epoch: 0, root: SymmetricKey(size: .bits256))
        let device = SoftwareRecipientKey(), stranger = SoftwareRecipientKey()
        let wrap = try Wrap.wrap(keys, to: device.publicKey, kind: KeyWrap.device, memberID: "phone", name: "Phone")
        let opened = try Wrap.unwrap(wrap, with: device, vaultID: keys.vaultID)
        XCTAssertEqual(opened.commitment, keys.commitment)
        XCTAssertThrowsError(try Wrap.unwrap(wrap, with: stranger, vaultID: keys.vaultID))
        XCTAssertThrowsError(try Wrap.unwrap(wrap, with: device, vaultID: Data(repeating: 8, count: 16)))
    }
}

final class StoreTests: XCTestCase {
    func testCreateSaveLockUnlock() throws {
        let dir = temporaryDirectory()
        let device = SoftwareRecipientKey()
        let store = VaultStore(directory: dir)
        XCTAssertFalse(store.exists)
        let code = try store.create(deviceKey: device, deviceID: "phone", deviceName: "Test phone")
        let item = VaultItem(title: "GitHub", urls: [ItemURL(url: "https://github.com")], username: "octo",
                             password: "hunter2-UNIQUE-MARKER", totp: "JBSWY3DPEHPK3PXP", notes: "note-UNIQUE-MARKER")
        try store.save(item)
        store.lock()
        XCTAssertTrue(store.items.isEmpty)
        XCTAssertThrowsError(try store.save(item)) { XCTAssertEqual($0 as? VaultError, .locked) }

        // Nothing readable on disk.
        for file in try FileManager.default.subpathsOfDirectory(atPath: dir.path) {
            let url = dir.appendingPathComponent(file)
            guard let data = try? Data(contentsOf: url) else { continue }
            let text = String(decoding: data, as: UTF8.self)
            XCTAssertFalse(text.contains("UNIQUE-MARKER"), file)
            XCTAssertFalse(text.contains("github"), file)
            XCTAssertFalse(text.contains("octo"), file)
        }

        let reopened = VaultStore(directory: dir)
        XCTAssertTrue(reopened.exists)
        XCTAssertThrowsError(try reopened.unlock(with: SoftwareRecipientKey(), deviceID: "phone")) {
            XCTAssertEqual($0 as? VaultError, .wrongKey)
        }
        try reopened.unlock(with: device, deviceID: "phone")
        XCTAssertEqual(reopened.items, [item])

        // The recovery code opens it too, and can enrol a new device key:
        // never in place of the old entry, but in one key change that
        // removes it (vault-backup.md §9).
        let recovered = VaultStore(directory: dir)
        XCTAssertThrowsError(try recovered.unlock(recoveryCode: RecoveryCode.format(RecoveryCode.generate())))
        try recovered.unlock(recoveryCode: code)
        XCTAssertEqual(recovered.items, [item])
        let newDevice = SoftwareRecipientKey()
        XCTAssertThrowsError(try recovered.addDeviceWrap(newDevice, deviceID: "phone", deviceName: "Test phone"))
        try recovered.rekeyDevice(newDevice, deviceID: "phone-2", deviceName: "Test phone", replacing: ["phone"])
        let again = VaultStore(directory: dir)
        XCTAssertThrowsError(try again.unlock(with: device, deviceID: "phone"))   // the old key's wrap is gone
        try again.unlock(with: newDevice, deviceID: "phone-2")
        XCTAssertEqual(again.items.count, 1)
    }

    func testNewRecoveryCodeRetiresTheOldOne() throws {
        let dir = temporaryDirectory()
        let store = VaultStore(directory: dir)
        let old = try store.create(deviceKey: SoftwareRecipientKey(), deviceID: "d", deviceName: "d")
        try store.save(VaultItem(title: "One"))
        let new = try store.replaceRecoveryCode()
        XCTAssertNotEqual(old, new)
        let reopened = VaultStore(directory: dir)
        XCTAssertThrowsError(try reopened.unlock(recoveryCode: old))
        try reopened.unlock(recoveryCode: new)
        XCTAssertEqual(reopened.items.map(\.title), ["One"])
    }

    func testEveryWriteUsesAFreshKey() throws {
        let dir = temporaryDirectory()
        let store = VaultStore(directory: dir)
        try store.create(deviceKey: SoftwareRecipientKey(), deviceID: "d", deviceName: "d")
        let item = VaultItem(title: "Same")
        try store.save(item)
        let first = try Data(contentsOf: dir.appendingPathComponent("items.json"))
        try store.save(item)
        XCTAssertNotEqual(first, try Data(contentsOf: dir.appendingPathComponent("items.json")))
    }

    func testAttachmentsAndDelete() throws {
        let dir = temporaryDirectory()
        let store = VaultStore(directory: dir)
        try store.create(deviceKey: SoftwareRecipientKey(), deviceID: "d", deviceName: "d")
        let bytes = Data((0..<5000).map { UInt8($0 % 256) })
        var item = VaultItem(title: "Passport")
        item.attachments = [try store.storeAttachment(name: "scan.pdf", data: bytes)]
        try store.save(item)
        XCTAssertEqual(try store.attachmentData(item.attachments[0]), bytes)
        let file = dir.appendingPathComponent("attachments/\(item.attachments[0].id.uuidString)")
        XCTAssertFalse(try Data(contentsOf: file).range(of: bytes.prefix(64)) != nil)
        try store.delete([item.id])
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        XCTAssertTrue(store.items.isEmpty)
    }

    func testOlderPayloadWithMissingKeysStillOpens() throws {
        let json = #"{"id":"6F9619FF-8B86-D011-B42D-00C04FC964FF","title":"Old"}"#
        let item = try JSONDecoder().decode(VaultItem.self, from: Data(json.utf8))
        XCTAssertEqual(item.title, "Old")
        XCTAssertEqual(item.category, .login)
        XCTAssertEqual(item.vault, "Personal")
    }
}

final class TOTPTests: XCTestCase {
    func testRFC6238Vectors() {
        let sha1 = TOTP(secret: Data("12345678901234567890".utf8), digits: 8)
        XCTAssertEqual(sha1.code(at: Date(timeIntervalSince1970: 59)), "94287082")
        XCTAssertEqual(sha1.code(at: Date(timeIntervalSince1970: 1111111109)), "07081804")
        XCTAssertEqual(sha1.code(at: Date(timeIntervalSince1970: 20000000000)), "65353130")
        let sha256 = TOTP(secret: Data("12345678901234567890123456789012".utf8), algorithm: .sha256, digits: 8)
        XCTAssertEqual(sha256.code(at: Date(timeIntervalSince1970: 59)), "46119246")
        let sha512 = TOTP(secret: Data("1234567890123456789012345678901234567890123456789012345678901234".utf8),
                          algorithm: .sha512, digits: 8)
        XCTAssertEqual(sha512.code(at: Date(timeIntervalSince1970: 59)), "90693936")
    }

    func testParsing() {
        let uri = TOTP("otpauth://totp/GitHub:octo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30")
        XCTAssertEqual(uri?.secret, Data("Hello!\u{DE}\u{AD}\u{BE}\u{EF}".unicodeScalars.map { UInt8($0.value) }))
        XCTAssertEqual(uri?.issuer, "GitHub")
        XCTAssertEqual(uri?.account, "octo")
        XCTAssertEqual(TOTP("jbsw y3dp-ehpk 3pxp")?.secret, uri?.secret)
        XCTAssertEqual(uri?.code(at: Date(timeIntervalSince1970: 0)).count, 6)
        XCTAssertEqual(uri?.secondsRemaining(at: Date(timeIntervalSince1970: 61)), 29)
        XCTAssertNil(TOTP(""))
        XCTAssertNil(TOTP("not base32 !!!"))
        XCTAssertNil(TOTP("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"))
        // An algorithm this code does not know is refused, not read as SHA1.
        XCTAssertNil(TOTP("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-256"))
        XCTAssertNil(TOTP("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5"))
        XCTAssertEqual(TOTP("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=sha256")?.algorithm, .sha256)
        // What a setup QR code must hold. Text that merely reads as base32 is not it.
        XCTAssertTrue(TOTP.isSetupLink("otpauth://totp/GitHub:octo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"))
        XCTAssertFalse(TOTP.isSetupLink("JBSWY3DPEHPK3PXP"))
        XCTAssertFalse(TOTP.isSetupLink("HELLO WORLD THIS IS TEXT"))
        XCTAssertFalse(TOTP.isSetupLink("https://example.com/otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"))
        XCTAssertFalse(TOTP.isSetupLink("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5"))
    }
}

final class TypingTests: XCTestCase {
    func testUntypeableCharactersAreFound() {
        XCTAssertNil(KeyboardText.firstUntypeable(in: "Abc 123 !@#$%^&*()_+-=[]{};':\",./<>?`~\\|"))
        XCTAssertEqual(KeyboardText.firstUntypeable(in: "pässwört"), "ä")
        XCTAssertEqual(KeyboardText.firstUntypeable(in: "tab\there"), "\t")
        XCTAssertEqual(KeyboardText.firstUntypeable(in: "line\nbreak"), "\n")
        XCTAssertEqual(KeyboardText.firstUntypeable(in: "emoji🙂"), "🙂")
    }

    func testChunks() {
        XCTAssertEqual(KeyboardText.chunks(String(repeating: "a", count: 33), size: 16).map(\.count), [16, 16, 1])
        XCTAssertEqual(KeyboardText.chunks(""), [])
    }

    func testGenerator() {
        for _ in 0..<200 {
            let p = PasswordGenerator(length: 20, digits: true, symbols: true).generate()
            XCTAssertEqual(p.count, 20)
            XCTAssertNil(KeyboardText.firstUntypeable(in: p))
            XCTAssertTrue(p.contains(where: \.isNumber))
        }
        XCTAssertTrue(PasswordGenerator(length: 24, digits: false).generate().allSatisfy(\.isLetter))
    }
}
