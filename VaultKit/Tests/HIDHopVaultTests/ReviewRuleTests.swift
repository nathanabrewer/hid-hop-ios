import CryptoKit
import XCTest
@testable import HIDHopVault

/// The rules from the security review of the access list
/// (docs/reviews/vault-access-security-review-2026-11-16.md), as tests.
final class MemoryPins: VaultPinStore {
    var pins: VaultPins?
    var failSave = false
    /// Answers as the Keychain does on a locked phone: `load` finds nothing
    /// and `read` throws.
    var failRead = false
    func load() -> VaultPins? { failRead ? nil : pins }
    func read() throws -> VaultPins? {
        if failRead { throw VaultError.pinUnreadable }
        return pins
    }
    func save(_ p: VaultPins) -> Bool {
        if failSave { return false }
        pins = p
        return true
    }
    func clear() { pins = nil }
}

final class ReviewRuleTests: XCTestCase {
    typealias Legacy = (dir: URL, key: SoftwareRecipientKey, code: String)

    func legacyVault() throws -> Legacy {
        let source = try XCTUnwrap(Bundle.module.url(forResource: "legacy-vault", withExtension: nil))
        let dir = temporaryDirectory()
        try FileManager.default.copyItem(at: source, to: dir)
        let code = try String(contentsOf: dir.appendingPathComponent("RECOVERY-CODE.txt"), encoding: .utf8)
        try FileManager.default.removeItem(at: dir.appendingPathComponent("RECOVERY-CODE.txt"))
        return (dir, try SoftwareRecipientKey(rawRepresentation: Data((1...32).map { UInt8($0) })), code)
    }

    func open(_ v: Legacy, pins: VaultPinStore? = nil) throws -> VaultStore {
        let store = VaultStore(directory: v.dir, pins: pins)
        try store.unlock(with: v.key, deviceID: "legacy-phone")
        return store
    }

    /// Every file under the vault's folder, byte for byte.
    func snapshot(_ dir: URL) -> [String: Data] {
        var out: [String: Data] = [:]
        for path in (try? FileManager.default.subpathsOfDirectory(atPath: dir.path)) ?? [] {
            if let data = try? Data(contentsOf: dir.appendingPathComponent(path)), !path.hasSuffix("/") { out[path] = data }
        }
        return out
    }

    func file(_ v: Legacy, _ name: String) -> URL { v.dir.appendingPathComponent(name) }

    // Rule 1
    func testAHeaderThatCannotBeReadIsNeverTakenForNoVault() throws {
        let v = try legacyVault()
        let path = file(v, "header.json").path
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: path)      // as on a locked phone
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path) }
        let store = VaultStore(directory: v.dir)
        XCTAssertTrue(store.exists)
        XCTAssertThrowsError(try store.create(deviceKey: SoftwareRecipientKey(), deviceID: "new", deviceName: "new")) {
            XCTAssertEqual($0 as? VaultError, .alreadyExists)
        }
        XCTAssertThrowsError(try store.unlock(with: v.key, deviceID: "legacy-phone")) { XCTAssertEqual($0 as? VaultError, .unreadable) }
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path)      // the phone is unlocked
        store.reload()
        try store.unlock(with: v.key, deviceID: "legacy-phone")
        XCTAssertEqual(store.items.count, 2)
    }

    /// What someone who can write the vault's files, but holds no key, would do.
    func plantEntry(_ v: Legacy, stripSeal: Bool = false) throws -> SoftwareRecipientKey {
        let attacker = SoftwareRecipientKey()
        var header = try JSONSerialization.jsonObject(with: Data(contentsOf: file(v, "header.json"))) as! [String: Any]
        var wraps = header["wraps"] as! [[String: Any]]
        var planted = wraps[0]
        planted["memberID"] = "planted"
        planted["kind"] = "mystery"
        planted["recipientPublicKey"] = attacker.publicKey.base64EncodedString()
        wraps.append(planted)
        header["wraps"] = wraps
        if stripSeal { header["listMAC"] = nil }
        try JSONSerialization.data(withJSONObject: header).write(to: file(v, "header.json"))
        return attacker
    }

    // Rule 2
    func testAnEntryPlantedInTheHeaderNeverOpensTheVault() throws {
        let v = try legacyVault()
        let pins = MemoryPins()
        let first = try open(v, pins: pins)                      // the first open seals the list
        let kept = try first.addRecoveryCode(name: "Kept")
        first.lock()

        _ = try plantEntry(v)
        XCTAssertThrowsError(try open(v, pins: pins)) { XCTAssertEqual($0 as? VaultError, .tampered) }
        XCTAssertThrowsError(try VaultStore(directory: v.dir).unlock(recoveryCode: kept)) { XCTAssertEqual($0 as? VaultError, .tampered) }

        // Stripping the seal to pass as a vault from before seals existed does not work on a phone that has seen it.
        _ = try plantEntry(v, stripSeal: true)
        XCTAssertThrowsError(try open(v, pins: pins)) { XCTAssertEqual($0 as? VaultError, .tampered) }
    }

    func testAKeyChangeGivesTheNewKeyOnlyToVerifiedEntries() throws {
        let v = try legacyVault()
        let store = try open(v)
        _ = try store.addRecoveryCode(name: "Kept")
        // Planted while the vault is open: the open store goes by the list it verified.
        let attacker = try plantEntry(v)
        try store.removeOpeners(["recovery"])
        XCTAssertEqual(Set(store.wraps.map(\.kind)), ["device", "recovery"])
        let after = VaultStore(directory: v.dir)
        XCTAssertFalse(after.wraps.contains { $0.recipientPublicKey == attacker.publicKey })
        XCTAssertThrowsError(try after.unlock(with: attacker)) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
    }

    // Rule 4
    func testAfterAFailedKeyChangeLaterWritesAreFinishedOrRefused() throws {
        let v = try legacyVault()
        let store = try open(v)
        let kept = try store.addRecoveryCode(name: "Kept")
        store.failFinish = true
        XCTAssertThrowsError(try store.removeOpeners(["recovery"])) { XCTAssertEqual($0 as? VaultError, .changeInProgress) }
        // The disk is still full: nothing else is accepted.
        XCTAssertThrowsError(try store.save(VaultItem(title: "Lost?"))) { XCTAssertEqual($0 as? VaultError, .changeInProgress) }
        XCTAssertThrowsError(try store.addRecoveryCode(name: "Lost?")) { XCTAssertEqual($0 as? VaultError, .changeInProgress) }
        XCTAssertThrowsError(try store.storeAttachment(name: "x", data: Data([1]))) { XCTAssertEqual($0 as? VaultError, .changeInProgress) }
        XCTAssertEqual(store.items.count, 2)
        // Space again: the change completes first, then the write goes through.
        store.failFinish = false
        try store.save(VaultItem(title: "Saved after"))
        let later = try store.addRecoveryCode(name: "Added after")
        XCTAssertFalse(FileManager.default.fileExists(atPath: file(v, "rotation.json").path))

        let again = try open(v)                                  // a relaunch
        XCTAssertEqual(again.epoch, 1)
        XCTAssertEqual(again.items.map(\.title), ["Legacy login", "Second", "Saved after"])
        for code in [kept, later] { try VaultStore(directory: v.dir).unlock(recoveryCode: code) }
        XCTAssertThrowsError(try VaultStore(directory: v.dir).unlock(recoveryCode: v.code))
    }

    // Rule 5
    func testAnEarlierJournalPutBackChangesNothing() throws {
        let v = try legacyVault()
        let store = try open(v)
        let a = try store.addRecoveryCode(name: "A")
        _ = try store.addRecoveryCode(name: "B")
        store.failFinish = true
        XCTAssertThrowsError(try store.removeOpeners(["recovery"]))
        let earlier = try Data(contentsOf: file(v, "rotation.json"))      // the journal of the first change
        store.failFinish = false
        try store.save(VaultItem(title: "Saved after"))                   // completes the first change
        let aID = try XCTUnwrap(store.wraps.first { $0.name == "A" }).memberID
        try store.removeOpeners([aID])                                    // a second change
        XCTAssertEqual(store.epoch, 2)
        store.lock()

        try earlier.write(to: file(v, "rotation.json"))
        let before = snapshot(v.dir)
        let again = try open(v)
        XCTAssertEqual(again.epoch, 2)
        XCTAssertEqual(again.items.map(\.title), ["Legacy login", "Second", "Saved after"])
        let after = snapshot(v.dir)
        XCTAssertEqual(after["header.json"], before["header.json"])
        XCTAssertEqual(after["items.json"], before["items.json"])
        XCTAssertNil(after["rotation.json"])                              // and the stale journal is cleared away
        XCTAssertThrowsError(try VaultStore(directory: v.dir).unlock(recoveryCode: a))
        XCTAssertThrowsError(try VaultStore(directory: v.dir).unlock(recoveryCode: v.code))
    }

    // Rules 6 and 14
    func testOpeningAsTheAutoFillExtensionWritesNothing() throws {
        let v = try legacyVault()
        var before = snapshot(v.dir)
        let reader = VaultStore(directory: v.dir, readOnly: true)
        try reader.unlock(with: v.key)
        XCTAssertEqual(reader.items.count, 2)
        XCTAssertEqual(snapshot(v.dir), before)                           // not even the seal on an old header
        XCTAssertThrowsError(try reader.save(VaultItem(title: "no")))
        XCTAssertThrowsError(try reader.addRecoveryCode(name: "no"))
        XCTAssertThrowsError(try reader.removeOpeners(["recovery"]))
        XCTAssertThrowsError(try reader.destroy())
        XCTAssertEqual(snapshot(v.dir), before)

        // With a key change half done, it says so (not "wrong key") and still writes nothing.
        let app = try open(v)
        _ = try app.addRecoveryCode(name: "Kept")
        app.failFinish = true
        XCTAssertThrowsError(try app.removeOpeners(["recovery"]))
        before = snapshot(v.dir)
        XCTAssertNotNil(before["rotation.json"])
        XCTAssertThrowsError(try VaultStore(directory: v.dir, readOnly: true).unlock(with: v.key)) {
            XCTAssertEqual($0 as? VaultError, .changeInProgress)
        }
        XCTAssertEqual(snapshot(v.dir), before)
    }

    // Rule 7
    func testAJournalNoKeyOfThisVaultMadeChangesNothing() throws {
        let v = try legacyVault()
        try open(v).lock()                                                // sealed header on disk
        let headerBytes = try Data(contentsOf: file(v, "header.json"))
        let forged = VaultStore.Rotation(fromHeaderHash: Data(SHA256.hash(data: headerBytes)), headerBytes: headerBytes,
                                         recordsBytes: Data("[]".utf8), macOld: Data(count: 32), macNew: Data(count: 32))
        try JSONEncoder().encode(forged).write(to: file(v, "rotation.json"))
        let before = snapshot(v.dir)

        XCTAssertNoThrow(try VaultStore(directory: v.dir, readOnly: true).unlock(with: v.key))
        XCTAssertEqual(snapshot(v.dir), before)
        let store = try open(v)
        XCTAssertEqual(store.items.count, 2)                              // not wiped
        XCTAssertEqual(try Data(contentsOf: file(v, "items.json")), before["items.json"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: file(v, "rotation.json").path))
        // Not even a JSON object, which no version writes: damage, not a
        // newer version's change. It opens, the file is left where it is,
        // and nothing is written; a save is refused as damage.
        try Data("garbage".utf8).write(to: file(v, "rotation.json"))
        let garbage = snapshot(v.dir)
        let reopened = try open(v)
        XCTAssertEqual(reopened.items.count, 2)
        XCTAssertTrue(reopened.keyChangeFileDamaged)
        XCTAssertFalse(reopened.writeBlocked)
        XCTAssertThrowsError(try reopened.save(VaultItem(title: "x"))) { XCTAssertEqual($0 as? VaultError, .keyChangeFileDamaged) }
        XCTAssertEqual(snapshot(v.dir), garbage)
        // A JSON object that is not a journal this version reads: since this
        // version cannot tell it from a newer version's unfinished change,
        // it is left where it is and writes are blocked as a newer format.
        try Data(#"{"journalFormat":2}"#.utf8).write(to: file(v, "rotation.json"))
        let newer = snapshot(v.dir)
        let blocked = try open(v)
        XCTAssertEqual(blocked.items.count, 2)
        XCTAssertTrue(blocked.writeBlocked)
        XCTAssertFalse(blocked.keyChangeFileDamaged)
        XCTAssertEqual(snapshot(v.dir), newer)
    }

    // Rules 8 and 9
    func testThePhoneOpensOnlyTheVaultItLastOpened() throws {
        let v = try legacyVault()
        let pins = MemoryPins()
        let store = try open(v, pins: pins)
        XCTAssertEqual(pins.pins?.current.epoch, 0)
        XCTAssertEqual(pins.pins?.listSealed, true)
        let old = temporaryDirectory()
        try FileManager.default.copyItem(at: v.dir, to: old)              // a copy from before the removal
        let kept = try store.addRecoveryCode(name: "Kept")
        try store.removeOpeners(["recovery"])
        XCTAssertEqual(pins.pins?.current.epoch, 1)
        XCTAssertNil(pins.pins?.pending)
        store.lock()
        try open(v, pins: pins).lock()                                    // the vault as it now is still opens

        // The old files put back: the removed code would work again there. This phone refuses them.
        try FileManager.default.removeItem(at: v.dir)
        try FileManager.default.copyItem(at: old, to: v.dir)
        XCTAssertThrowsError(try VaultStore(directory: v.dir, pins: pins).unlock(recoveryCode: v.code)) {
            XCTAssertEqual($0 as? VaultError, .notTheVaultThisPhoneKnows)
        }
        XCTAssertThrowsError(try open(v, pins: pins)) { XCTAssertEqual($0 as? VaultError, .notTheVaultThisPhoneKnows) }
        XCTAssertThrowsError(try VaultStore(directory: v.dir, readOnly: true, pins: pins).unlock(with: v.key))
        XCTAssertThrowsError(try VaultStore(directory: v.dir, pins: pins).unlock(recoveryCode: kept))

        // A different vault made to this phone's public key, put in its place.
        let impostor = temporaryDirectory()
        _ = try VaultStore(directory: impostor).create(deviceKey: v.key, deviceID: "legacy-phone", deviceName: "Legacy phone")
        try FileManager.default.removeItem(at: v.dir)
        try FileManager.default.copyItem(at: impostor, to: v.dir)
        XCTAssertThrowsError(try open(v, pins: pins)) { XCTAssertEqual($0 as? VaultError, .notTheVaultThisPhoneKnows) }
    }

    func testAKeyChangeIsRecordedOnThePhoneBeforeAnyFileChanges() throws {
        let v = try legacyVault()
        let pins = MemoryPins()
        let store = try open(v, pins: pins)
        _ = try store.addRecoveryCode(name: "Kept")
        // If the phone cannot record what to expect next, nothing is changed.
        pins.failSave = true
        XCTAssertThrowsError(try store.removeOpeners(["recovery"]))
        XCTAssertEqual(store.epoch, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file(v, "rotation.json").path))
        pins.failSave = false
        // A crash after the journal: the next open finishes it and is accepted, because it was expected.
        store.failFinish = true
        XCTAssertThrowsError(try store.removeOpeners(["recovery"]))
        XCTAssertEqual(pins.pins?.current.epoch, 0)
        XCTAssertEqual(pins.pins?.pending?.epoch, 1)
        let next = try open(v, pins: pins)
        XCTAssertEqual(next.epoch, 1)
        XCTAssertEqual(pins.pins?.current.epoch, 1)
        XCTAssertNil(pins.pins?.pending)
    }

    // Rule 10
    func testADamagedLoginsFileIsAnErrorNeverAnEmptyVault() throws {
        let v = try legacyVault()
        let store = try open(v)
        let beforeSave = try Data(contentsOf: file(v, "items.json"))
        try store.save(VaultItem(title: "Third"))
        XCTAssertEqual(try Data(contentsOf: file(v, "items.previous.json")), beforeSave)   // the last good file is kept
        store.lock()

        let good = try Data(contentsOf: file(v, "items.json"))
        try good.prefix(good.count / 2).write(to: file(v, "items.json"))
        let cut = VaultStore(directory: v.dir)
        XCTAssertThrowsError(try cut.unlock(with: v.key, deviceID: "legacy-phone")) {
            guard case .damaged = $0 as? VaultError else { return XCTFail("\($0)") }
        }
        XCTAssertFalse(cut.isUnlocked)
        try FileManager.default.removeItem(at: file(v, "items.json"))
        XCTAssertThrowsError(try open(v)) { guard case .damaged = $0 as? VaultError else { return XCTFail("\($0)") } }
        // A record swapped for something this vault's key did not write.
        var records = try JSONSerialization.jsonObject(with: good) as! [[String: Any]]
        records[0]["payload"] = Data(count: 64).base64EncodedString()
        try JSONSerialization.data(withJSONObject: records).write(to: file(v, "items.json"))
        XCTAssertThrowsError(try open(v)) { guard case .damaged = $0 as? VaultError else { return XCTFail("\($0)") } }
        try good.write(to: file(v, "items.json"))
        XCTAssertEqual(try open(v).items.count, 3)
    }

    func testANewVaultIsSealedAndPinnedFromTheStart() throws {
        let dir = temporaryDirectory()
        let pins = MemoryPins(), key = SoftwareRecipientKey()
        let store = VaultStore(directory: dir, pins: pins)
        try store.create(deviceKey: key, deviceID: "phone", deviceName: "Phone")
        XCTAssertEqual(pins.pins?.current.epoch, 0)
        let header = try JSONSerialization.jsonObject(with: Data(contentsOf: dir.appendingPathComponent("header.json"))) as! [String: Any]
        XCTAssertNotNil(header["listMAC"])
        XCTAssertThrowsError(try store.create(deviceKey: key, deviceID: "phone", deviceName: "Phone")) { XCTAssertEqual($0 as? VaultError, .alreadyExists) }
        try store.destroy()
        XCTAssertNil(pins.pins)
    }
}
