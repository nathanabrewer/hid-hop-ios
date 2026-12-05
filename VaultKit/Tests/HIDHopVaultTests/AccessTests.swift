import CryptoKit
import XCTest
@testable import HIDHopVault

/// What can open a vault: the list, adding to it, and taking things off it.
final class AccessTests: XCTestCase {
    /// A vault made by the code as it stood before the access list existed
    /// (commit 008211d): one device key, one recovery code, two items, one
    /// attached file. Vaults already on people's phones look like this.
    func legacyCopy() throws -> (dir: URL, key: SoftwareRecipientKey, code: String) {
        let source = try XCTUnwrap(Bundle.module.url(forResource: "legacy-vault", withExtension: nil))
        let dir = temporaryDirectory()
        try FileManager.default.copyItem(at: source, to: dir)
        let code = try String(contentsOf: dir.appendingPathComponent("RECOVERY-CODE.txt"), encoding: .utf8)
        try FileManager.default.removeItem(at: dir.appendingPathComponent("RECOVERY-CODE.txt"))
        return (dir, try SoftwareRecipientKey(rawRepresentation: Data((1...32).map { UInt8($0) })), code)
    }

    func testAVaultMadeBeforeThisChangeStillOpensEveryWay() throws {
        let legacy = try legacyCopy()
        let store = VaultStore(directory: legacy.dir)
        try store.unlock(with: legacy.key, deviceID: "legacy-phone")
        XCTAssertEqual(store.items.map(\.title), ["Legacy login", "Second"])
        XCTAssertEqual(store.items[0].password, "legacy-password")
        XCTAssertEqual(String(decoding: try store.attachmentData(store.items[0].attachments[0]), as: UTF8.self), "legacy attachment")
        XCTAssertEqual(store.wraps.map(\.kind), ["device", "recovery"])
        XCTAssertNil(store.wraps[0].slot)
        store.lock()
        try store.unlock(with: legacy.key)                       // as the AutoFill extension does
        store.lock()
        try store.unlock(recoveryCode: legacy.code)
        XCTAssertEqual(store.items.count, 2)
    }

    func testSeveralRecoveryCodesEachOpenTheVault() throws {
        let legacy = try legacyCopy()
        let store = VaultStore(directory: legacy.dir)
        XCTAssertThrowsError(try store.addRecoveryCode(name: "Safe")) { XCTAssertEqual($0 as? VaultError, .locked) }
        try store.unlock(with: legacy.key, deviceID: "legacy-phone")
        let safe = try store.addRecoveryCode(name: "In the safe")
        let sister = try store.addRecoveryCode(name: "With my sister")
        XCTAssertEqual(store.wraps.filter { $0.kind == KeyWrap.recovery }.map(\.name), ["Recovery code", "In the safe", "With my sister"])
        XCTAssertEqual(Set(store.wraps.map(\.memberID)).count, 4)
        XCTAssertEqual(store.epoch, 0)                           // adding does not change the vault's key
        for code in [legacy.code, safe, sister] {
            let again = VaultStore(directory: legacy.dir)
            try again.unlock(recoveryCode: code)
            XCTAssertEqual(again.items.count, 2)
        }
        XCTAssertThrowsError(try VaultStore(directory: legacy.dir).unlock(recoveryCode: RecoveryCode.format(RecoveryCode.generate())))
    }

    func testRemovingAnEntryChangesTheVaultsKey() throws {
        let legacy = try legacyCopy()
        let before = temporaryDirectory()
        try FileManager.default.copyItem(at: legacy.dir, to: before)      // a copy someone took earlier
        let store = VaultStore(directory: legacy.dir)
        try store.unlock(with: legacy.key, deviceID: "legacy-phone")
        let kept = try store.addRecoveryCode(name: "Kept")
        let oldItems = try Data(contentsOf: legacy.dir.appendingPathComponent("items.json"))
        try store.removeOpeners(["recovery"])

        XCTAssertEqual(store.epoch, 1)
        XCTAssertEqual(store.wraps.map(\.name), ["Legacy phone", "Kept"])
        XCTAssertTrue(store.wraps.allSatisfy { $0.epoch == 1 })
        XCTAssertNotEqual(try Data(contentsOf: legacy.dir.appendingPathComponent("items.json")), oldItems)
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacy.dir.appendingPathComponent("rotation.json").path))
        // Still open and usable in this session, files included.
        XCTAssertEqual(String(decoding: try store.attachmentData(store.items[0].attachments[0]), as: UTF8.self), "legacy attachment")
        try store.save(VaultItem(title: "Added after"))

        // The removed code no longer opens the vault; what stayed does.
        XCTAssertThrowsError(try VaultStore(directory: legacy.dir).unlock(recoveryCode: legacy.code)) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
        let byCode = VaultStore(directory: legacy.dir)
        try byCode.unlock(recoveryCode: kept)
        XCTAssertEqual(byCode.items.map(\.title), ["Legacy login", "Second", "Added after"])
        let byPhone = VaultStore(directory: legacy.dir)
        try byPhone.unlock(with: legacy.key, deviceID: "legacy-phone")
        XCTAssertEqual(String(decoding: try byPhone.attachmentData(byPhone.items[0].attachments[0]), as: UTF8.self), "legacy attachment")

        // Even with the old entry put back by hand, the removed code cannot
        // open the vault as it is now: the key it leads to is the old one.
        var header = try JSONSerialization.jsonObject(with: Data(contentsOf: legacy.dir.appendingPathComponent("header.json"))) as! [String: Any]
        let oldHeader = try JSONSerialization.jsonObject(with: Data(contentsOf: before.appendingPathComponent("header.json"))) as! [String: Any]
        header["wraps"] = (header["wraps"] as! [Any]) + (oldHeader["wraps"] as! [[String: Any]]).filter { $0["kind"] as? String == "recovery" }
        try JSONSerialization.data(withJSONObject: header).write(to: legacy.dir.appendingPathComponent("header.json"))
        XCTAssertThrowsError(try VaultStore(directory: legacy.dir).unlock(recoveryCode: legacy.code))
        // What it can still open is the copy from before, as the app tells the user.
        let stale = VaultStore(directory: before)
        try stale.unlock(recoveryCode: legacy.code)
        XCTAssertEqual(stale.items.count, 2)
    }

    func testTheLastWayInAndTheLastSpareCannotBeRemoved() throws {
        let legacy = try legacyCopy()
        let store = VaultStore(directory: legacy.dir)
        try store.unlock(with: legacy.key, deviceID: "legacy-phone")
        XCTAssertThrowsError(try store.removeOpeners(["legacy-phone", "recovery"])) { XCTAssertEqual($0 as? VaultError, .wouldLockOut) }
        XCTAssertThrowsError(try store.removeOpeners(["no-such-entry"])) { XCTAssertEqual($0 as? VaultError, .notFound) }
        XCTAssertThrowsError(try store.removeOpeners([]))
        // The only recovery code: a phone is the thing most likely to be lost, so it stays.
        XCTAssertThrowsError(try store.removeOpeners(["recovery"])) { XCTAssertEqual($0 as? VaultError, .wouldLockOut) }
        XCTAssertEqual(store.epoch, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacy.dir.appendingPathComponent("rotation.json").path))
        // It can be replaced, and with a second code either one can go.
        let fresh = try store.replaceRecoveryCode()
        _ = try store.addRecoveryCode(name: "Second")
        try store.removeOpeners([try XCTUnwrap(store.wraps.first { $0.kind == KeyWrap.recovery }).memberID])
        XCTAssertEqual(store.wraps.filter { $0.kind == KeyWrap.recovery }.map(\.name), ["Second"])
        XCTAssertThrowsError(try VaultStore(directory: legacy.dir).unlock(recoveryCode: fresh))
    }

    func testAKeyChangeInterruptedHalfwayIsFinishedOnTheNextOpen() throws {
        let legacy = try legacyCopy()
        let store = VaultStore(directory: legacy.dir)
        try store.unlock(with: legacy.key, deviceID: "legacy-phone")
        let kept = try store.addRecoveryCode(name: "Kept")
        store.failFinish = true
        XCTAssertThrowsError(try store.removeOpeners(["recovery"])) { XCTAssertEqual($0 as? VaultError, .changeInProgress) }
        // On disk: the journal, and the old header and items. As after a crash.
        XCTAssertTrue(FileManager.default.fileExists(atPath: legacy.dir.appendingPathComponent("rotation.json").path))

        let next = VaultStore(directory: legacy.dir)             // the app starting again
        XCTAssertEqual(next.epoch, 0)                            // nothing is applied until a key vouches for it
        try next.unlock(with: legacy.key, deviceID: "legacy-phone")
        XCTAssertEqual(next.epoch, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacy.dir.appendingPathComponent("rotation.json").path))
        XCTAssertEqual(next.items.map(\.title), ["Legacy login", "Second"])
        XCTAssertThrowsError(try VaultStore(directory: legacy.dir).unlock(recoveryCode: legacy.code))
        try VaultStore(directory: legacy.dir).unlock(recoveryCode: kept)
    }

    func testReplacingTheRecoveryCodeRetiresAllTheOldOnes() throws {
        let legacy = try legacyCopy()
        let store = VaultStore(directory: legacy.dir)
        try store.unlock(with: legacy.key, deviceID: "legacy-phone")
        let second = try store.addRecoveryCode(name: "Second")
        let fresh = try store.replaceRecoveryCode()
        XCTAssertEqual(store.wraps.filter { $0.kind == KeyWrap.recovery }.count, 1)
        for old in [legacy.code, second] { XCTAssertThrowsError(try VaultStore(directory: legacy.dir).unlock(recoveryCode: old)) }
        try VaultStore(directory: legacy.dir).unlock(recoveryCode: fresh)
    }

    /// Stands in for a dongle's secure element: it holds a private key and
    /// will only ever hand back the result of a key agreement.
    struct StandInElement {
        let key = P256.KeyAgreement.PrivateKey()
        var publicKey: Data { key.publicKey.x963Representation }
        func agree(with ephemeral: Data) throws -> Data {
            try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: ephemeral)).withUnsafeBytes { Data($0) }
        }
    }

    func testAKeyInADonglesSecureElementOpensTheVault() throws {
        let legacy = try legacyCopy()
        let store = VaultStore(directory: legacy.dir)
        try store.unlock(with: legacy.key, deviceID: "legacy-phone")
        let slotTwo = StandInElement(), slotFive = StandInElement()
        let id = try store.addDongleKey(publicKey: slotTwo.publicKey, dongleID: "A1B2", slot: 2, name: "Stick A, slot 2")
        XCTAssertEqual(id, "dongle-A1B2-2")
        XCTAssertEqual(store.wraps.last?.slot, 2)
        XCTAssertThrowsError(try store.addDongleKey(publicKey: slotTwo.publicKey, dongleID: "A1B2", slot: 2, name: "again")) {
            XCTAssertEqual($0 as? VaultError, .alreadyExists)
        }
        store.lock()

        // The phone sends the entry's public half; the element answers with the shared secret.
        let entry = try XCTUnwrap(VaultStore(directory: legacy.dir).wraps.first { $0.memberID == id })
        let opened = VaultStore(directory: legacy.dir)
        try opened.unlock(memberID: id, sharedSecret: slotTwo.agree(with: entry.ephemeralPublicKey))
        XCTAssertEqual(opened.items.count, 2)

        // Another slot's key, a wrong answer, or a non-dongle entry does not.
        let closed = VaultStore(directory: legacy.dir)
        XCTAssertThrowsError(try closed.unlock(memberID: id, sharedSecret: slotFive.agree(with: entry.ephemeralPublicKey))) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
        XCTAssertThrowsError(try closed.unlock(memberID: id, sharedSecret: Data(count: 32)))
        XCTAssertThrowsError(try closed.unlock(memberID: id, sharedSecret: Data(count: 31)))
        XCTAssertThrowsError(try closed.unlock(memberID: "recovery", sharedSecret: slotTwo.agree(with: entry.ephemeralPublicKey)))
        XCTAssertFalse(closed.isUnlocked)

        // Taken off the list, the slot no longer opens the vault; the same slot can be added again later.
        try opened.removeOpeners([id])
        let after = try XCTUnwrap(VaultStore(directory: legacy.dir).wraps.first { $0.kind == KeyWrap.device })
        XCTAssertEqual(after.epoch, 1)
        XCTAssertThrowsError(try VaultStore(directory: legacy.dir).unlock(memberID: id, sharedSecret: slotTwo.agree(with: entry.ephemeralPublicKey)))
    }
}
