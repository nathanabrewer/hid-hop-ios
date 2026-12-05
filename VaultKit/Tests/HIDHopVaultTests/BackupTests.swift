import CryptoKit
import XCTest
@testable import HIDHopVault

/// Backups, checks, restores and first opens (docs/vault-backup.md §13, with
/// the review's tests). All data here is invented; every code is made here.
final class BackupTests: XCTestCase {
    struct Made {
        let store: VaultStore
        let dir: URL
        let key: SoftwareRecipientKey
        let code: String
        let pins: MemoryPins
    }

    /// A vault made by this version, with three logins and one attached file.
    func made(fileSize: Int = 64) throws -> Made {
        let dir = temporaryDirectory()
        let key = SoftwareRecipientKey()
        let pins = MemoryPins()
        let store = VaultStore(directory: dir, pins: pins)
        let code = try store.create(deviceKey: key, deviceID: "phone-a", deviceName: "Test phone")
        var first = VaultItem(title: "Example mail", urls: [ItemURL(url: "https://mail.example.com")], username: "sam",
                              password: "correct horse battery staple")
        first.attachments = [try store.storeAttachment(name: "notes.txt", data: Data((0..<fileSize).map { UInt8($0 % 251) }))]
        try store.save([first, VaultItem(title: "Example bank"), VaultItem(title: "Example shop")])
        return Made(store: store, dir: dir, key: key, code: code, pins: pins)
    }

    func backup(_ m: Made, codes: [String]? = nil) throws -> Data {
        try m.store.makeBackup(recoveryCodes: codes ?? [m.code], phoneName: "Test phone", appVersion: "test").data
    }

    func unsealed(_ data: Data) throws -> Data { try VaultBackup.parse(data).unsealed }

    /// What someone holding `code` could do: seal any bytes with it.
    func sealed(_ unsealed: Data, code: String) throws -> Data {
        let secret = try XCTUnwrap(RecoveryCode.parse(code))
        let vaultID = try VaultBackup.parse(unsealed).vaultID
        var out = unsealed
        out.append(1)
        out.append(VaultBackup.seal(unsealed, secret: secret, vaultID: vaultID))
        return out
    }

    /// The unsealed file put back together from its parts.
    func rebuild(_ parsed: VaultBackup.Parsed, pieces: [Data], count: Int? = nil) -> Data {
        var out = parsed.prefix
        out.append(UInt32(count ?? pieces.count).littleEndianBytes)
        for p in pieces { out.append(UInt32(p.count).littleEndianBytes); out.append(p) }
        return out
    }

    func restore(_ data: Data, _ code: String, into dir: URL = temporaryDirectory(), pins: MemoryPins = MemoryPins(),
                 key: SoftwareRecipientKey = SoftwareRecipientKey(), moreCodes: [String] = [], alsoKeep: Set<String> = [],
                 acceptWarning: Bool = false, currentDeviceKey: Data? = nil) throws -> (VaultStore, BackupSummary) {
        let r = try VaultBackup.restore(data, recoveryCode: code, into: dir, pins: pins, currentDeviceKey: currentDeviceKey,
                                        deviceKey: key, deviceID: "phone-b", deviceName: "Second phone", moreCodes: moreCodes,
                                        alsoKeep: alsoKeep, acceptWarning: acceptWarning)
        return (r.store, r.summary)
    }

    func header(_ dir: URL) throws -> VaultStore.Header {
        try JSONDecoder().decode(VaultStore.Header.self, from: Data(contentsOf: dir.appendingPathComponent("header.json")))
    }

    /// The pin of the vault whose header is in `dir`.
    func pin(of dir: URL) throws -> VaultPin {
        let h = try header(dir)
        return VaultPin(vaultID: h.vaultID, epoch: h.epoch, commitment: h.commitment)
    }

    /// Every file under `dir`, byte for byte.
    func snapshot(_ dir: URL) -> [String: Data] { ReviewRuleTests().snapshot(dir) }

    func names(_ dir: URL) throws -> [String] { try FileManager.default.contentsOfDirectory(atPath: dir.path).sorted() }

    /// A set-aside folder's files without the marker the set-aside writes
    /// into it (hardening re-check X6): what was there, byte for byte.
    func withoutMarker(_ files: [String: Data]) -> [String: Data] { files.filter { $0.key != SetAsideMarker.fileName } }

    func newParent() throws -> URL {
        let parent = temporaryDirectory()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        return parent
    }

    // MARK: Round trip

    func testABackupRestoresOnAnotherPhoneWithANewKey() throws {
        let m = try made()
        let data = try backup(m)
        let summary = try VaultBackup.check(data, recoveryCode: m.code)
        XCTAssertEqual(summary.logins, 3)
        XCTAssertEqual(summary.files, 1)
        XCTAssertEqual(summary.unreferencedFiles, 0)
        XCTAssertEqual(summary.phoneName, "Test phone")
        XCTAssertEqual(summary.sealedBy.map(\.name), ["Recovery code"])
        XCTAssertEqual(summary.openedBy.name, "Recovery code")
        XCTAssertEqual(Set(summary.openers.map(\.kind)), ["device", "recovery"])

        let dir = temporaryDirectory()
        let key = SoftwareRecipientKey()
        let pins = MemoryPins()
        let (restored, _) = try restore(data, m.code, into: dir, pins: pins, key: key)
        XCTAssertEqual(restored.items, m.store.items)
        let attachment = try XCTUnwrap(restored.items.first { $0.title == "Example mail" }?.attachments.first)
        XCTAssertEqual(try restored.attachmentData(attachment), Data((0..<64).map { UInt8($0 % 251) }))

        // A new key, held by this phone and the typed code only.
        XCTAssertEqual(restored.epoch, 1)
        XCTAssertEqual(restored.wraps.map(\.memberID).sorted(), ["phone-b", "recovery"])
        XCTAssertEqual(pins.pins?.current.epoch, 1)
        XCTAssertNil(pins.pins?.pending)

        restored.lock()
        try restored.unlock(with: key, deviceID: "phone-b")
        XCTAssertEqual(restored.items.count, 3)
        restored.lock()
        try restored.unlock(recoveryCode: m.code)
        // The second phone can make its own backup straight away.
        XCTAssertEqual(try VaultBackup.check(try restored.makeBackup(recoveryCodes: [m.code], phoneName: "p", appVersion: "t").data,
                                             recoveryCode: m.code).epoch, 1)
    }

    func testTickedEntriesAreKeptAndNothingElse() throws {
        let m = try made()
        let second = try m.store.addRecoveryCode(name: "Code in the safe")
        let secondID = try XCTUnwrap(m.store.wraps.first { $0.name == "Code in the safe" }?.memberID)
        let data = try backup(m)
        let (restored, _) = try restore(data, m.code, alsoKeep: [secondID])
        XCTAssertEqual(restored.wraps.map(\.memberID).sorted(), ["phone-b", "recovery", secondID].sorted())
        restored.lock()
        try restored.unlock(recoveryCode: second)
    }

    func testALargeVaultSpansSeveralPieces() throws {
        let m = try made(fileSize: 2_500_000)
        let data = try backup(m)
        XCTAssertEqual(try VaultBackup.parse(data).pieces.count, 3)
        XCTAssertEqual(try VaultBackup.check(data, recoveryCode: m.code).files, 1)
    }

    func testTheCoverNamesNothing() throws {
        let m = try made()
        _ = try m.store.addRecoveryCode(name: "Code in the safe")
        let data = try backup(m)
        let parsed = try VaultBackup.parse(data)
        let coverText = String(decoding: parsed.prefix.dropFirst(25), as: UTF8.self)
        XCTAssertFalse(coverText.contains("name"))
        XCTAssertFalse(coverText.contains("Test phone"))
        XCTAssertFalse(coverText.contains("Code in the safe"))
        XCTAssertFalse(coverText.contains("device"))
        let deviceKey = m.key.publicKey.base64EncodedString()
        XCTAssertFalse(coverText.contains(deviceKey))
    }

    // MARK: Refusals

    func testWrongCodeGarbageAndOtherFilesAreRefused() throws {
        let m = try made()
        let data = try backup(m)
        let other = try made()
        XCTAssertThrowsError(try VaultBackup.check(data, recoveryCode: other.code)) { XCTAssertEqual($0 as? VaultError, .notSealedByThisCode) }
        XCTAssertThrowsError(try VaultBackup.check(data, recoveryCode: "HH1-not-a-code")) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
        XCTAssertThrowsError(try VaultBackup.check(Data("not a backup".utf8), recoveryCode: m.code))
        XCTAssertThrowsError(try VaultBackup.check(data.prefix(data.count - 1), recoveryCode: m.code))
        XCTAssertThrowsError(try VaultBackup.check(data + Data([0]), recoveryCode: m.code))
        XCTAssertThrowsError(try VaultBackup.check(try unsealed(data), recoveryCode: m.code)) {
            XCTAssertEqual($0 as? VaultError, .notSealedByThisCode)
        }
    }

    func testEveryCodeThatSealedItRestoresItAndNoOther() throws {
        let m = try made()
        let second = try m.store.addRecoveryCode(name: "Second")
        let third = try m.store.addRecoveryCode(name: "Third")
        let data = try backup(m, codes: [m.code, second])
        XCTAssertEqual(try VaultBackup.check(data, recoveryCode: second).sealedBy.map(\.name), ["Recovery code", "Second"])
        XCTAssertEqual(try VaultBackup.check(data, recoveryCode: second).openedBy.name, "Second")
        XCTAssertEqual(try VaultBackup.check(data, recoveryCode: m.code).logins, 3)
        XCTAssertThrowsError(try VaultBackup.check(data, recoveryCode: third)) {       // on the list, did not seal
            XCTAssertEqual($0 as? VaultError, .notSealedByThisCode)
        }
        XCTAssertThrowsError(try m.store.makeBackup(recoveryCodes: [try made().code], phoneName: "p", appVersion: "t")) {
            XCTAssertEqual($0 as? VaultError, .wrongKey)          // a code not on this vault's list seals nothing
        }
        // A seal swapped between the two positions fails for both codes.
        var swapped = data
        let a = swapped.count - 64, b = swapped.count - 32
        let first = swapped[a..<b], last = swapped[b...]
        swapped.replaceSubrange(a..<swapped.count, with: Data(last) + Data(first))
        for code in [m.code, second] {
            XCTAssertThrowsError(try VaultBackup.check(swapped, recoveryCode: code)) { XCTAssertEqual($0 as? VaultError, .notSealedByThisCode) }
        }
    }

    func testAnyChangedByteIsRefused() throws {
        let m = try made()
        let data = try backup(m)
        for i in Array(stride(from: 0, to: data.count, by: 197)) + [0, 4, 5, 8, 20, 21, 25, data.count - 33, data.count - 1] {
            var bad = data
            bad[i] ^= 0x01
            XCTAssertThrowsError(try VaultBackup.check(bad, recoveryCode: m.code), "byte \(i)")
        }
    }

    /// Even someone who can seal (they hold the code) cannot move pieces.
    func testPiecesCannotBeDroppedRepeatedReorderedOrMixed() throws {
        let m = try made(fileSize: 2_500_000)
        let parsed = try VaultBackup.parse(try backup(m))
        let p = parsed.pieces
        XCTAssertEqual(p.count, 3)
        for pieces in [Array(p.prefix(2)), p + [p[2]], [p[1], p[0], p[2]]] {
            XCTAssertThrowsError(try VaultBackup.check(try sealed(rebuild(parsed, pieces: pieces), code: m.code), recoveryCode: m.code))
        }
        let other = try VaultBackup.parse(try backup(m))                         // same vault, another backup
        XCTAssertThrowsError(try VaultBackup.check(try sealed(rebuild(parsed, pieces: [p[0], other.pieces[1], p[2]]), code: m.code),
                                                   recoveryCode: m.code))
        XCTAssertThrowsError(try VaultBackup.check(try sealed(rebuild(other, pieces: p), code: m.code), recoveryCode: m.code))
    }

    func testLimitsAreCheckedBeforeAnythingIsRead() throws {
        let m = try made()
        let parsed = try VaultBackup.parse(try backup(m))
        for count in [0, 5000] {
            XCTAssertThrowsError(try VaultBackup.parse(rebuild(parsed, pieces: [], count: count)))
        }
        var huge = parsed.prefix
        huge.append(UInt32(1).littleEndianBytes)
        huge.append(UInt32.max.littleEndianBytes)
        XCTAssertThrowsError(try VaultBackup.parse(huge))
        var bigCover = VaultBackup.magic
        bigCover.append(1)
        bigCover.append(Data(count: 16))
        bigCover.append(UInt32(1 << 30).littleEndianBytes)
        XCTAssertThrowsError(try VaultBackup.parse(bigCover))
        var otherVersion = try backup(m)
        otherVersion[4] = 2
        XCTAssertThrowsError(try VaultBackup.check(otherVersion, recoveryCode: m.code)) {
            XCTAssertEqual($0 as? VaultError, .unsupported("backup version 2; update the app"))
        }
    }

    // MARK: Forgeries (review F1)

    /// Someone who held a code that was later removed, with an older backup:
    /// they know the vault's old key and every login as it was, and can read
    /// a current backup's cover. They cannot seal for the owner's code.
    func testARemovedPartyCannotMakeABackupTheOwnersCodeAccepts() throws {
        let m = try made()
        let removed = try m.store.addRecoveryCode(name: "Lost code")
        let removedID = try XCTUnwrap(m.store.wraps.first { $0.name == "Lost code" }?.memberID)
        let old = try backup(m, codes: [removed])
        try m.store.removeOpeners([removedID])
        let current = try VaultBackup.parse(try backup(m))

        // From the old backup: the old key, and everything in it.
        let oldParsed = try VaultBackup.parse(old)
        let secret = try XCTUnwrap(RecoveryCode.parse(removed))
        let recipient = try RecoveryCode.recipientKey(secret: secret, vaultID: oldParsed.vaultID)
        let oldKeys = try Wrap.unwrap(oldParsed.cover.codes[0].wrap, with: recipient, vaultID: oldParsed.vaultID)
        let contents = try VaultBackup.open(oldParsed, keys: oldKeys)

        // A file of their own: the owner's real older logins, the owner's
        // current code's cover entry, sealed with the code they hold.
        let theirs = VaultKeys(vaultID: oldKeys.vaultID, epoch: current.cover.epoch, root: SymmetricKey(size: .bits256))
        var h = contents.header
        h.epoch = theirs.epoch
        h.commitment = theirs.commitment
        var ownerCode = try XCTUnwrap(h.wraps.first { $0.memberID == current.cover.codes[0].memberID })
        ownerCode.ephemeralPublicKey = current.cover.codes[0].ephemeralPublicKey
        ownerCode.sealed = current.cover.codes[0].sealed
        ownerCode.epoch = current.cover.epoch
        h.wraps = [ownerCode]
        let headerBytes = try VaultStore.sealed(h, keys: theirs).bytes
        let manifest = VaultBackup.Manifest(madeAt: Date(), appVersion: "x", phoneName: "Test phone", logins: 0, files: 0,
                                            epoch: theirs.epoch)
        let forged = try VaultBackup.build(headerBytes: headerBytes, codes: [ownerCode], itemsBytes: Data("[]".utf8), files: [],
                                           manifest: manifest, keys: theirs)
        for attempt in [try sealed(forged, code: removed), forged] {
            XCTAssertThrowsError(try VaultBackup.check(attempt, recoveryCode: m.code)) {
                XCTAssertEqual($0 as? VaultError, .notSealedByThisCode)
            }
        }
    }

    /// A backup that someone holding the code filled with an entry of their
    /// own: after the restore it opens nothing, and nor does the file's key.
    func testAfterARestoreOnlyThisPhoneAndTheCodeHoldTheKey() throws {
        let m = try made()
        let planted = SoftwareRecipientKey()
        try m.store.addDeviceWrap(planted, deviceID: "planted", deviceName: "Spare phone")
        let data = try backup(m)
        let parsed = try VaultBackup.parse(data)
        let fileKeys = try Wrap.unwrap(parsed.cover.codes[0].wrap,
                                       with: try RecoveryCode.recipientKey(secret: try XCTUnwrap(RecoveryCode.parse(m.code)),
                                                                           vaultID: parsed.vaultID),
                                       vaultID: parsed.vaultID)
        let dir = temporaryDirectory()
        let (restored, summary) = try restore(data, m.code, into: dir)
        XCTAssertTrue(summary.openers.contains { $0.memberID == "planted" })     // shown, unticked
        XCTAssertFalse(restored.wraps.contains { $0.memberID == "planted" })
        XCTAssertThrowsError(try VaultStore(directory: dir).unlock(with: planted)) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
        XCTAssertNotEqual(try header(dir).commitment, fileKeys.commitment)
    }

    func testADongleOnTheBackupsListIsShownButNeverKept() throws {
        let m = try made()
        let id = try m.store.addDongleKey(publicKey: SoftwareRecipientKey().publicKey, dongleID: "test", slot: 1, name: "Test stick")
        let data = try backup(m)
        XCTAssertThrowsError(try restore(data, m.code, alsoKeep: [id])) { XCTAssertEqual($0 as? VaultError, .notFound) }
        let (restored, summary) = try restore(data, m.code)
        XCTAssertTrue(summary.openers.contains { $0.kind == KeyWrap.dongle })
        XCTAssertFalse(restored.wraps.contains { $0.kind == KeyWrap.dongle })
    }

    // MARK: Restore

    func testARestoreNeverGoesOverAVaultThisPhoneKnows() throws {
        let m = try made()
        let data = try backup(m)
        XCTAssertThrowsError(try restore(data, m.code, into: m.dir, pins: m.pins)) { XCTAssertEqual($0 as? VaultError, .alreadyExists) }
        XCTAssertThrowsError(try VaultBackup.restore(data, recoveryCode: m.code, into: temporaryDirectory(), otherVaultFolders: [m.dir],
                                                     pins: m.pins, currentDeviceKey: nil, deviceKey: SoftwareRecipientKey(), deviceID: "x",
                                                     deviceName: "x")) { XCTAssertEqual($0 as? VaultError, .alreadyExists) }
        // A header that cannot be read is a vault.
        let path = m.dir.appendingPathComponent("header.json").path
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path) }
        XCTAssertThrowsError(try restore(data, m.code, into: m.dir, pins: m.pins)) { XCTAssertEqual($0 as? VaultError, .alreadyExists) }
    }

    /// A new phone set up from a device backup has the vault's files and no
    /// pin. The sealed restore is still offered; the carried copy is set
    /// aside, byte for byte, never deleted. Since the hardening re-check
    /// (X6) a set-aside folder also holds a marker saying a restore set it
    /// aside; everything that was there is compared without it.
    func testACopyThatCameWithThePhonesBackupIsSetAside() throws {
        let m = try made()
        let data = try backup(m)
        let parent = try newParent()
        let dir = parent.appendingPathComponent("Vault")
        let earlier = parent.appendingPathComponent("Earlier")
        try FileManager.default.copyItem(at: m.dir, to: dir)
        let before = snapshot(dir)
        XCTAssertEqual(before.count, 4)       // header, logins, the attached file, and the previous logins
        let r = try VaultBackup.restore(data, recoveryCode: m.code, into: dir, otherVaultFolders: [earlier], pins: MemoryPins(),
                                        currentDeviceKey: nil, deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "Second phone")
        XCTAssertEqual(r.store.items.count, 3)
        XCTAssertEqual(r.setAside.count, 1)
        XCTAssertEqual(withoutMarker(snapshot(r.setAside[0])), before)   // the whole folder, byte for byte
        let marker = try XCTUnwrap(SetAsideMarker.read(in: r.setAside[0]))
        XCTAssertEqual(marker.reason, .restore)
        XCTAssertEqual(marker.restoring, try pin(of: dir))
        XCTAssertEqual(marker.finished, true)
        XCTAssertEqual(VaultBackup.setAsideFolders(besides: [dir, earlier]), r.setAside)

        // Files left without a header are set aside too, not deleted, and
        // so is a plain file where a vault's folder would be.
        let partialParent = try newParent()
        let partial = partialParent.appendingPathComponent("Vault")
        try FileManager.default.createDirectory(at: partial, withIntermediateDirectories: true)
        try Data("[]".utf8).write(to: partial.appendingPathComponent("items.json"))
        let plain = partialParent.appendingPathComponent("Earlier")
        try Data("invented".utf8).write(to: plain)
        let r2 = try VaultBackup.restore(data, recoveryCode: m.code, into: partial, otherVaultFolders: [plain], pins: MemoryPins(),
                                         currentDeviceKey: nil, deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "Second phone")
        XCTAssertEqual(r2.setAside.count, 2)
        XCTAssertEqual(Set(VaultBackup.setAsideFolders(besides: [partial, plain])), Set(r2.setAside))
        XCTAssertEqual(withoutMarker(snapshot(r2.setAside[0])), ["items.json": Data("[]".utf8)])
        XCTAssertEqual(SetAsideMarker.read(in: r2.setAside[0])?.reason, .restore)
        XCTAssertEqual(try Data(contentsOf: r2.setAside[1]), Data("invented".utf8))   // a plain file: no marker

        // An empty folder is in the way of nothing: removed, not set aside.
        let emptyParent = try newParent()
        let empty = emptyParent.appendingPathComponent("Vault")
        try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: true)
        let r3 = try VaultBackup.restore(data, recoveryCode: m.code, into: empty, pins: MemoryPins(),
                                         currentDeviceKey: nil, deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "Second phone")
        XCTAssertEqual(r3.setAside, [])
        XCTAssertEqual(try names(emptyParent), ["Vault"])
    }

    /// Refusals before anything is built and after the staging folder is
    /// built: nothing is left beside the vault's folder, a carried copy is
    /// untouched, and the pin is as it was.
    func testARefusedRestoreWritesNothing() throws {
        let m = try made()
        let data = try backup(m)
        let id = try m.store.addDongleKey(publicKey: SoftwareRecipientKey().publicKey, dongleID: "test", slot: 1, name: "Test stick")
        let withDongle = try backup(m)
        var bad = data
        bad[bad.count - 40] ^= 1
        let otherCode = try made().code
        let attempts: [(String, Data, String, Set<String>, Bool)] = [
            ("a changed byte", bad, m.code, [], false),
            ("another vault's code", data, otherCode, [], false),
            ("a tick on a dongle, refused once the staging folder is built", withDongle, m.code, [id], false),
            ("a pin that cannot be read", data, m.code, [], true),
        ]
        for (what, file, code, keep, unreadable) in attempts {
            for carried in [false, true] {
                let parent = try newParent()
                let dir = parent.appendingPathComponent("Vault")
                if carried { try FileManager.default.copyItem(at: m.dir, to: dir) }
                let before = snapshot(dir)
                let pins = MemoryPins()
                pins.failRead = unreadable
                XCTAssertThrowsError(try restore(file, code, into: dir, pins: pins, alsoKeep: keep), what)
                XCTAssertEqual(try names(parent), carried ? ["Vault"] : [], what)
                XCTAssertEqual(snapshot(dir), before, what)
                XCTAssertNil(pins.pins, what)
            }
        }
    }

    func testABackupThatIsNotWhatThisPhoneLastHadNeedsConfirming() throws {
        let m = try made()
        let older = try backup(m)
        _ = try m.store.addRecoveryCode(name: "x")
        try m.store.removeOpeners([try XCTUnwrap(m.store.wraps.first { $0.name == "x" }?.memberID)])
        let pins = MemoryPins()
        pins.pins = m.pins.pins                     // this phone had the vault, at a later key; the files are gone
        let summary = try VaultBackup.check(older, recoveryCode: m.code)
        XCTAssertEqual(VaultBackup.warning(for: summary, pins: pins), .olderThanThisPhone)
        XCTAssertThrowsError(try restore(older, m.code, pins: pins)) { XCTAssertEqual($0 as? VaultError, .olderThanThisPhone) }
        XCTAssertEqual(try restore(older, m.code, pins: pins, acceptWarning: true).0.items.count, 3)

        let other = try made()
        let otherPins = MemoryPins()
        otherPins.pins = other.pins.pins
        XCTAssertEqual(VaultBackup.warning(for: summary, pins: otherPins), .otherVaultThanThisPhone)
        XCTAssertNil(VaultBackup.warning(for: summary, pins: MemoryPins()))
    }

    /// A restore stopped just before its rename, as when the app is ended
    /// there: the built vault in its staging folder and the pending pin the
    /// restore recorded. Made from a real restore, then put back into that
    /// state.
    func stoppedRestore(_ m: Made, earlierPin: VaultPin?) throws -> (parent: URL, dirs: [URL], staging: URL, pins: MemoryPins) {
        let parent = try newParent()
        let dir = parent.appendingPathComponent("Vault")
        let earlier = parent.appendingPathComponent("Earlier")
        let pins = MemoryPins()
        _ = try restore(try backup(m), m.code, into: dir, pins: pins)
        let made = try XCTUnwrap(pins.pins?.current)
        let staging = parent.appendingPathComponent("Vault.restoring-" + UUID().uuidString)
        try FileManager.default.moveItem(at: dir, to: staging)
        pins.pins = VaultPins(current: earlierPin ?? made, pending: made, listSealed: true, restoring: true)
        return (parent, [dir, earlier], staging, pins)
    }

    func testLeftoversOfAStoppedRestoreAreCleared() throws {
        let m = try made()
        // No vault on the phone before: the staging folder and the pin go.
        let first = try stoppedRestore(m, earlierPin: nil)
        VaultBackup.removeLeftovers(besides: first.dirs, pins: first.pins)
        XCTAssertEqual(try names(first.parent), [])
        XCTAssertNil(first.pins.pins)

        // A pin for another vault whose files are gone: it stays as it was.
        let earlier = try pin(of: try made().dir)
        let second = try stoppedRestore(m, earlierPin: earlier)
        VaultBackup.removeLeftovers(besides: second.dirs, pins: second.pins)
        XCTAssertEqual(try names(second.parent), [])
        XCTAssertEqual(second.pins.pins, VaultPins(current: earlier, listSealed: true))
    }

    /// The pending pin is cleared only when everything says a restore
    /// stopped: no staging folder found, no restore's mark, a header in
    /// any folder, or a pin that cannot be read each leave it alone.
    ///
    /// Changed by the hardening re-check (X7): the staging folder is the
    /// proof that the restore stopped before its rename, so it is kept while
    /// a restore's pending pin it could clear is still there. It goes when
    /// the pin is not a restore's; it stays when the pin cannot be read, and
    /// when another vault's header is in place.
    func testLeftoversNeverClearAPinTheyCannotProveIsARestores() throws {
        let m = try made()
        let stagingKept = ["a header in the other folder": true, "unreadable": true, "not marked": false]
        for change in ["no staging folder", "not marked", "a header in the other folder", "unreadable"] {
            let s = try stoppedRestore(m, earlierPin: nil)
            switch change {
            case "no staging folder": try FileManager.default.removeItem(at: s.staging)
            case "not marked": s.pins.pins?.restoring = nil
            case "a header in the other folder": try FileManager.default.copyItem(at: m.dir, to: s.dirs[1])
            default: s.pins.failRead = true
            }
            let pinsBefore = s.pins.pins
            VaultBackup.removeLeftovers(besides: s.dirs, pins: s.pins)
            XCTAssertEqual(s.pins.pins, pinsBefore, change)
            XCTAssertEqual(try names(s.parent).contains { $0.contains(".restoring-") }, stagingKept[change] ?? false, change)
        }
    }

    /// Hardening re-check X7 (probe P6): a restore over this phone's vault
    /// files, stopped before its rename, and a launch whose one read of the
    /// pin fails (a phone not yet unlocked, or the AutoFill extension).
    /// That launch removes and changes nothing, so the staging folder still
    /// proves where the restore stopped. The next launch, which reads the
    /// pin, clears the restore's pin and then the staging folder; the files
    /// set aside go back and open with the phone's key and with the code.
    /// A refused save of the pin, with the phone's earlier pin to keep,
    /// leaves the staging folder for a later launch too.
    func testAStoppedRestoreSurvivesALaunchThatCannotReadThePin() throws {
        let m = try made()
        let data = try backup(m)
        let titles = m.store.items.map(\.title)
        m.store.lock()
        let parent = try newParent()
        let dir = parent.appendingPathComponent("Vault", isDirectory: true)

        // The restored vault, built by a real restore and moved back to a
        // staging folder; the files that were in the way, set aside with
        // the marker the restore writes; the restore's pin. This phone had
        // no pin before, so the pending pin is its current one too.
        let pins = MemoryPins()
        _ = try restore(data, m.code, into: dir, pins: pins)
        let restoredPin = try XCTUnwrap(pins.pins?.current)
        let staging = parent.appendingPathComponent("Vault.restoring-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.moveItem(at: dir, to: staging)
        let aside = parent.appendingPathComponent("Vault.aside-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.copyItem(at: m.dir, to: aside)
        SetAsideMarker.write(SetAsideMarker(reason: .restore, at: Date(), restoring: restoredPin), into: aside)
        let stopped = VaultPins(current: restoredPin, pending: restoredPin, listSealed: true, restoring: true)
        pins.pins = stopped
        let stagingFiles = snapshot(staging), asideFiles = snapshot(aside)

        // Launch 1: the pin cannot be read. Nothing is removed or written.
        pins.failRead = true
        VaultBackup.removeLeftovers(besides: [dir], pins: pins)
        pins.failRead = false
        XCTAssertEqual(snapshot(staging), stagingFiles)
        XCTAssertEqual(snapshot(aside), asideFiles)
        XCTAssertEqual(pins.pins, stopped)
        XCTAssertEqual(try names(parent), [aside.lastPathComponent, staging.lastPathComponent].sorted())

        // Launch 2: the pin reads. It is cleared, then the staging folder.
        VaultBackup.removeLeftovers(besides: [dir], pins: pins)
        XCTAssertNil(pins.pins)
        XCTAssertEqual(try names(parent), [aside.lastPathComponent])
        XCTAssertEqual(snapshot(aside), asideFiles)
        let copy = try XCTUnwrap(VaultBackup.setAsideCopies(besides: [dir], pins: pins).first)
        XCTAssertEqual(copy.origin, .unfinishedRestore)
        XCTAssertTrue(copy.placeIsEmpty)

        // Put back: opens with the phone's key, and then with the code.
        XCTAssertEqual(try VaultBackup.putBack(aside, besides: [dir], pins: pins), dir)
        XCTAssertEqual(snapshot(dir), withoutMarker(asideFiles))
        let byKey = VaultStore(directory: dir, pins: pins)
        try byKey.unlock(with: m.key, deviceID: "phone-a")
        XCTAssertEqual(byKey.items.map(\.title), titles)
        XCTAssertEqual(pins.pins?.current, try pin(of: dir))
        byKey.lock()
        let byCode = VaultStore(directory: dir, pins: pins)
        try byCode.unlock(recoveryCode: m.code)
        XCTAssertFalse(byCode.needsAdoption)
        XCTAssertEqual(byCode.items.map(\.title), titles)

        // The phone had a pin before: the restore's part is saved away. A
        // refused save keeps the staging folder and the pin as they were.
        let open = try made()                                   // a backup is made from an open vault
        let earlier = try pin(of: try made().dir)
        let s = try stoppedRestore(open, earlierPin: earlier)
        let before = s.pins.pins
        s.pins.failSave = true
        VaultBackup.removeLeftovers(besides: s.dirs, pins: s.pins)
        s.pins.failSave = false
        XCTAssertEqual(s.pins.pins, before)
        XCTAssertEqual(VaultStore.entryKind(s.staging), .directory)
        VaultBackup.removeLeftovers(besides: s.dirs, pins: s.pins)
        XCTAssertEqual(s.pins.pins, VaultPins(current: earlier, listSealed: true))
        XCTAssertEqual(try names(s.parent), [])

        // A clear that does not take keeps the staging folder too.
        let t = try stoppedRestore(open, earlierPin: nil)
        let sticky = PinsThatIgnoreClear(t.pins)
        VaultBackup.removeLeftovers(besides: t.dirs, pins: sticky)
        XCTAssertEqual(VaultStore.entryKind(t.staging), .directory)
        XCTAssertEqual(t.pins.pins?.restoring, true)
    }

    /// A pin store whose `clear` does nothing, as a Keychain delete that
    /// fails without saying so.
    final class PinsThatIgnoreClear: VaultPinStore {
        let inner: MemoryPins
        init(_ inner: MemoryPins) { self.inner = inner }
        func load() -> VaultPins? { inner.load() }
        func read() throws -> VaultPins? { try inner.read() }
        func save(_ pins: VaultPins) -> Bool { inner.save(pins) }
        func clear() {}
    }

    /// Review V2: a key change stopped after its pin was saved, with the
    /// vault in the earlier folder and the leftovers cleared for the shared
    /// one only. Its pending pin stays and the vault opens.
    func testLeftoversKeepAKeyChangesPendingPinWhereverItsVaultIs() throws {
        let m = try made()                            // m.dir stands for the earlier folder
        _ = try m.store.addRecoveryCode(name: "Spare")
        let spareID = try XCTUnwrap(m.store.wraps.first { $0.name == "Spare" }?.memberID)
        m.store.failFinish = true
        XCTAssertThrowsError(try m.store.removeOpeners([spareID]))
        let stopped = try XCTUnwrap(m.pins.pins)
        let pending = try XCTUnwrap(stopped.pending)
        XCTAssertNil(stopped.restoring)

        let parent = try newParent()
        let shared = parent.appendingPathComponent("Vault")
        try FileManager.default.createDirectory(at: parent.appendingPathComponent("Vault.restoring-1234"), withIntermediateDirectories: true)
        VaultBackup.removeLeftovers(besides: [shared], pins: m.pins)
        XCTAssertEqual(try names(parent), [])
        XCTAssertEqual(m.pins.pins, stopped)
        VaultBackup.removeLeftovers(besides: [shared, m.dir], pins: m.pins)
        XCTAssertEqual(m.pins.pins, stopped)

        let store = VaultStore(directory: m.dir, pins: m.pins)
        try store.unlock(with: m.key, deviceID: "phone-a")
        XCTAssertEqual(store.epoch, 1)
        XCTAssertEqual(m.pins.pins, VaultPins(current: pending, listSealed: true))
    }

    // MARK: Making

    func testNoBackupDuringAnUnfinishedChangeOrWithAFileMissing() throws {
        let m = try made()
        let id = try XCTUnwrap(m.store.wraps.first { $0.kind == KeyWrap.recovery }?.memberID)
        let spare = try m.store.addRecoveryCode(name: "Spare")
        m.store.failFinish = true
        XCTAssertThrowsError(try m.store.removeOpeners([id]))
        XCTAssertThrowsError(try m.store.makeBackup(recoveryCodes: [spare], phoneName: "p", appVersion: "t")) {
            XCTAssertEqual($0 as? VaultError, .changeInProgress)
        }

        let n = try made()
        let file = try XCTUnwrap(n.store.items.first { !$0.attachments.isEmpty }?.attachments.first)
        try FileManager.default.removeItem(at: n.dir.appendingPathComponent("attachments").appendingPathComponent(file.id.uuidString))
        XCTAssertThrowsError(try n.store.makeBackup(recoveryCodes: [n.code], phoneName: "p", appVersion: "t"))
    }

    func testABackupFromBeforeAKeyChangeStillOpensWithTheRemovedCode() throws {
        let m = try made()
        let second = try m.store.addRecoveryCode(name: "Second code")
        let before = try backup(m, codes: [second])
        try m.store.removeOpeners([try XCTUnwrap(m.store.wraps.first { $0.name == "Second code" }?.memberID)])
        XCTAssertEqual(try VaultBackup.check(before, recoveryCode: second).logins, 3)       // the documented limit
        XCTAssertThrowsError(try m.store.makeBackup(recoveryCodes: [second], phoneName: "p", appVersion: "t")) {
            XCTAssertEqual($0 as? VaultError, .wrongKey)
        }
        XCTAssertEqual(try VaultBackup.check(try backup(m), recoveryCode: m.code).epoch, 1)
    }

    /// The owner's existing vault and code, as they are: a backup needs no
    /// change to the vault first, and writes nothing to it.
    func testAVaultFromBeforeBackupsIsBackedUpAsItIs() throws {
        let source = try XCTUnwrap(Bundle.module.url(forResource: "legacy-vault", withExtension: nil))
        let dir = temporaryDirectory()
        try FileManager.default.copyItem(at: source, to: dir)
        let oldCode = try String(contentsOf: dir.appendingPathComponent("RECOVERY-CODE.txt"), encoding: .utf8)
        try FileManager.default.removeItem(at: dir.appendingPathComponent("RECOVERY-CODE.txt"))
        let key = try SoftwareRecipientKey(rawRepresentation: Data((1...32).map { UInt8($0) }))

        let store = VaultStore(directory: dir, pins: MemoryPins())
        try store.unlock(with: key, deviceID: "legacy-phone")
        let headerBefore = try Data(contentsOf: dir.appendingPathComponent("header.json"))
        let data = try store.makeBackup(recoveryCodes: [oldCode], phoneName: "p", appVersion: "t").data
        XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent("header.json")), headerBefore)
        XCTAssertEqual(store.epoch, 0)
        XCTAssertEqual(try VaultBackup.check(data, recoveryCode: oldCode).logins, 2)
        XCTAssertEqual(try restore(data, oldCode).0.items.map(\.title), ["Legacy login", "Second"])
        try VaultStore(directory: dir, readOnly: true).unlock(with: key)
    }

    /// Making a backup writes nothing: not to the vault's folder, not to the
    /// pin. The code and what is derived from it stay in memory only.
    func testMakingABackupWritesNothing() throws {
        let m = try made()
        let before = ReviewRuleTests().snapshot(m.dir)
        let pinsBefore = m.pins.pins
        let made = try m.store.makeBackup(recoveryCodes: [m.code], phoneName: "p", appVersion: "t")
        XCTAssertEqual(ReviewRuleTests().snapshot(m.dir), before)
        XCTAssertEqual(m.pins.pins, pinsBefore)
        XCTAssertNil(made.data.range(of: Data(m.code.utf8)))
        let secret = try XCTUnwrap(RecoveryCode.parse(m.code))
        XCTAssertNil(made.data.range(of: secret))
    }

    /// The record says whether a code still on the list restores a backup,
    /// across later key changes, and stops saying so once that code is gone.
    func testTheRecordSaysWhetherACodeOnTheListRestoresIt() throws {
        let m = try made()
        let spare = try m.store.addRecoveryCode(name: "Spare")
        let record = try m.store.makeBackup(recoveryCodes: [spare], phoneName: "p", appVersion: "t").record
        XCTAssertEqual(record.codeNames, ["Spare"])
        XCTAssertTrue(record.restorable(by: m.store.wraps))
        _ = try m.store.addRecoveryCode(name: "Third")
        try m.store.removeOpeners([try XCTUnwrap(m.store.wraps.first { $0.name == "Third" }?.memberID)])
        XCTAssertEqual(m.store.epoch, 1)
        XCTAssertTrue(record.restorable(by: m.store.wraps))
        try m.store.removeOpeners([try XCTUnwrap(m.store.wraps.first { $0.name == "Spare" }?.memberID)])
        XCTAssertFalse(record.restorable(by: m.store.wraps))
    }

    func testAReplacedCodeHasANameOfItsOwn() throws {
        let m = try made()
        _ = try m.store.replaceRecoveryCode()
        let names = m.store.wraps.filter { $0.kind == KeyWrap.recovery }.map(\.name)
        XCTAssertEqual(names.count, 1)
        XCTAssertNotEqual(names.first, "Recovery code")
        XCTAssertTrue(names.first?.hasPrefix("Recovery code, ") == true)
    }

    func testAHeaderWriteKeepsThePreviousHeader() throws {
        let m = try made()
        let before = try Data(contentsOf: m.dir.appendingPathComponent("header.json"))
        _ = try m.store.addRecoveryCode(name: "Another")
        XCTAssertEqual(try Data(contentsOf: m.dir.appendingPathComponent("header.previous.json")), before)
    }

    // MARK: A phone with no pin (review F2, F5, F6, N1, N10)

    func copyFiles(_ m: Made) throws -> URL {
        let dir = temporaryDirectory()
        try FileManager.default.copyItem(at: m.dir, to: dir)
        return dir
    }

    func testAFirstOpenFromACodeWritesNothingUntilAdopted() throws {
        let m = try made()
        let second = try m.store.addRecoveryCode(name: "Second")
        let dir = try copyFiles(m)
        let pins = MemoryPins()
        let store = VaultStore(directory: dir, pins: pins)
        let before = ReviewRuleTests().snapshot(dir)
        try store.unlock(recoveryCode: m.code)
        XCTAssertTrue(store.needsAdoption)
        XCTAssertEqual(store.items.count, 3)
        XCTAssertThrowsError(try store.save(VaultItem(title: "x"))) { XCTAssertEqual($0 as? VaultError, .needsAdoption) }
        XCTAssertThrowsError(try store.removeOpeners(["phone-a"])) { XCTAssertEqual($0 as? VaultError, .needsAdoption) }
        XCTAssertNil(pins.pins)
        XCTAssertEqual(ReviewRuleTests().snapshot(dir), before)

        // Closing the app here and opening again: still a first open.
        try VaultStore(directory: dir, pins: pins).unlock(recoveryCode: m.code)
        XCTAssertNil(pins.pins)

        // A copy's list cannot be proved, so nothing on it is kept by a tick;
        // a second code is kept when it is typed.
        let key = SoftwareRecipientKey()
        XCTAssertThrowsError(try store.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code,
                                             alsoKeep: ["phone-a"]))
        try store.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code, moreCodes: [second])
        XCTAssertFalse(store.needsAdoption)
        XCTAssertEqual(store.epoch, 1)
        XCTAssertEqual(store.wraps.map(\.kind).sorted(), ["device", "recovery", "recovery"])
        XCTAssertFalse(store.wraps.contains { $0.memberID == "phone-a" })
        XCTAssertEqual(pins.pins?.current.epoch, 1)
        XCTAssertThrowsError(try VaultStore(directory: dir).unlock(with: m.key)) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
        try VaultStore(directory: dir, pins: pins).unlock(with: key, deviceID: "phone-b")
    }

    /// An adoption that stops after its journal was written leaves the
    /// phone where it was: no pin, the old list on disk, and the next open
    /// is a first open from the code again.
    func testAnAdoptionThatStopsResumesOnlyWithTheCode() throws {
        let m = try made()
        let dir = try copyFiles(m)
        let pins = MemoryPins()
        let store = VaultStore(directory: dir, pins: pins)
        try store.unlock(recoveryCode: m.code)
        store.failFinish = true
        let key = SoftwareRecipientKey()
        XCTAssertThrowsError(try store.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code))
        XCTAssertNil(pins.pins)
        XCTAssertThrowsError(try VaultStore(directory: dir, pins: pins).unlock(with: key, deviceID: "phone-b"))
        let again = VaultStore(directory: dir, pins: pins)
        try again.unlock(recoveryCode: m.code)
        XCTAssertTrue(again.needsAdoption)
        try again.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code)
        XCTAssertEqual(pins.pins?.current.epoch, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("rotation.json").path))
    }

    /// A journal carried with the copy is not carried out on a first open.
    func testAFirstOpenDoesNotFinishAJournal() throws {
        let m = try made()
        let id = try XCTUnwrap(m.store.wraps.first { $0.kind == KeyWrap.recovery }?.memberID)
        let spare = try m.store.addRecoveryCode(name: "Spare")
        m.store.failFinish = true
        XCTAssertThrowsError(try m.store.removeOpeners([id]))
        let dir = try copyFiles(m)
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.appendingPathComponent("rotation.json").path))
        let before = snapshot(dir)
        let pins = MemoryPins()
        let store = VaultStore(directory: dir, pins: pins)
        try store.unlock(recoveryCode: spare)
        XCTAssertTrue(store.needsAdoption)
        XCTAssertEqual(store.epoch, 0)
        XCTAssertEqual(snapshot(dir), before)
        XCTAssertNil(pins.pins)
    }

    /// The review's probe, inverted. With no pin, a list whose seal was
    /// stripped opens only for adoption, and adoption keeps nothing from it
    /// but the typed code; a list whose seal does not hold is refused.
    func testNoPinStrippedSealOpensOnlyForAdoptionAndAPlantedEntryIsNeverKept() throws {
        let m = try made()
        let dir = try copyFiles(m)
        var h = try header(dir)
        let attacker = SoftwareRecipientKey()
        var plant = try XCTUnwrap(h.wraps.first { $0.kind == KeyWrap.recovery })
        plant.memberID = "recovery-planted"
        plant.recipientPublicKey = attacker.publicKey
        h.wraps.append(plant)
        h.listMAC = nil
        try JSONEncoder().encode(h).write(to: dir.appendingPathComponent("header.json"))
        let before = snapshot(dir)
        let pins = MemoryPins()
        let store = VaultStore(directory: dir, pins: pins)
        try store.unlock(recoveryCode: m.code)
        XCTAssertTrue(store.needsAdoption)
        XCTAssertEqual(store.items.count, 3)
        XCTAssertThrowsError(try store.save(VaultItem(title: "x"))) { XCTAssertEqual($0 as? VaultError, .needsAdoption) }
        XCTAssertEqual(snapshot(dir), before)
        XCTAssertNil(pins.pins)
        XCTAssertThrowsError(try store.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone",
                                             recoveryCode: m.code, alsoKeep: ["recovery-planted"])) {
            XCTAssertEqual($0 as? VaultError, .unsupported("this copy's list cannot be proved"))
        }
        let key = SoftwareRecipientKey()
        try store.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code)
        XCTAssertEqual(try header(dir).wraps.map(\.memberID).sorted(), ["phone-b", "recovery"])
        XCTAssertFalse(try header(dir).wraps.contains { $0.recipientPublicKey == attacker.publicKey })
        XCTAssertEqual(pins.pins?.current, try pin(of: dir))
        try VaultStore(directory: dir, pins: pins).unlock(with: key, deviceID: "phone-b")

        var sealedPlant = try header(m.dir)
        sealedPlant.wraps.append(plant)
        try JSONEncoder().encode(sealedPlant).write(to: dir.appendingPathComponent("header.json"))
        XCTAssertThrowsError(try VaultStore(directory: dir, pins: MemoryPins()).unlock(recoveryCode: m.code)) {
            XCTAssertEqual($0 as? VaultError, .tampered)
        }
    }

    /// A whole vault swapped for one wrapped to the code's public key opens
    /// on a phone with no pin: nothing can prove a copy. Adopting it gives
    /// the vault a key its maker does not have.
    func testASwappedCopyOpensButItsMakerHoldsNothingAfterAdoption() throws {
        let m = try made()
        let dir = try copyFiles(m)
        let real = try header(dir)
        let code = try XCTUnwrap(real.wraps.first { $0.kind == KeyWrap.recovery })
        let theirs = VaultKeys(vaultID: real.vaultID, epoch: real.epoch, root: SymmetricKey(size: .bits256))
        var h = real
        h.commitment = theirs.commitment
        h.wraps = [try Wrap.wrap(theirs, to: code.recipientPublicKey, kind: KeyWrap.recovery, memberID: code.memberID, name: code.name)]
        try VaultStore.sealed(h, keys: theirs).bytes.write(to: dir.appendingPathComponent("header.json"))
        try JSONEncoder().encode([String]()).write(to: dir.appendingPathComponent("items.json"))
        let store = VaultStore(directory: dir, pins: MemoryPins())
        try store.unlock(recoveryCode: m.code)
        XCTAssertTrue(store.needsAdoption)
        try store.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code)
        XCTAssertNotEqual(try header(dir).commitment, theirs.commitment)
        XCTAssertNotEqual(try header(dir).commitment, real.commitment)
    }

    func testANewPhoneKeyOnThisPhoneIsOneKeyChange() throws {
        let m = try made()
        let oldHeader = try header(m.dir)
        let newKey = SoftwareRecipientKey()
        XCTAssertThrowsError(try m.store.addDeviceWrap(newKey, deviceID: "phone-a", deviceName: "Test phone")) {
            XCTAssertEqual($0 as? VaultError, .alreadyExists)
        }
        try m.store.rekeyDevice(newKey, deviceID: "phone-a2", deviceName: "Test phone", replacing: ["phone-a"])
        XCTAssertEqual(m.store.epoch, 1)
        XCTAssertEqual(m.store.wraps.filter { $0.kind == KeyWrap.device }.map(\.memberID), ["phone-a2"])
        XCTAssertNil(m.pins.pins?.pending)

        XCTAssertThrowsError(try VaultStore(directory: m.dir).unlock(with: m.key)) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
        try VaultStore(directory: m.dir, pins: m.pins).unlock(with: newKey, deviceID: "phone-a2")
        let oldWrap = try XCTUnwrap(oldHeader.wraps.first { $0.memberID == "phone-a" })
        let oldKeys = try Wrap.unwrap(oldWrap, with: m.key, vaultID: oldHeader.vaultID)
        XCTAssertNotEqual(oldKeys.commitment, try header(m.dir).commitment)
        XCTAssertThrowsError(try VaultStore.openRecords(Data(contentsOf: m.dir.appendingPathComponent("items.json")), keys: oldKeys))
    }

    // MARK: Newer versions (review F3, V3)

    /// Changes the header on disk as a newer version might have written it.
    func editHeader(_ dir: URL, _ change: (inout [String: Any]) throws -> Void) throws {
        let url = dir.appendingPathComponent("header.json")
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        try change(&json)
        try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys]).write(to: url)
    }

    /// Starts a key change and stops it before any file is replaced: the
    /// journal is on disk and the pin has the pending value. Returns the
    /// journal as JSON.
    func stoppedChange(_ m: Made) throws -> [String: Any] {
        _ = try m.store.addRecoveryCode(name: "Spare")
        let spareID = try XCTUnwrap(m.store.wraps.first { $0.name == "Spare" }?.memberID)
        m.store.failFinish = true
        XCTAssertThrowsError(try m.store.removeOpeners([spareID]))
        m.store.lock()
        let url = m.dir.appendingPathComponent("rotation.json")
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    func writeJournal(_ json: [String: Any], to dir: URL) throws {
        try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys]).write(to: dir.appendingPathComponent("rotation.json"))
    }

    /// A journal that starts from `onDisk` and that the vault's key vouches
    /// for: what an unfinished change of a newer version could look like.
    func journal(from onDisk: Data, to next: Data, records: Data, keys: VaultKeys) throws -> Data {
        var j = VaultStore.Rotation(fromHeaderHash: Data(SHA256.hash(data: onDisk)), headerBytes: next, recordsBytes: records,
                                    macOld: Data(), macNew: Data())
        let message = j.fromHeaderHash + Data(SHA256.hash(data: next)) + Data(SHA256.hash(data: records))
        j.macOld = Data(HMAC<SHA256>.authenticationCode(for: message, using: keys.derive("journal")))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(j)
    }

    /// Review V3 and §6 test 4: on a vault this version may not write, a
    /// journal is neither carried out nor removed, and a journal this
    /// version cannot read field for field blocks writes in the same way.
    /// After the open the folder and the pin are as they were, byte for byte.
    func testAJournalIsNeitherCarriedOutNorRemovedOnAVaultThisVersionMayNotWrite() throws {
        let cases: [(String, (Made) throws -> Void)] = [
            ("a newer header, and a journal from it that this vault's key vouches for", { m in
                let original = try Data(contentsOf: m.dir.appendingPathComponent("header.json"))
                try self.editHeader(m.dir) { $0["fromTheFuture"] = 1 }
                let future = try Data(contentsOf: m.dir.appendingPathComponent("header.json"))
                let h = try self.header(m.dir)
                let keys = try Wrap.unwrap(try XCTUnwrap(h.wraps.first { $0.memberID == "phone-a" }), with: m.key, vaultID: h.vaultID)
                try self.journal(from: future, to: original, records: Data("[]".utf8), keys: keys)
                    .write(to: m.dir.appendingPathComponent("rotation.json"))
            }),
            ("a newer header, and a journal that does not decode", { m in
                try self.editHeader(m.dir) { $0["fromTheFuture"] = 1 }
                try Data(#"{"journalFormat":2}"#.utf8).write(to: m.dir.appendingPathComponent("rotation.json"))
            }),
            ("a journal with a field this version does not know", { m in
                var j = try self.stoppedChange(m)
                j["fromTheFuture"] = 1
                try self.writeJournal(j, to: m.dir)
            }),
            ("a journal whose new header has a field this version does not know", { m in
                var j = try self.stoppedChange(m)
                let next = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(j["headerBytes"] as? String)))
                var h = try XCTUnwrap(JSONSerialization.jsonObject(with: next) as? [String: Any])
                h["fromTheFuture"] = 1
                j["headerBytes"] = try JSONSerialization.data(withJSONObject: h, options: [.sortedKeys]).base64EncodedString()
                try self.writeJournal(j, to: m.dir)
            }),
            ("a journal whose new header is format 1", { m in
                var j = try self.stoppedChange(m)
                let next = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(j["headerBytes"] as? String)))
                var h = try XCTUnwrap(JSONSerialization.jsonObject(with: next) as? [String: Any])
                h["format"] = 1
                j["headerBytes"] = try JSONSerialization.data(withJSONObject: h, options: [.sortedKeys]).base64EncodedString()
                try self.writeJournal(j, to: m.dir)
            }),
        ]
        for (what, prepare) in cases {
            let m = try made()
            try prepare(m)
            m.store.lock()
            let before = snapshot(m.dir), pinsBefore = m.pins.pins
            XCTAssertNotNil(before["rotation.json"], what)
            let store = VaultStore(directory: m.dir, pins: m.pins)
            try store.unlock(with: m.key, deviceID: "phone-a")
            XCTAssertTrue(store.writeBlocked, what)
            XCTAssertEqual(store.epoch, 0, what)
            XCTAssertEqual(store.items.count, 3, what)
            try VaultStore(directory: m.dir, readOnly: true, pins: m.pins).unlock(with: m.key)
            XCTAssertEqual(snapshot(m.dir), before, what)
            XCTAssertEqual(m.pins.pins, pinsBefore, what)
        }

        // The same journal without the unknown field is carried out as usual.
        let m = try made()
        try writeJournal(try stoppedChange(m), to: m.dir)
        let store = VaultStore(directory: m.dir, pins: m.pins)
        try store.unlock(with: m.key, deviceID: "phone-a")
        XCTAssertFalse(store.writeBlocked)
        XCTAssertEqual(store.epoch, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: m.dir.appendingPathComponent("rotation.json").path))
    }

    /// Every public function that writes to a vault, in one place. A new
    /// one goes here, and the test below holds it to the version gate and
    /// to adoption.
    func writers(code: String) -> [(name: String, call: (VaultStore) throws -> Void)] {
        let item = VaultItem(title: "Invented")
        var batch = ImportBatch()
        batch.items = [VaultItem(title: "Imported")]
        return [
            ("create", { _ = try $0.create(deviceKey: SoftwareRecipientKey(), deviceID: "phone-x", deviceName: "x") }),
            ("addDeviceWrap", { try $0.addDeviceWrap(SoftwareRecipientKey(), deviceID: "phone-x", deviceName: "x") }),
            ("addRecoveryCode", { _ = try $0.addRecoveryCode(name: "x") }),
            ("removeOpeners", { try $0.removeOpeners(["phone-a"]) }),
            ("rekeyDevice", { try $0.rekeyDevice(SoftwareRecipientKey(), deviceID: "phone-x", deviceName: "x", replacing: ["phone-a"]) }),
            ("replaceRecoveryCode", { _ = try $0.replaceRecoveryCode() }),
            ("adopt", { try $0.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-x", deviceName: "x", recoveryCode: code) }),
            ("save", { try $0.save(item) }),
            ("save several", { try $0.save([item, VaultItem(title: "Another")]) }),
            ("delete", { store in try store.delete(store.items.map(\.id)) }),
            ("storeAttachment", { _ = try $0.storeAttachment(name: "x.txt", data: Data([1, 2, 3])) }),
            ("apply", { _ = try $0.apply(batch) }),
            // Writes nothing, and is refused in both states all the same (§5).
            ("makeBackup", { _ = try $0.makeBackup(recoveryCodes: [code], phoneName: "p", appVersion: "t") }),
            ("destroy", { try $0.destroy() }),
        ]
    }

    /// Review V3 and §6 test 5: on a vault this version may not write (for
    /// each way a vault can be that) and on a copy awaiting adoption, every
    /// function that writes is refused, and the folder and the pin are
    /// unchanged.
    func testEveryWriteIsRefusedOnAVaultThisVersionMayNotWriteAndBeforeAdoption() throws {
        // A header in a newer format is not here: it does not open at all
        // (testAVaultInANewerFormatIsRefusedBeforeAnyKeyIsUsed).
        let variants = ["a field in the header", "a field in an entry", "a journal with a field",
                        "a copy before adoption", "a newer copy before adoption"]
        for variant in variants {
            let m = try made()
            var dir = m.dir
            var pins = m.pins
            switch variant {
            case "a field in the header":
                try editHeader(m.dir) { $0["fromTheFuture"] = 1 }
            case "a field in an entry":
                try editHeader(m.dir) { json in
                    var wraps = try XCTUnwrap(json["wraps"] as? [[String: Any]])
                    wraps[0]["fromTheFuture"] = 1
                    json["wraps"] = wraps
                }
            case "a journal with a field":
                var j = try stoppedChange(m)
                j["fromTheFuture"] = 1
                try writeJournal(j, to: m.dir)
            case "a copy before adoption":
                dir = try copyFiles(m)
                pins = MemoryPins()
            default:
                dir = try copyFiles(m)
                pins = MemoryPins()
                try editHeader(dir) { $0["fromTheFuture"] = 1 }
            }
            m.store.lock()
            let store = VaultStore(directory: dir, pins: pins)
            if variant.hasSuffix("before adoption") {
                try store.unlock(recoveryCode: m.code)
                XCTAssertTrue(store.needsAdoption, variant)
            } else {
                try store.unlock(with: m.key, deviceID: "phone-a")
                XCTAssertTrue(store.writeBlocked, variant)
            }
            let before = snapshot(dir), pinsBefore = pins.pins
            for (name, call) in writers(code: m.code) where !(variant == "a copy before adoption" && name == "adopt") {
                XCTAssertThrowsError(try call(store), "\(name): \(variant)")
                XCTAssertEqual(snapshot(dir), before, "\(name): \(variant)")
                XCTAssertEqual(pins.pins, pinsBefore, "\(name): \(variant)")
            }
            XCTAssertEqual(store.items.count, 3, variant)
        }
    }

    /// A key that counts how often it is used, to show that nothing was
    /// unwrapped.
    final class CountingKey: VaultRecipientKey {
        let key: SoftwareRecipientKey
        private(set) var uses = 0
        init(_ key: SoftwareRecipientKey) { self.key = key }
        var publicKey: Data { key.publicKey }
        func sharedSecret(withEphemeral ephemeralPublicKey: Data) throws -> SharedSecret {
            uses += 1
            return try key.sharedSecret(withEphemeral: ephemeralPublicKey)
        }
    }

    /// Post-quantum design §9: a vault in a format this version cannot open
    /// is refused before any key is used, by every way in, on a phone that
    /// knows it and on one that does not. It is never deleted, set aside by
    /// a restore, or replaced by a new vault. A header in the format this
    /// version knows, with a field it does not, still opens and is not
    /// written.
    func testAVaultInANewerFormatIsRefusedBeforeAnyKeyIsUsed() throws {
        let m = try made()
        try editHeader(m.dir) { $0["format"] = VaultStore.newestFormat + 1 }
        m.store.lock()
        let before = snapshot(m.dir), pinsBefore = m.pins.pins
        let newer = VaultError.newerFormat

        let store = VaultStore(directory: m.dir, pins: m.pins)
        XCTAssertTrue(store.madeByNewerVersion)
        let key = CountingKey(m.key)
        XCTAssertThrowsError(try store.unlock(with: key, deviceID: "phone-a")) { XCTAssertEqual($0 as? VaultError, newer) }
        XCTAssertThrowsError(try store.unlock(with: key)) { XCTAssertEqual($0 as? VaultError, newer) }
        XCTAssertEqual(key.uses, 0)
        XCTAssertThrowsError(try store.unlock(recoveryCode: m.code)) { XCTAssertEqual($0 as? VaultError, newer) }
        XCTAssertThrowsError(try store.destroy())
        XCTAssertThrowsError(try store.create(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone"))
        XCTAssertThrowsError(try VaultBackup.checkRestorable(into: m.dir, pins: MemoryPins(), currentDeviceKey: nil)) {
            XCTAssertEqual($0 as? VaultError, newer)
        }
        XCTAssertEqual(snapshot(m.dir), before)
        XCTAssertEqual(m.pins.pins, pinsBefore)

        // A copy on a phone with no pin: the same, and nothing is written.
        let copy = try copyFiles(m)
        let copyBefore = snapshot(copy)
        let pins = MemoryPins()
        let fresh = VaultStore(directory: copy, pins: pins)
        XCTAssertTrue(fresh.madeByNewerVersion)
        XCTAssertThrowsError(try fresh.unlock(recoveryCode: m.code)) { XCTAssertEqual($0 as? VaultError, newer) }
        XCTAssertFalse(fresh.needsAdoption)
        XCTAssertEqual(snapshot(copy), copyBefore)
        XCTAssertNil(pins.pins)

        // Known format, unknown field: opens, writes nothing.
        let n = try made()
        try editHeader(n.dir) { $0["fromTheFuture"] = 1 }
        n.store.lock()
        let opened = VaultStore(directory: n.dir, pins: n.pins)
        XCTAssertFalse(opened.madeByNewerVersion)
        try opened.unlock(with: n.key, deviceID: "phone-a")
        XCTAssertTrue(opened.writeBlocked)
        XCTAssertEqual(opened.items.count, 3)
    }

    // MARK: Adoption, stopped (review V1, V8)

    /// §6 test 1: an adoption stopped at each step, the pin's save refused
    /// included. The pin never names the copy as it was found, and the next
    /// open from the code is a first open, which adopts.
    func testAnAdoptionStoppedAtAnyStepNeverPinsTheCopy() throws {
        let m = try made()
        let asFound = try pin(of: m.dir)
        let steps: [VaultStore.KeyChangeStep?] = [.journal, .logins, .header, .journalRemoval, nil]
        for step in steps {
            let what = step.map { "stopped before \($0)" } ?? "pin save refused"
            let dir = try copyFiles(m)
            let before = snapshot(dir)
            let pins = MemoryPins()
            let store = VaultStore(directory: dir, pins: pins)
            try store.unlock(recoveryCode: m.code)
            store.failKeyChangeAt = step
            pins.failSave = step == nil
            let key = SoftwareRecipientKey()
            XCTAssertThrowsError(try store.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code), what)
            XCTAssertTrue(store.needsAdoption, what)
            XCTAssertThrowsError(try store.save(VaultItem(title: "x")), what)
            XCTAssertNil(pins.pins, what)
            if step == .journal { XCTAssertEqual(snapshot(dir), before, what) }
            pins.failSave = false

            // The next launch: a first open, never an ordinary open of the copy.
            let again = VaultStore(directory: dir, pins: pins)
            try again.unlock(recoveryCode: m.code)
            XCTAssertTrue(again.needsAdoption, what)
            XCTAssertEqual(again.items.map(\.title), m.store.items.map(\.title), what)
            XCTAssertNil(pins.pins, what)
            if step == .header {
                // Stopped there twice: the logins are still found.
                again.failKeyChangeAt = .header
                XCTAssertThrowsError(try again.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code))
                let third = VaultStore(directory: dir, pins: pins)
                try third.unlock(recoveryCode: m.code)
                XCTAssertEqual(third.items.count, 3, what)
            }
            let last = VaultStore(directory: dir, pins: pins)
            try last.unlock(recoveryCode: m.code)
            try last.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code)
            XCTAssertFalse(last.needsAdoption, what)
            XCTAssertEqual(pins.pins, VaultPins(current: try pin(of: dir), listSealed: true), what)
            XCTAssertNotEqual(pins.pins?.current, asFound, what)
            XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("rotation.json").path), what)
            let opened = VaultStore(directory: dir, pins: pins)
            try opened.unlock(with: key, deviceID: "phone-b")
            XCTAssertEqual(opened.items.count, 3, what)
        }
    }

    /// Re-check W1: an adoption that fails after its journal was written,
    /// tried again in the same session with a new key and a new entry, as
    /// the app does; the second try stopped at each step, or finished. The
    /// second try first finishes the first try's change, which records a
    /// pin; from then on its own change is recorded before any file
    /// changes. The next launch opens the vault from the code as an
    /// ordinary open, never refused, and once the second change's journal
    /// was written, the second key opens it and the first try's entry,
    /// whose key the app never stored, is not on the list.
    func testAnAdoptionTriedAgainInOneSessionIsNeverRefusedAtTheNextLaunch() throws {
        let m = try made()
        let firstStops: [VaultStore.KeyChangeStep] = [.logins, .header, .journalRemoval]
        let secondStops: [VaultStore.KeyChangeStep?] = [.journal, .logins, .header, .journalRemoval, nil]
        for first in firstStops {
            for second in secondStops {
                let what = "first stopped before \(first), second " + (second.map { "stopped before \($0)" } ?? "finished")
                let dir = try copyFiles(m)
                let pins = MemoryPins()
                let store = VaultStore(directory: dir, pins: pins)
                try store.unlock(recoveryCode: m.code)
                store.failKeyChangeAt = first
                XCTAssertThrowsError(try store.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone",
                                                     recoveryCode: m.code), what)
                XCTAssertTrue(store.needsAdoption, what)
                XCTAssertNil(pins.pins, what)

                // The owner taps the button again. The first try's change is
                // let finish; the hook then stops the second one.
                let secondKey = SoftwareRecipientKey()
                store.failKeyChangeAt = second
                store.keyChangesBeforeFailure = 1
                let retry = { try store.adopt(deviceKey: secondKey, deviceID: "phone-c", deviceName: "New phone", recoveryCode: m.code) }
                if second == nil { try retry() } else { XCTAssertThrowsError(try retry(), what) }
                store.failKeyChangeAt = nil
                store.keyChangesBeforeFailure = 0

                // The next launch.
                let next = VaultStore(directory: dir, pins: pins)
                XCTAssertNoThrow(try next.unlock(recoveryCode: m.code), what)
                XCTAssertFalse(next.needsAdoption, what)
                XCTAssertEqual(next.items.map(\.title), m.store.items.map(\.title), what)
                if second == .journal {
                    // Nothing of the second change reached the disk: the
                    // vault is the first try's change, carried out.
                    XCTAssertEqual(next.epoch, 1, what)
                    XCTAssertTrue(next.wraps.contains { $0.memberID == "phone-b" }, what)
                } else {
                    XCTAssertEqual(next.epoch, 2, what)
                    XCTAssertEqual(Set(next.wraps.map(\.memberID)), ["phone-c", "recovery"], what)
                    XCTAssertNoThrow(try VaultStore(directory: dir, pins: pins).unlock(with: secondKey, deviceID: "phone-c"), what)
                }
                XCTAssertEqual(pins.pins, VaultPins(current: try pin(of: dir), listSealed: true), what)
                XCTAssertEqual(VaultStore.entryKind(dir.appendingPathComponent("rotation.json")), .absent, what)
            }
        }
    }

    /// §6 test 2: a folder or a link at `rotation.json` stops an adoption
    /// before anything is written, and a phone that knows the vault refuses
    /// it as damaged. Re-check W6: a plain file there that cannot be read
    /// stops the adoption too, before anything is written, since it cannot
    /// be told whether it is a newer version's journal; once it can be read
    /// and its bytes are not a JSON object, they are moved aside to a dated
    /// name, byte for byte, and the adoption completes.
    func testAKeyChangeFileThatIsNotAFileStopsAdoptionBeforeAnythingIsWritten() throws {
        let m = try made()
        let notAFile = VaultError.damaged("the vault's key-change file is not a plain file")
        for kind in ["a folder", "a link", "a link to nothing"] {
            let dir = try copyFiles(m)
            let rotation = dir.appendingPathComponent("rotation.json")
            switch kind {
            case "a folder":
                try FileManager.default.createDirectory(at: rotation.appendingPathComponent("x"), withIntermediateDirectories: true)
            case "a link":
                try FileManager.default.createSymbolicLink(at: rotation, withDestinationURL: dir.appendingPathComponent("items.json"))
            default:
                try FileManager.default.createSymbolicLink(at: rotation, withDestinationURL: dir.appendingPathComponent("nowhere"))
            }
            let pins = MemoryPins()
            let store = VaultStore(directory: dir, pins: pins)
            try store.unlock(recoveryCode: m.code)
            let before = snapshot(dir)
            XCTAssertThrowsError(try store.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone",
                                                 recoveryCode: m.code)) { XCTAssertEqual($0 as? VaultError, notAFile, kind) }
            XCTAssertEqual(snapshot(dir), before, kind)
            XCTAssertNil(pins.pins, kind)
            let again = VaultStore(directory: dir, pins: pins)
            try again.unlock(recoveryCode: m.code)
            XCTAssertTrue(again.needsAdoption, kind)

            // A phone that knows this vault: refused, and left where it is.
            let known = MemoryPins()
            known.pins = m.pins.pins
            for open in [{ try VaultStore(directory: dir, pins: known).unlock(with: m.key, deviceID: "phone-a") },
                         { try VaultStore(directory: dir, pins: known).unlock(recoveryCode: m.code) },
                         { try VaultStore(directory: dir, readOnly: true, pins: known).unlock(with: m.key) }] {
                XCTAssertThrowsError(try open()) { XCTAssertEqual($0 as? VaultError, notAFile, kind) }
            }
            XCTAssertNotEqual(VaultStore.entryKind(rotation), .absent, kind)
            XCTAssertEqual(snapshot(dir), before, kind)
        }

        let dir = try copyFiles(m)
        let rotation = dir.appendingPathComponent("rotation.json")
        try Data("invented".utf8).write(to: rotation)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: rotation.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: rotation.path) }
        let pins = MemoryPins()
        let store = VaultStore(directory: dir, pins: pins)
        try store.unlock(recoveryCode: m.code)
        let before = snapshot(dir)
        let namesBefore = try names(dir)
        XCTAssertThrowsError(try store.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone",
                                             recoveryCode: m.code)) { XCTAssertEqual($0 as? VaultError, .unreadable) }
        XCTAssertEqual(snapshot(dir), before)
        XCTAssertEqual(try names(dir), namesBefore)
        XCTAssertNil(pins.pins)
        XCTAssertTrue(store.needsAdoption)

        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: rotation.path)
        try store.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code)
        XCTAssertEqual(pins.pins?.current, try pin(of: dir))
        XCTAssertEqual(VaultStore.entryKind(rotation), .absent)
        let kept = try names(dir).filter { $0.hasPrefix("rotation.damaged-") }
        XCTAssertEqual(kept.count, 1)
        XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent(try XCTUnwrap(kept.first))), Data("invented".utf8))
        let next = VaultStore(directory: dir, pins: pins)
        try next.unlock(recoveryCode: m.code)
        XCTAssertFalse(next.needsAdoption)
        XCTAssertEqual(next.epoch, 1)
    }

    /// Re-check W6: at adoption, a JSON object at `rotation.json` that is
    /// not a journal this version reads may be a newer version's unfinished
    /// change, which this version never removes: the adoption is refused
    /// (`newerFormat`) and nothing is written. Bytes that are not a JSON
    /// object are no version's journal: they are moved aside to a dated
    /// name beside it, byte for byte, never deleted, and the adoption goes
    /// on. A journal this version reads is replaced by the adoption's own,
    /// as before.
    func testAdoptionRefusesANewerKeyChangeFileAndSetsDamagedBytesAside() throws {
        let m = try made()
        let titles = m.store.items.map(\.title)
        var withField = try stoppedChange(m)              // the copy carries an unfinished key change of this version
        withField["fromTheFuture"] = 1
        let newer: [(String, Data)] = [
            ("a journal with a field this version does not know",
             try JSONSerialization.data(withJSONObject: withField, options: [.sortedKeys])),
            ("a JSON object that is no journal this version reads", Data(#"{"journalFormat":2}"#.utf8)),
        ]
        for (what, bytes) in newer {
            let dir = try copyFiles(m)
            try bytes.write(to: dir.appendingPathComponent("rotation.json"))
            let pins = MemoryPins()
            let store = VaultStore(directory: dir, pins: pins)
            try store.unlock(recoveryCode: m.code)
            XCTAssertTrue(store.needsAdoption, what)
            let before = snapshot(dir)
            XCTAssertThrowsError(try store.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone",
                                                 recoveryCode: m.code)) { XCTAssertEqual($0 as? VaultError, .newerFormat, what) }
            XCTAssertEqual(snapshot(dir), before, what)
            XCTAssertNil(pins.pins, what)
            XCTAssertTrue(store.needsAdoption, what)
        }

        let damaged: [(String, Data)] = [("text", Data("invented damage".utf8)), ("no bytes at all", Data()),
                                         ("a JSON list", Data("[]".utf8)), ("binary", Data([0xff, 0x00, 0x7b]))]
        for (what, bytes) in damaged {
            let dir = try copyFiles(m)
            let rotation = dir.appendingPathComponent("rotation.json")
            try bytes.write(to: rotation)
            let pins = MemoryPins()
            let store = VaultStore(directory: dir, pins: pins)
            try store.unlock(recoveryCode: m.code)
            let key = SoftwareRecipientKey()
            try store.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code)
            XCTAssertFalse(store.needsAdoption, what)
            XCTAssertEqual(pins.pins, VaultPins(current: try pin(of: dir), listSealed: true), what)
            XCTAssertEqual(VaultStore.entryKind(rotation), .absent, what)
            let kept = try names(dir).filter { $0.hasPrefix("rotation.damaged-") && $0.hasSuffix(".json") }
            XCTAssertEqual(kept.count, 1, what)
            XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent(kept.first ?? "")), bytes, what)
            let opened = VaultStore(directory: dir, pins: pins)
            try opened.unlock(with: key, deviceID: "phone-b")
            XCTAssertEqual(opened.items.map(\.title), titles, what)
        }

        // This version's own journal, carried with the copy: replaced.
        let dir = try copyFiles(m)
        XCTAssertEqual(VaultStore.entryKind(dir.appendingPathComponent("rotation.json")), .file)
        let pins = MemoryPins()
        let store = VaultStore(directory: dir, pins: pins)
        try store.unlock(recoveryCode: m.code)
        try store.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code)
        XCTAssertEqual(VaultStore.entryKind(dir.appendingPathComponent("rotation.json")), .absent)
        XCTAssertFalse(try names(dir).contains { $0.hasPrefix("rotation.damaged-") })

        // The name: the date and time where the phone is, made unique.
        let instant = Date(timeIntervalSince1970: 1_796_340_600)           // 23:30 on 3 December by UTC
        let utc = try XCTUnwrap(TimeZone(secondsFromGMT: 0))
        XCTAssertEqual(VaultStore.damagedJournalName(instant, in: utc) { _ in false }, "rotation.damaged-2026-12-03-233000.json")
        XCTAssertEqual(VaultStore.damagedJournalName(instant, in: try XCTUnwrap(TimeZone(secondsFromGMT: 3600))) { _ in false },
                       "rotation.damaged-2026-12-04-003000.json")
        let taken: Set = ["rotation.damaged-2026-12-03-233000.json", "rotation.damaged-2026-12-03-233000-2.json"]
        XCTAssertEqual(VaultStore.damagedJournalName(instant, in: utc) { taken.contains($0) },
                       "rotation.damaged-2026-12-03-233000-3.json")
    }

    /// §6 test 9: a copy at the highest key number is refused as a first
    /// open, and a vault there refuses every key change, without a crash.
    func testAVaultAtTheHighestKeyNumberIsRefusedWithoutACrash() throws {
        let m = try made()
        let dir = try copyFiles(m)
        let real = try header(dir)
        let code = try XCTUnwrap(real.wraps.first { $0.kind == KeyWrap.recovery })
        let top = VaultKeys(vaultID: real.vaultID, epoch: .max, root: SymmetricKey(size: .bits256))
        let device = SoftwareRecipientKey()
        var h = real
        h.epoch = top.epoch
        h.commitment = top.commitment
        h.wraps = [try Wrap.wrap(top, to: code.recipientPublicKey, kind: KeyWrap.recovery, memberID: code.memberID, name: code.name),
                   try Wrap.wrap(top, to: device.publicKey, kind: KeyWrap.device, memberID: "phone-a", name: "Test phone")]
        try VaultStore.sealed(h, keys: top).bytes.write(to: dir.appendingPathComponent("header.json"))
        try JSONEncoder().encode([String]()).write(to: dir.appendingPathComponent("items.json"))
        let atLimit = VaultError.unsupported("this vault's key number is at its limit")

        XCTAssertThrowsError(try VaultStore(directory: dir, pins: MemoryPins()).unlock(recoveryCode: m.code)) {
            XCTAssertEqual($0 as? VaultError, atLimit)
        }
        let pins = MemoryPins()
        pins.pins = VaultPins(current: try pin(of: dir), listSealed: true)
        let store = VaultStore(directory: dir, pins: pins)
        try store.unlock(with: device, deviceID: "phone-a")
        let before = snapshot(dir)
        XCTAssertThrowsError(try store.removeOpeners(["phone-a"])) { XCTAssertEqual($0 as? VaultError, atLimit) }
        XCTAssertThrowsError(try store.rekeyDevice(SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "x", replacing: ["phone-a"])) {
            XCTAssertEqual($0 as? VaultError, atLimit)
        }
        XCTAssertEqual(snapshot(dir), before)
        XCTAssertEqual(pins.pins, VaultPins(current: try pin(of: dir), listSealed: true))
        // Its backup cannot be restored: the restore is a first open too.
        let data = try store.makeBackup(recoveryCodes: [m.code], phoneName: "p", appVersion: "t").data
        let parent = try newParent()
        XCTAssertThrowsError(try restore(data, m.code, into: parent.appendingPathComponent("Vault"))) {
            XCTAssertEqual($0 as? VaultError, atLimit)
        }
        XCTAssertEqual(try names(parent), [])
    }

    // MARK: Pins that cannot be read (review V4)

    /// §6 test 6: on the phone that holds the live vault, a pin that cannot
    /// be read refuses a restore and every open, and nothing is set aside.
    func testAPinThatCannotBeReadRefusesRestoreAndOpens() throws {
        let m = try made()
        let data = try backup(m)
        try m.store.save(VaultItem(title: "Saved after the backup"))
        m.store.lock()
        m.pins.failRead = true
        let before = snapshot(m.dir), pinsBefore = m.pins.pins
        XCTAssertThrowsError(try restore(data, m.code, into: m.dir, pins: m.pins)) { XCTAssertEqual($0 as? VaultError, .pinUnreadable) }
        XCTAssertThrowsError(try VaultStore(directory: m.dir, pins: m.pins).unlock(recoveryCode: m.code)) {
            XCTAssertEqual($0 as? VaultError, .pinUnreadable)
        }
        XCTAssertThrowsError(try VaultStore(directory: m.dir, pins: m.pins).unlock(with: m.key, deviceID: "phone-a")) {
            XCTAssertEqual($0 as? VaultError, .pinUnreadable)
        }
        XCTAssertEqual(snapshot(m.dir), before)
        XCTAssertEqual(m.pins.pins, pinsBefore)
        XCTAssertEqual(VaultBackup.setAsideFolders(besides: [m.dir]), [])

        m.pins.failRead = false
        let store = VaultStore(directory: m.dir, pins: m.pins)
        try store.unlock(recoveryCode: m.code)
        XCTAssertFalse(store.needsAdoption)
        XCTAssertEqual(store.items.count, 4)
    }

    /// The Keychain pin store: nothing stored is no pin; a record that does
    /// not decode is "cannot read", never no pin; a pin stored before the
    /// restore mark existed still decodes, and one without it is stored as
    /// before.
    func testAStoredPinIsReadOrRefusedNeverGuessed() throws {
        XCTAssertNil(try KeychainPinStore.decode(nil))
        XCTAssertThrowsError(try KeychainPinStore.decode(Data("not a pin".utf8))) { XCTAssertEqual($0 as? VaultError, .pinUnreadable) }
        let pin = VaultPin(vaultID: Data(repeating: 7, count: 16), epoch: 3, commitment: Data(repeating: 9, count: 32))
        let old = #"{"current":{"vaultID":"BwcHBwcHBwcHBwcHBwcHBw==","epoch":3,"commitment":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="},"listSealed":true}"#
        XCTAssertEqual(try KeychainPinStore.decode(Data(old.utf8)), VaultPins(current: pin, listSealed: true))
        let encoded = try JSONEncoder().encode(VaultPins(current: pin, pending: pin, listSealed: true))
        XCTAssertNil(String(decoding: encoded, as: UTF8.self).range(of: "restoring"))
        let marked = VaultPins(current: pin, pending: pin, listSealed: true, restoring: true)
        XCTAssertEqual(try KeychainPinStore.decode(try JSONEncoder().encode(marked)), marked)
    }

    // MARK: A restore that fails (review V5, V11)

    /// §6 test 7: a restore that fails at any step after the first folder
    /// was set aside puts everything back: each carried copy in its place,
    /// byte for byte, no staging or set-aside folder, and the pin as it was.
    func testARestoreThatFailsAfterTheSetAsidePutsEverythingBack() throws {
        let m = try made()
        let data = try backup(m)
        defer { VaultBackup.failRestoreAt = nil }
        for step in [VaultBackup.RestoreStep.setAside(1), .pinSave, .rename, .open] {
            let parent = try newParent()
            let dir = parent.appendingPathComponent("Vault"), earlier = parent.appendingPathComponent("Earlier")
            try FileManager.default.copyItem(at: m.dir, to: dir)
            try FileManager.default.copyItem(at: m.dir, to: earlier)
            let before = [snapshot(dir), snapshot(earlier)]
            let pins = MemoryPins()
            VaultBackup.failRestoreAt = step
            XCTAssertThrowsError(try VaultBackup.restore(data, recoveryCode: m.code, into: dir, otherVaultFolders: [earlier], pins: pins,
                                                         currentDeviceKey: nil, deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "x"), "\(step)")
            VaultBackup.failRestoreAt = nil
            XCTAssertEqual(try names(parent), ["Earlier", "Vault"], "\(step)")
            XCTAssertEqual([snapshot(dir), snapshot(earlier)], before, "\(step)")
            XCTAssertNil(pins.pins, "\(step)")
        }

        // With a pin for another vault (its files gone) and headerless files
        // in the way; and with the pin's save refused for real.
        let other = try pin(of: try made().dir)
        for step in [VaultBackup.RestoreStep.setAside(0), .pinSave, .rename, .open, nil] {
            let parent = try newParent()
            let dir = parent.appendingPathComponent("Vault")
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try Data("[]".utf8).write(to: dir.appendingPathComponent("items.json"))
            let pins = MemoryPins()
            pins.pins = VaultPins(current: other, listSealed: true)
            pins.failSave = step == nil
            VaultBackup.failRestoreAt = step
            XCTAssertThrowsError(try restore(data, m.code, into: dir, pins: pins, acceptWarning: true), "\(String(describing: step))")
            VaultBackup.failRestoreAt = nil
            XCTAssertEqual(try names(parent), ["Vault"])
            XCTAssertEqual(snapshot(dir), ["items.json": Data("[]".utf8)])
            XCTAssertEqual(pins.pins, VaultPins(current: other, listSealed: true))
        }

        // Nothing stopped: it goes through, and the set-aside folders are
        // listed where they are.
        let parent = try newParent()
        let dir = parent.appendingPathComponent("Vault"), earlier = parent.appendingPathComponent("Earlier")
        try FileManager.default.copyItem(at: m.dir, to: dir)
        try FileManager.default.copyItem(at: m.dir, to: earlier)
        let r = try VaultBackup.restore(data, recoveryCode: m.code, into: dir, otherVaultFolders: [earlier], pins: MemoryPins(),
                                        currentDeviceKey: nil, deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "x")
        XCTAssertEqual(Set(VaultBackup.setAsideFolders(besides: [dir, earlier])), Set(r.setAside))
        XCTAssertEqual(r.setAside.count, 2)
    }

    /// §6 test 8: a folder in the way that cannot be listed refuses the
    /// restore; it is never taken for empty, and nothing is removed.
    func testARestoreOverAFolderThatCannotBeListedIsRefused() throws {
        let m = try made()
        let data = try backup(m)
        let parent = try newParent()
        let dir = parent.appendingPathComponent("Vault")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try Data("[]".utf8).write(to: dir.appendingPathComponent("items.json"))
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: dir.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path) }
        let pins = MemoryPins()
        XCTAssertThrowsError(try restore(data, m.code, into: dir, pins: pins)) { XCTAssertEqual($0 as? VaultError, .unreadable) }
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path)
        XCTAssertEqual(try names(parent), ["Vault"])
        XCTAssertEqual(snapshot(dir), ["items.json": Data("[]".utf8)])
        XCTAssertNil(pins.pins)
    }

    /// Review V11: the restored folder holds the restored vault only, not
    /// the backup's header and logins as "previous" files.
    func testARestoredFolderHoldsNoPreviousFilesFromTheBackup() throws {
        let m = try made()
        let dir = temporaryDirectory()
        _ = try restore(try backup(m), m.code, into: dir)
        XCTAssertEqual(Set(snapshot(dir).keys).subtracting(["header.json", "items.json"]).filter { !$0.hasPrefix("attachments/") }, [])
    }

    /// §6 test 13: the warning, when this phone's pin has a key change
    /// pending for the same vault.
    func testTheWarningWhenThePhonesPinHasAChangePending() throws {
        let m = try made()
        let atZero = try backup(m)
        _ = try stoppedChange(m)
        let pending = try XCTUnwrap(m.pins.pins)
        XCTAssertEqual(pending.current.epoch, 0)
        XCTAssertEqual(pending.pending?.epoch, 1)
        let store = VaultStore(directory: m.dir, pins: m.pins)
        try store.unlock(with: m.key, deviceID: "phone-a")                   // carries the change out
        let atOne = try store.makeBackup(recoveryCodes: [m.code], phoneName: "p", appVersion: "t").data
        let (elsewhere, _) = try restore(atZero, m.code)                        // the same vault, number 1, another key
        let otherAtOne = try elsewhere.makeBackup(recoveryCodes: [m.code], phoneName: "p", appVersion: "t").data

        let pins = MemoryPins()
        pins.pins = pending
        XCTAssertEqual(VaultBackup.warning(for: try VaultBackup.check(atZero, recoveryCode: m.code), pins: pins), .olderThanThisPhone)
        XCTAssertNil(VaultBackup.warning(for: try VaultBackup.check(atOne, recoveryCode: m.code), pins: pins))
        XCTAssertEqual(VaultBackup.warning(for: try VaultBackup.check(otherAtOne, recoveryCode: m.code), pins: pins), .olderThanThisPhone)
        XCTAssertThrowsError(try restore(atZero, m.code, pins: pins)) { XCTAssertEqual($0 as? VaultError, .olderThanThisPhone) }
        XCTAssertEqual(pins.pins, pending)
    }

    // MARK: Size (review V9)

    /// §6 test 10: a backup at the size limit is made; one byte over is
    /// refused with a plain message before any file is read; a file larger
    /// than any backup is refused before it is parsed.
    func testABackupAtTheSizeLimitIsMadeAndOneOverIsRefusedPlainly() throws {
        let saved = VaultBackup.maxVaultBytes
        defer { VaultBackup.maxVaultBytes = saved }
        let m = try made(fileSize: 300_000)
        let snapshot = try XCTUnwrap(try m.store.backupSnapshot())
        let size = snapshot.itemsBytes.count + snapshot.files.reduce(0) { $0 + $1.1.count }
        VaultBackup.maxVaultBytes = size
        XCTAssertEqual(try VaultBackup.check(try backup(m), recoveryCode: m.code).files, 1)
        VaultBackup.maxVaultBytes = size - 1
        XCTAssertThrowsError(try backup(m)) {
            XCTAssertEqual($0 as? VaultError, .unsupported("the vault is too large to back up in one file on this phone"))
        }
        let tooLarge = Data(count: VaultBackup.maxFileBytes + 1)
        XCTAssertThrowsError(try VaultBackup.check(tooLarge, recoveryCode: m.code)) {
            XCTAssertEqual($0 as? VaultError, .unsupported("this backup is too large to open on this phone"))
        }
    }

    // MARK: Covers, seals and names (review V10)

    /// §6 test 11: a cover that lists one code twice, two entries to one
    /// public key, or nine entries is refused, even sealed by a code on it;
    /// so is a seal one byte short or long.
    func testACoverWithARepeatedOrNinthCodeOrASealOfTheWrongSizeIsRefused() throws {
        let m = try made()
        for i in 0..<8 { _ = try m.store.addRecoveryCode(name: "Code \(i)") }
        let snapshot = try XCTUnwrap(try m.store.backupSnapshot())
        let secret = try XCTUnwrap(RecoveryCode.parse(m.code))
        func file(_ codes: [KeyWrap]) throws -> Data {
            let manifest = VaultBackup.Manifest(madeAt: Date(), appVersion: "t", phoneName: "p", logins: snapshot.logins,
                                                files: snapshot.files.count, epoch: snapshot.keys.epoch)
            let unsealed = try VaultBackup.build(headerBytes: snapshot.headerBytes, codes: codes, itemsBytes: snapshot.itemsBytes,
                                                 files: snapshot.files, manifest: manifest, keys: snapshot.keys)
            var out = unsealed
            out.append(UInt8(codes.count))
            for _ in codes { out.append(VaultBackup.seal(unsealed, secret: secret, vaultID: snapshot.keys.vaultID)) }
            return out
        }
        let codes = snapshot.header.wraps.filter { $0.kind == KeyWrap.recovery }
        XCTAssertEqual(codes.count, 9)
        let code = try XCTUnwrap(codes.first { $0.memberID == "recovery" })
        let good = try file([code])
        XCTAssertEqual(try VaultBackup.check(good, recoveryCode: m.code).logins, 3)     // the harness makes a file that restores

        var twin = code
        twin.memberID = "recovery-twin"
        let invalid = VaultError.damaged("the backup's cover is not valid")
        for (what, cover) in [("the same entry twice", [code, code]), ("two entries to one key", [code, twin]), ("nine entries", codes)] {
            XCTAssertThrowsError(try VaultBackup.check(try file(cover), recoveryCode: m.code)) { XCTAssertEqual($0 as? VaultError, invalid, what) }
        }
        XCTAssertThrowsError(try VaultBackup.check(good.prefix(good.count - 1), recoveryCode: m.code)) {
            XCTAssertEqual($0 as? VaultError, .damaged("the backup file is cut short"))
        }
        XCTAssertThrowsError(try VaultBackup.check(good + Data([0]), recoveryCode: m.code)) {
            XCTAssertEqual($0 as? VaultError, .damaged("the backup file has extra data at the end"))
        }
    }

    /// Review V10: a code typed twice seals once; more than eight codes is a
    /// plain limit, not "wrong code".
    func testRepeatedCodesSealOnceAndMoreThanEightIsAPlainRefusal() throws {
        let m = try made()
        var codes = [m.code]
        for i in 0..<8 { codes.append(try m.store.addRecoveryCode(name: "Code \(i)")) }
        XCTAssertThrowsError(try m.store.makeBackup(recoveryCodes: codes, phoneName: "p", appVersion: "t")) {
            XCTAssertEqual($0 as? VaultError, .unsupported("a backup can be sealed by at most eight codes"))
        }
        let typedTwice = Array(repeating: m.code, count: 8) + [m.code.lowercased()]
        let once = try m.store.makeBackup(recoveryCodes: typedTwice, phoneName: "p", appVersion: "t").data
        XCTAssertEqual(try VaultBackup.check(once, recoveryCode: m.code).sealedBy.count, 1)
        let eight = try m.store.makeBackup(recoveryCodes: Array(codes.prefix(8)) + [codes[0]], phoneName: "p", appVersion: "t").data
        XCTAssertEqual(try VaultBackup.check(eight, recoveryCode: codes[7]).sealedBy.count, 8)
    }

    /// §6 test 12: two replacements on one day get different names, and the
    /// date in a name is the phone's own.
    func testTwoReplacementsOnOneDayGetDifferentNames() throws {
        let m = try made()
        var seen: [String] = []
        for _ in 0..<3 {
            _ = try m.store.replaceRecoveryCode()
            let names = m.store.wraps.filter { $0.kind == KeyWrap.recovery }.map(\.name)
            XCTAssertEqual(names.count, 1)
            XCTAssertTrue(names[0].hasPrefix("Recovery code, "))
            XCTAssertFalse(seen.contains(names[0]))
            seen += names
        }
        _ = try m.store.addRecoveryCode(name: "In the safe")
        _ = try m.store.addRecoveryCode(name: "In the safe")
        XCTAssertEqual(m.store.wraps.map(\.name).filter { $0.hasPrefix("In the safe") }, ["In the safe", "In the safe (2)"])

        // 23:30 on 3 December by UTC is already 4 December ten hours east,
        // and still 3 December five hours west.
        let instant = Date(timeIntervalSince1970: 1_796_340_600)
        XCTAssertEqual(VaultStore.datedCodeName(instant, in: try XCTUnwrap(TimeZone(secondsFromGMT: 0))), "Recovery code, 2026-12-03")
        XCTAssertEqual(VaultStore.datedCodeName(instant, in: try XCTUnwrap(TimeZone(secondsFromGMT: 10 * 3600))), "Recovery code, 2026-12-04")
        XCTAssertEqual(VaultStore.datedCodeName(instant, in: try XCTUnwrap(TimeZone(secondsFromGMT: -5 * 3600))), "Recovery code, 2026-12-03")

        XCTAssertEqual(VaultStore.uniqueName("A", among: []), "A")
        XCTAssertEqual(VaultStore.uniqueName("A", among: ["A"]), "A (2)")
        XCTAssertEqual(VaultStore.uniqueName("A", among: ["A (2)"]), "A (3)")
        XCTAssertEqual(VaultStore.uniqueName("A", among: ["A", "A (2)", "A (3)"]), "A (4)")
        XCTAssertEqual(VaultStore.uniqueName("A", among: ["AB", "A (x)", "A (1)"]), "A")
    }

    // MARK: The phone's own key with no pin (re-check W2)

    /// Re-check W2: with no pin, a vault whose list has a device entry made
    /// to the key this phone holds now is this phone's vault. A restore is
    /// refused as on a pinned phone, in any folder it is given, before
    /// anything is read or moved, and so is a header that cannot be read.
    /// A key on no list leaves the restore as it was; after it, the vault in
    /// place lists the restore's own key, which is what the app's launch
    /// check looks for before it makes that key the phone's.
    func testARestoreIsRefusedOverAVaultThePhonesOwnKeyOpensWithNoPin() throws {
        let m = try made()
        let data = try backup(m)
        try m.store.save(VaultItem(title: "Saved after the backup"))
        m.store.lock()
        let phoneKey = m.key.publicKey
        let noPin = MemoryPins()
        let before = snapshot(m.dir)

        XCTAssertEqual(VaultBackup.listing(of: phoneKey, in: [m.dir]), .listed(memberID: "phone-a"))
        XCTAssertThrowsError(try VaultBackup.checkRestorable(into: m.dir, pins: noPin, currentDeviceKey: phoneKey)) {
            XCTAssertEqual($0 as? VaultError, .alreadyExists)
        }
        XCTAssertThrowsError(try restore(data, m.code, into: m.dir, pins: noPin, currentDeviceKey: phoneKey)) {
            XCTAssertEqual($0 as? VaultError, .alreadyExists)
        }
        // The vault in the other folder the app knows.
        let parent = try newParent()
        let dir = parent.appendingPathComponent("Vault")
        XCTAssertThrowsError(try VaultBackup.checkRestorable(into: dir, otherVaultFolders: [m.dir], pins: noPin,
                                                             currentDeviceKey: phoneKey)) {
            XCTAssertEqual($0 as? VaultError, .alreadyExists)
        }
        XCTAssertThrowsError(try VaultBackup.restore(data, recoveryCode: m.code, into: dir, otherVaultFolders: [m.dir], pins: noPin,
                                                     currentDeviceKey: phoneKey, deviceKey: SoftwareRecipientKey(),
                                                     deviceID: "phone-b", deviceName: "Second phone")) {
            XCTAssertEqual($0 as? VaultError, .alreadyExists)
        }
        // A header that cannot be read: it cannot be shown that the key is
        // not on it.
        let path = m.dir.appendingPathComponent("header.json").path
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path) }
        XCTAssertEqual(VaultBackup.listing(of: phoneKey, in: [m.dir]), .unknown)
        XCTAssertThrowsError(try restore(data, m.code, into: m.dir, pins: noPin, currentDeviceKey: phoneKey)) {
            XCTAssertEqual($0 as? VaultError, .alreadyExists)
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path)

        XCTAssertEqual(snapshot(m.dir), before)
        XCTAssertEqual(try names(parent), [])
        XCTAssertEqual(VaultBackup.setAsideFolders(besides: [m.dir, dir]), [])
        XCTAssertNil(noPin.pins)
        // The live vault, with what was saved after the backup, still opens
        // with the phone's key.
        let live = VaultStore(directory: m.dir, pins: MemoryPins())
        try live.unlock(with: m.key, deviceID: "phone-a")
        XCTAssertEqual(live.items.count, 4)

        // A key on no list, as on a phone set up from a device backup: the
        // carried copy is set aside as before, and the vault in place lists
        // the restore's key.
        let other = SoftwareRecipientKey().publicKey
        XCTAssertEqual(VaultBackup.listing(of: other, in: [m.dir]), .notListed)
        let copyParent = try newParent()
        let copy = copyParent.appendingPathComponent("Vault")
        try FileManager.default.copyItem(at: m.dir, to: copy)
        let restoreKey = SoftwareRecipientKey()
        let (restored, _) = try restore(data, m.code, into: copy, key: restoreKey, currentDeviceKey: other)
        XCTAssertEqual(restored.items.count, 3)
        XCTAssertEqual(VaultBackup.setAsideFolders(besides: [copy]).count, 1)
        XCTAssertEqual(VaultBackup.listing(of: restoreKey.publicKey, in: [copy]), .listed(memberID: "phone-b"))
        // A plain file at a vault's path holds no header; nothing at all is
        // no list.
        let plain = copyParent.appendingPathComponent("Earlier")
        try Data("invented".utf8).write(to: plain)
        XCTAssertEqual(VaultBackup.listing(of: phoneKey, in: [plain, copyParent.appendingPathComponent("Nowhere")]), .notListed)
    }

    // MARK: A damaged key-change file (re-check W3)

    /// Re-check W3: bytes at `rotation.json` that are not a JSON object are
    /// damage, not a newer format. The vault opens under the header on
    /// disk; a backup is made and is faithful; item saves and key changes
    /// are refused as damage, never as "update the app"; deleting the vault
    /// is allowed; the file is never carried out, removed or overwritten.
    /// The way out, end to end: a checked backup, the vault deleted, the
    /// backup restored. A JSON object this version does not read stays a
    /// newer format, and all of those are refused as before.
    func testADamagedKeyChangeFileAllowsABackupAndDeletionAndNothingElse() throws {
        let damage: [(String, Data)] = [("text", Data("invented damage".utf8)), ("no bytes at all", Data()),
                                        ("a JSON list", Data("[1,2]".utf8)), ("binary", Data([0xff, 0x00, 0x7b]))]
        for (what, bytes) in damage {
            let m = try made()
            let titles = m.store.items.map(\.title)
            m.store.lock()
            let rotation = m.dir.appendingPathComponent("rotation.json")
            try bytes.write(to: rotation)
            let before = snapshot(m.dir), pinsBefore = m.pins.pins
            let store = VaultStore(directory: m.dir, pins: m.pins)
            try store.unlock(with: m.key, deviceID: "phone-a")
            XCTAssertTrue(store.keyChangeFileDamaged, what)
            XCTAssertFalse(store.writeBlocked, what)
            XCTAssertEqual(store.items.map(\.title), titles, what)
            XCTAssertEqual(snapshot(m.dir), before, what)

            for (name, call) in writers(code: m.code) where name != "makeBackup" && name != "destroy" {
                XCTAssertThrowsError(try call(store), "\(name): \(what)") { error in
                    // Not open for adoption, and a vault is there: those two
                    // are refused for their own reasons.
                    guard name != "create", name != "adopt" else { return }
                    XCTAssertEqual(error as? VaultError, .keyChangeFileDamaged, "\(name): \(what)")
                }
                XCTAssertEqual(snapshot(m.dir), before, "\(name): \(what)")
                XCTAssertEqual(m.pins.pins, pinsBefore, "\(name): \(what)")
            }

            let data = try store.makeBackup(recoveryCodes: [m.code], phoneName: "p", appVersion: "t").data
            XCTAssertEqual(try VaultBackup.check(data, recoveryCode: m.code).logins, titles.count, what)
            XCTAssertEqual(snapshot(m.dir), before, what)

            // Found again at the next launch, from the code too, and by the
            // read-only reader; the file as it was.
            let again = VaultStore(directory: m.dir, pins: m.pins)
            try again.unlock(recoveryCode: m.code)
            XCTAssertTrue(again.keyChangeFileDamaged, what)
            XCTAssertFalse(again.needsAdoption, what)
            try VaultStore(directory: m.dir, readOnly: true, pins: m.pins).unlock(with: m.key)
            XCTAssertEqual(try Data(contentsOf: rotation), bytes, what)
            XCTAssertEqual(snapshot(m.dir), before, what)
            XCTAssertEqual(m.pins.pins, pinsBefore, what)

            // The way out.
            try store.destroy()
            XCTAssertEqual(VaultStore.entryKind(m.dir), .absent, what)
            XCTAssertNil(m.pins.pins, what)
            let (restored, _) = try restore(data, m.code, into: m.dir, pins: m.pins)
            XCTAssertFalse(restored.keyChangeFileDamaged, what)
            XCTAssertEqual(restored.items.map(\.title), titles, what)
            try restored.save(VaultItem(title: "Saved after the way out"))
            XCTAssertEqual(VaultStore.entryKind(rotation), .absent, what)
        }

        // A JSON object that is not a journal this version reads.
        let m = try made()
        m.store.lock()
        try Data(#"{"journalFormat":2}"#.utf8).write(to: m.dir.appendingPathComponent("rotation.json"))
        let before = snapshot(m.dir), pinsBefore = m.pins.pins
        let store = VaultStore(directory: m.dir, pins: m.pins)
        try store.unlock(with: m.key, deviceID: "phone-a")
        XCTAssertTrue(store.writeBlocked)
        XCTAssertFalse(store.keyChangeFileDamaged)
        for (name, call) in writers(code: m.code) {
            XCTAssertThrowsError(try call(store), name) { error in
                guard ["save", "removeOpeners", "makeBackup", "destroy"].contains(name) else { return }
                XCTAssertEqual(error as? VaultError, .newerFormat, name)
            }
            XCTAssertEqual(snapshot(m.dir), before, name)
            XCTAssertEqual(m.pins.pins, pinsBefore, name)
        }
    }

    // MARK: Putting a set-aside copy back (re-check W5)

    /// Re-check W5: a restore stopped between its set-aside and its rename
    /// leaves no vault in place and the copy beside it. The copy is put back
    /// only when nothing at all is in its place, byte for byte, and then
    /// opens as any vault found there does. Anything in its place refuses
    /// it and nothing moves or is deleted; a name that is not a set-aside
    /// one of the folders given is refused.
    func testASetAsideCopyIsPutBackOnlyWhenNothingIsInItsPlace() throws {
        let m = try made()
        m.store.lock()
        let parent = try newParent()
        let dir = parent.appendingPathComponent("Vault"), earlier = parent.appendingPathComponent("Earlier")
        let aside = parent.appendingPathComponent("Vault.aside-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.copyItem(at: m.dir, to: aside)
        let contents = snapshot(aside)
        XCTAssertEqual(VaultBackup.setAsideFolders(besides: [dir, earlier]), [aside])

        let inTheWay: [(String, () throws -> Void)] = [
            ("a vault", { try FileManager.default.copyItem(at: m.dir, to: dir) }),
            ("an empty folder", { try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false) }),
            ("a plain file", { try Data("invented".utf8).write(to: dir) }),
        ]
        for (what, make) in inTheWay {
            try make()
            let there = snapshot(dir), kind = VaultStore.entryKind(dir)
            XCTAssertThrowsError(try VaultBackup.putBack(aside, besides: [dir, earlier], pins: m.pins)) {
                XCTAssertEqual($0 as? VaultError, .alreadyExists, what)
            }
            XCTAssertEqual(snapshot(aside), contents, what)
            XCTAssertEqual(snapshot(dir), there, what)
            XCTAssertEqual(VaultStore.entryKind(dir), kind, what)
            try FileManager.default.removeItem(at: dir)
        }

        // Not a set-aside copy of the folders given, or not there at all.
        XCTAssertThrowsError(try VaultBackup.putBack(aside, besides: [earlier], pins: m.pins)) { XCTAssertEqual($0 as? VaultError, .notFound) }
        let stranger = parent.appendingPathComponent("Other.aside-1234", isDirectory: true)
        try FileManager.default.createDirectory(at: stranger, withIntermediateDirectories: false)
        XCTAssertThrowsError(try VaultBackup.putBack(stranger, besides: [dir, earlier], pins: m.pins)) { XCTAssertEqual($0 as? VaultError, .notFound) }
        XCTAssertThrowsError(try VaultBackup.putBack(parent.appendingPathComponent("Vault.aside-gone"), besides: [dir], pins: m.pins)) {
            XCTAssertEqual($0 as? VaultError, .notFound)
        }
        XCTAssertEqual(try names(parent), [aside.lastPathComponent, "Other.aside-1234"].sorted())

        // Nothing in its place: put back, byte for byte.
        XCTAssertEqual(try VaultBackup.putBack(aside, besides: [dir, earlier], pins: m.pins), dir)
        XCTAssertEqual(snapshot(dir), contents)
        XCTAssertEqual(VaultStore.entryKind(aside), .absent)
        XCTAssertEqual(VaultBackup.setAsideFolders(besides: [dir, earlier]), [])

        // It opens as any vault found there does: with this phone's pin and
        // key, and on a phone with no pin, from the code as a first open.
        let store = VaultStore(directory: dir, pins: m.pins)
        try store.unlock(with: m.key, deviceID: "phone-a")
        XCTAssertEqual(store.items.count, 3)
        let elsewhere = VaultStore(directory: dir, pins: MemoryPins())
        try elsewhere.unlock(recoveryCode: m.code)
        XCTAssertTrue(elsewhere.needsAdoption)
    }

    // MARK: The hardening re-check (X2, X3, X6, X7, X8; probes P1-P6)

    /// Hardening re-check X2 (probe P1): a copy whose key change stopped
    /// after its logins were replaced, with damaged bytes at
    /// `rotation.json`. An adoption moves those bytes aside and stops before
    /// its own journal is written. The next first open from the code still
    /// reads the logins kept beside them, under the same key, writing
    /// nothing; an adoption then completes, and the bytes stay where they
    /// were moved.
    func testAnAdoptionStoppedAfterSettingDamagedBytesAsideLeavesTheCopyOpenable() throws {
        let m = try made()
        let titles = m.store.items.map(\.title)
        _ = try m.store.addRecoveryCode(name: "Extra")
        let extraID = try XCTUnwrap(m.store.wraps.last { $0.kind == KeyWrap.recovery }?.memberID)
        m.store.failKeyChangeAt = .header
        XCTAssertThrowsError(try m.store.removeOpeners([extraID]))
        m.store.failKeyChangeAt = nil
        m.store.lock()
        let dir = try copyFiles(m)
        let rotation = dir.appendingPathComponent("rotation.json")
        let damage = Data("invented damage".utf8)
        try damage.write(to: rotation)

        let pins = MemoryPins()
        let first = VaultStore(directory: dir, pins: pins)
        try first.unlock(recoveryCode: m.code)
        XCTAssertTrue(first.needsAdoption)
        XCTAssertEqual(first.items.map(\.title), titles)
        first.failKeyChangeAt = .journal
        XCTAssertThrowsError(try first.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone",
                                             recoveryCode: m.code))
        XCTAssertEqual(VaultStore.entryKind(rotation), .absent)
        let kept = try names(dir).filter { $0.hasPrefix("rotation.damaged-") }
        XCTAssertEqual(kept.count, 1)
        let keptURL = dir.appendingPathComponent(try XCTUnwrap(kept.first))
        XCTAssertEqual(try Data(contentsOf: keptURL), damage)
        XCTAssertNil(pins.pins)
        let before = snapshot(dir)

        // The next launch: a first open from the code, with every login.
        let next = VaultStore(directory: dir, pins: pins)
        try next.unlock(recoveryCode: m.code)
        XCTAssertTrue(next.needsAdoption)
        XCTAssertEqual(next.items.map(\.title), titles)
        XCTAssertEqual(snapshot(dir), before)
        XCTAssertNil(pins.pins)

        // Adopted from there: the new key opens it with the same logins.
        let key = SoftwareRecipientKey()
        try next.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code)
        XCTAssertEqual(pins.pins, VaultPins(current: try pin(of: dir), listSealed: true))
        let opened = VaultStore(directory: dir, pins: pins)
        try opened.unlock(with: key, deviceID: "phone-b")
        XCTAssertEqual(opened.items.map(\.title), titles)
        XCTAssertEqual(try Data(contentsOf: keptURL), damage)
    }

    /// Hardening re-check X3 (probe P2): a header whose `format` is above
    /// this version's and which does not decode as this version's header
    /// (a required field renamed or dropped) is a newer vault, not a damaged
    /// one, on a phone that knows it and on one with no pin: refused before
    /// any key is used, never deleted, never replaced by a new vault, and
    /// never set aside by a restore. A store that read this version's
    /// header earlier sees it as newer once it reads again. A header whose
    /// `format` is missing or not a whole number stays damaged.
    func testANewerHeaderThatDoesNotDecodeHereIsStillANewerVault() throws {
        let m = try made()
        let data = try backup(m)
        m.store.lock()
        let newer = VaultError.newerFormat
        let changes: [(String, (inout [String: Any]) -> Void)] = [
            ("a required field renamed", { $0["commitment2"] = $0["commitment"]; $0["commitment"] = nil }),
            ("a required field dropped", { $0["wraps"] = nil }),
            ("nothing but the format kept", { top in top = ["format": 0, "keyWraps": [1, 2]] }),
        ]
        // The next format, and format 2 with a field renamed as the review's
        // probe wrote it.
        let formats = Set([VaultStore.newestFormat + 1, 2]).sorted()
        let cases: [(String, (inout [String: Any]) -> Void, Int)] = changes.flatMap { c in formats.map { ("\(c.0), format \($0)", c.1, $0) } }
        for (what, change, format) in cases {
            let dir = try copyFiles(m)
            let known = MemoryPins()
            known.pins = m.pins.pins
            let early = VaultStore(directory: dir, pins: known)
            XCTAssertFalse(early.madeByNewerVersion, what)
            try editHeader(dir) { top in
                change(&top)
                top["format"] = format
            }
            XCTAssertThrowsError(try header(dir), what)           // not a header this version decodes
            early.reload()
            XCTAssertTrue(early.madeByNewerVersion, what)
            let before = snapshot(dir)

            for (who, pins) in [("a phone that knows it", known), ("a phone with no pin", MemoryPins())] {
                let label = "\(what), \(who)"
                let pinsBefore = pins.pins
                let store = VaultStore(directory: dir, pins: pins)
                XCTAssertTrue(store.madeByNewerVersion, label)
                XCTAssertTrue(store.exists, label)
                let key = CountingKey(m.key)
                XCTAssertThrowsError(try store.unlock(with: key, deviceID: "phone-a"), label) { XCTAssertEqual($0 as? VaultError, newer, label) }
                XCTAssertThrowsError(try store.unlock(with: key), label) { XCTAssertEqual($0 as? VaultError, newer, label) }
                XCTAssertThrowsError(try VaultStore(directory: dir, readOnly: true, pins: pins).unlock(with: key), label) {
                    XCTAssertEqual($0 as? VaultError, newer, label)
                }
                XCTAssertEqual(key.uses, 0, label)
                XCTAssertThrowsError(try store.unlock(recoveryCode: m.code), label) { XCTAssertEqual($0 as? VaultError, newer, label) }
                XCTAssertFalse(store.needsAdoption, label)
                XCTAssertThrowsError(try store.destroy(), label) { XCTAssertEqual($0 as? VaultError, newer, label) }
                XCTAssertThrowsError(try store.create(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone"), label) {
                    XCTAssertEqual($0 as? VaultError, .alreadyExists, label)
                }
                for current in [nil, m.key.publicKey] {
                    XCTAssertThrowsError(try VaultBackup.checkRestorable(into: dir, pins: pins, currentDeviceKey: current), label) {
                        XCTAssertEqual($0 as? VaultError, newer, label)
                    }
                    XCTAssertThrowsError(try restore(data, m.code, into: dir, pins: pins, acceptWarning: true, currentDeviceKey: current), label) {
                        XCTAssertEqual($0 as? VaultError, newer, label)
                    }
                }
                XCTAssertEqual(snapshot(dir), before, label)
                XCTAssertEqual(pins.pins, pinsBefore, label)
                XCTAssertEqual(VaultBackup.setAsideFolders(besides: [dir]), [], label)
            }
        }

        // No format, or one that is not a whole number: damage, as before.
        // A format below zero, which no version writes, is damage too (it
        // used to open); deleting it stays refused.
        let notAFormat: [(String, Any?)] = [("no format", nil), ("a format in text", "1"), ("a format with a fraction", 1.5),
                                            ("a format below zero", -1)]
        for (what, value) in notAFormat {
            let dir = try copyFiles(m)
            try editHeader(dir) { $0["format"] = value }
            let store = VaultStore(directory: dir, pins: m.pins)
            XCTAssertFalse(store.madeByNewerVersion, what)
            let key = CountingKey(m.key)
            XCTAssertThrowsError(try store.unlock(with: key, deviceID: "phone-a"), what) {
                XCTAssertEqual($0 as? VaultError, .damaged("the vault's header is not valid"), what)
            }
            XCTAssertThrowsError(try store.unlock(recoveryCode: m.code), what) {
                XCTAssertEqual($0 as? VaultError, .damaged("the vault's header is not valid"), what)
            }
            XCTAssertEqual(key.uses, 0, what)
            if what == "a format below zero" {
                let before = snapshot(dir)
                XCTAssertThrowsError(try VaultStore(directory: dir, pins: m.pins).destroy(), what)
                XCTAssertEqual(snapshot(dir), before, what)
            }
        }
    }

    /// Hardening re-check, probe P5 (re-check W1): an adoption tried again
    /// in one session whose second try cannot record its pin (the save is
    /// refused) or cannot read it. Neither ends with the vault refused at
    /// the next launch as one this phone does not know: the code opens it,
    /// with every login, as this phone's vault when a pin names it and as a
    /// first open when none does, and an adoption from there completes.
    func testARetriedAdoptionWithThePinStoreFailingIsNeverRefusedAtTheNextLaunch() throws {
        let m = try made()
        let titles = m.store.items.map(\.title)
        m.store.lock()
        for mode in ["the pin's save refused", "the pin unreadable"] {
            let dir = try copyFiles(m)
            let pins = MemoryPins()
            let store = VaultStore(directory: dir, pins: pins)
            try store.unlock(recoveryCode: m.code)
            store.failKeyChangeAt = .header
            XCTAssertThrowsError(try store.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-b", deviceName: "New phone",
                                                 recoveryCode: m.code), mode)
            store.failKeyChangeAt = nil
            if mode == "the pin's save refused" { pins.failSave = true } else { pins.failRead = true }
            XCTAssertThrowsError(try store.adopt(deviceKey: SoftwareRecipientKey(), deviceID: "phone-c", deviceName: "New phone",
                                                 recoveryCode: m.code), mode)
            pins.failSave = false
            pins.failRead = false

            // The next launch.
            let next = VaultStore(directory: dir, pins: pins)
            XCTAssertNoThrow(try next.unlock(recoveryCode: m.code), mode)
            XCTAssertEqual(next.items.map(\.title), titles, mode)
            if let known = pins.pins {
                // The second try could not read the pin, so it changed
                // nothing; the first try's change, finished before it, is
                // recorded and opens as this phone's vault.
                XCTAssertEqual(mode, "the pin unreadable")
                XCTAssertEqual(known, VaultPins(current: try pin(of: dir), listSealed: true), mode)
                XCTAssertFalse(next.needsAdoption, mode)
                XCTAssertEqual(next.epoch, 1, mode)
            } else {
                // Nothing could be recorded: still a copy, opened as one.
                XCTAssertEqual(mode, "the pin's save refused")
                XCTAssertTrue(next.needsAdoption, mode)
                let key = SoftwareRecipientKey()
                try next.adopt(deviceKey: key, deviceID: "phone-d", deviceName: "New phone", recoveryCode: m.code)
                XCTAssertEqual(pins.pins, VaultPins(current: try pin(of: dir), listSealed: true), mode)
                XCTAssertNoThrow(try VaultStore(directory: dir, pins: pins).unlock(with: key, deviceID: "phone-d"), mode)
            }
            let again = VaultStore(directory: dir, pins: pins)
            XCTAssertNoThrow(try again.unlock(recoveryCode: m.code), mode)
            XCTAssertFalse(again.needsAdoption, mode)
        }
    }

    /// Hardening re-check X7: a restore's pending pin still recorded with
    /// no staging folder left to prove where the restore stopped. Leftover
    /// clearing no longer gets there by itself (the staging folder is kept
    /// until the pin is gone, `testAStoppedRestoreSurvivesALaunchThatCannotReadThePin`),
    /// so the state is made by hand, as something outside this code could
    /// leave it. A copy set aside is not put back under that pin: the
    /// refusal says why, and nothing moves. A put-back clears what a stopped
    /// restore left first, so with the staging folder still there the pin
    /// goes and the copy goes back. A key change's pending pin never stops a
    /// put-back.
    func testAPutBackUnderAStaleRestorePinIsRefusedAndNothingMoves() throws {
        let m = try made()
        m.store.lock()
        let parent = try newParent()
        let dir = parent.appendingPathComponent("Vault", isDirectory: true)
        let aside = parent.appendingPathComponent("Vault.aside-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.copyItem(at: m.dir, to: aside)
        let contents = snapshot(aside)
        let staging = parent.appendingPathComponent("Vault.restoring-" + UUID().uuidString, isDirectory: true)
        let other = VaultPin(vaultID: Data(repeating: 7, count: 16), epoch: 1, commitment: Data(repeating: 9, count: 32))
        let stale = VaultPins(current: other, pending: other, listSealed: true, restoring: true)
        let pins = MemoryPins()
        pins.pins = stale

        // No staging folder: a launch proves nothing and clears nothing.
        VaultBackup.removeLeftovers(besides: [dir], pins: pins)
        XCTAssertEqual(pins.pins, stale)

        XCTAssertThrowsError(try VaultBackup.putBack(aside, besides: [dir], pins: pins)) {
            XCTAssertEqual($0 as? VaultError, .restoreUnfinished)
        }
        pins.failRead = true
        XCTAssertThrowsError(try VaultBackup.putBack(aside, besides: [dir], pins: pins)) {
            XCTAssertEqual($0 as? VaultError, .pinUnreadable)
        }
        pins.failRead = false
        XCTAssertEqual(VaultStore.entryKind(dir), .absent)
        XCTAssertEqual(snapshot(aside), contents)
        XCTAssertEqual(pins.pins, stale)
        XCTAssertEqual(try names(parent), [aside.lastPathComponent])

        // The staging folder still there (the launch's clean-up never ran):
        // the put-back clears it and the restore's pin, then goes ahead.
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        XCTAssertEqual(try VaultBackup.putBack(aside, besides: [dir], pins: pins), dir)
        XCTAssertNil(pins.pins)
        XCTAssertEqual(try names(parent), ["Vault"])
        XCTAssertEqual(snapshot(dir), contents)
        let opened = VaultStore(directory: dir, pins: pins)
        try opened.unlock(recoveryCode: m.code)
        XCTAssertTrue(opened.needsAdoption)                   // no pin: a first open, as any copy found here

        // A key change's pending pin: put back, and the phone's key opens it.
        let again = parent.appendingPathComponent("Vault.aside-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.moveItem(at: dir, to: again)
        pins.pins = VaultPins(current: try pin(of: m.dir), pending: other, listSealed: true)
        XCTAssertEqual(try VaultBackup.putBack(again, besides: [dir], pins: pins), dir)
        try VaultStore(directory: dir, pins: pins).unlock(with: m.key, deviceID: "phone-a")
        XCTAssertEqual(pins.pins, VaultPins(current: try pin(of: m.dir), listSealed: true))
    }

    /// Hardening re-check X6: what set a folder aside is written into it as
    /// it is set aside, and the folder is described by that. A restore that
    /// did not finish only while its pending pin is recorded or its vault
    /// never reached its place; a finished restore's copy, the move's, and
    /// one with no marker otherwise, each with its header's date and number
    /// of entries, read without a key. A stop between the rename and the
    /// marker's note is caught at the next launch. The marker does not go
    /// back with a folder put back, and is never written through a link.
    func testASetAsideFolderSaysWhatSetItAside() throws {
        let m = try made()
        let data = try backup(m)
        m.store.lock()
        let original = try header(m.dir)

        // A restore over a carried copy, finished.
        let parent = try newParent()
        let dir = parent.appendingPathComponent("Vault", isDirectory: true)
        try FileManager.default.copyItem(at: m.dir, to: dir)
        let carried = snapshot(dir)
        let pins = MemoryPins()
        _ = try restore(data, m.code, into: dir, pins: pins)
        let restoredPin = try pin(of: dir)
        var copies = VaultBackup.setAsideCopies(besides: [dir], pins: pins)
        XCTAssertEqual(copies.count, 1)
        let aside = try XCTUnwrap(copies.first).url
        XCTAssertEqual(copies.first?.origin, .finishedRestore)
        XCTAssertNotNil(copies.first?.setAsideAt)
        XCTAssertEqual(copies.first?.madeAt, original.createdAt)
        XCTAssertEqual(copies.first?.entries, original.wraps.count)
        XCTAssertEqual(copies.first?.placeIsEmpty, false)

        // Stopped between the rename and the note: the vault in place says
        // it finished, and the next launch writes that down.
        var marker = try XCTUnwrap(SetAsideMarker.read(in: aside))
        marker.finished = nil
        SetAsideMarker.write(marker, into: aside)
        XCTAssertEqual(VaultBackup.setAsideCopies(besides: [dir], pins: pins).first?.origin, .finishedRestore)
        VaultBackup.removeLeftovers(besides: [dir], pins: pins)
        XCTAssertEqual(SetAsideMarker.read(in: aside)?.finished, true)

        // The restored vault deleted: still an earlier copy, now with nothing in its place.
        try VaultStore(directory: dir, pins: pins).destroy()
        copies = VaultBackup.setAsideCopies(besides: [dir], pins: pins)
        XCTAssertEqual(copies.first?.origin, .finishedRestore)
        XCTAssertEqual(copies.first?.placeIsEmpty, true)
        // Put back: the marker does not go with it.
        XCTAssertEqual(try VaultBackup.putBack(aside, besides: [dir], pins: pins), dir)
        XCTAssertEqual(snapshot(dir), carried)

        // A restore that never reached its place: unfinished while its
        // pending pin is recorded and after it is cleared, and still after
        // a new vault is made in its place.
        let parent2 = try newParent()
        let dir2 = parent2.appendingPathComponent("Vault", isDirectory: true)
        let aside2 = parent2.appendingPathComponent("Vault.aside-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.copyItem(at: m.dir, to: aside2)
        SetAsideMarker.write(SetAsideMarker(reason: .restore, at: Date(), restoring: restoredPin), into: aside2)
        let pins2 = MemoryPins()
        pins2.pins = VaultPins(current: restoredPin, pending: restoredPin, listSealed: true, restoring: true)
        XCTAssertEqual(VaultBackup.setAsideCopies(besides: [dir2], pins: pins2).first?.origin, .unfinishedRestore)
        pins2.pins = nil
        XCTAssertEqual(VaultBackup.setAsideCopies(besides: [dir2], pins: pins2).first?.origin, .unfinishedRestore)
        let fresh = VaultStore(directory: dir2, pins: pins2)
        _ = try fresh.create(deviceKey: SoftwareRecipientKey(), deviceID: "phone-n", deviceName: "New phone")
        copies = VaultBackup.setAsideCopies(besides: [dir2], pins: pins2)
        XCTAssertEqual(copies.first?.origin, .unfinishedRestore)
        XCTAssertEqual(copies.first?.placeIsEmpty, false)
        VaultBackup.removeLeftovers(besides: [dir2], pins: pins2)
        XCTAssertNil(SetAsideMarker.read(in: aside2)?.finished)

        // The move to the shared folder, over something that is not a vault.
        let root = temporaryDirectory()
        let old = root.appendingPathComponent("app/Vault"), new = root.appendingPathComponent("group/Vault")
        try FileManager.default.createDirectory(at: old.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: m.dir, to: old)
        try FileManager.default.createDirectory(at: new, withIntermediateDirectories: true)
        try Data("invented".utf8).write(to: new.appendingPathComponent("stray.txt"))
        XCTAssertEqual(VaultMigration.move(from: old, to: new), .moved)
        copies = VaultBackup.setAsideCopies(besides: [new], pins: MemoryPins())
        XCTAssertEqual(copies.count, 1)
        XCTAssertEqual(copies.first?.origin, .move)
        XCTAssertNotNil(copies.first?.setAsideAt)
        XCTAssertNil(copies.first?.madeAt)
        XCTAssertNil(copies.first?.entries)
        XCTAssertEqual(withoutMarker(snapshot(try XCTUnwrap(copies.first).url)), ["stray.txt": Data("invented".utf8)])

        // No marker (set aside before markers existed), and a plain file.
        let parent3 = try newParent()
        let dir3 = parent3.appendingPathComponent("Vault", isDirectory: true)
        try FileManager.default.copyItem(at: m.dir, to: parent3.appendingPathComponent("Vault.aside-a", isDirectory: true))
        try Data("invented".utf8).write(to: parent3.appendingPathComponent("Vault.aside-b"))
        copies = VaultBackup.setAsideCopies(besides: [dir3], pins: MemoryPins())
        XCTAssertEqual(copies.map(\.origin), [.unknown, .unknown])
        XCTAssertEqual(copies.map(\.entries), [original.wraps.count, nil])
        XCTAssertEqual(copies.map(\.placeIsEmpty), [true, true])

        // A link at a vault's path is set aside as a link; nothing is
        // written where it points.
        let parent4 = try newParent()
        let target = parent4.appendingPathComponent("Elsewhere", isDirectory: true)
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        let link = parent4.appendingPathComponent("Earlier")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        let r = try VaultBackup.restore(data, recoveryCode: m.code, into: parent4.appendingPathComponent("Vault"), otherVaultFolders: [link],
                                        pins: MemoryPins(), currentDeviceKey: nil, deviceKey: SoftwareRecipientKey(), deviceID: "phone-b",
                                        deviceName: "Second phone")
        XCTAssertEqual(r.setAside.count, 1)
        XCTAssertEqual(try names(target), [])
        XCTAssertEqual(VaultBackup.setAsideCopies(besides: [link], pins: MemoryPins()).first?.origin, .unknown)
    }

    /// Hardening re-check X8 (probe P4): an adoption, or a same-phone key
    /// change, stopped after its journal was written. The new key is on no
    /// list in place, but on the list of the pending change, which the
    /// vault's next open carries out: a key kept waiting for it is found
    /// there, read without a key. Once an open has carried the change out
    /// (here one by the phone's earlier key, which then no longer opens it)
    /// the key is on the list in place, and opens the vault. A change
    /// stopped before its journal lists it nowhere; damaged bytes, a newer
    /// version's journal, or a journal for another header are never carried
    /// out and list nothing; what cannot be read is never "not listed".
    func testAWaitingKeyIsFoundInAPendingChangeAndThenInPlace() throws {
        let m = try made()
        m.store.lock()
        for step in [VaultStore.KeyChangeStep.logins, .header, .journalRemoval] {
            for change in ["an adoption", "a new key on a phone with a pin"] {
                let what = "\(change), stopped before \(step)"
                let dir = try copyFiles(m)
                let pins = MemoryPins()
                let waiting = SoftwareRecipientKey()
                let s = VaultStore(directory: dir, pins: pins)
                if change == "an adoption" {
                    try s.unlock(recoveryCode: m.code)
                    s.failKeyChangeAt = step
                    XCTAssertThrowsError(try s.adopt(deviceKey: waiting, deviceID: "phone-b", deviceName: "New phone",
                                                     recoveryCode: m.code), what)
                } else {
                    pins.pins = m.pins.pins
                    try s.unlock(recoveryCode: m.code)
                    s.failKeyChangeAt = step
                    XCTAssertThrowsError(try s.rekeyDevice(waiting, deviceID: "phone-b", deviceName: "New phone",
                                                           replacing: ["phone-a"]), what)
                }
                s.failKeyChangeAt = nil
                s.lock()
                if step == .journalRemoval {
                    XCTAssertEqual(VaultBackup.listing(ofWaitingKey: waiting.publicKey, in: [dir]), .inPlace(memberID: "phone-b"), what)
                } else {
                    XCTAssertEqual(VaultBackup.listing(ofWaitingKey: waiting.publicKey, in: [dir]),
                                   .inPendingChange(memberID: "phone-b"), what)
                    XCTAssertEqual(VaultBackup.listing(of: waiting.publicKey, in: [dir]), .notListed, what)
                    // The phone's earlier key carries the change out, and is not on its list.
                    XCTAssertThrowsError(try VaultStore(directory: dir, pins: pins).unlock(with: m.key, deviceID: "phone-a"), what) {
                        XCTAssertEqual($0 as? VaultError, .wrongKey, what)
                    }
                    XCTAssertEqual(VaultBackup.listing(ofWaitingKey: waiting.publicKey, in: [dir]), .inPlace(memberID: "phone-b"), what)
                }
                let opened = VaultStore(directory: dir, pins: pins)
                try opened.unlock(with: waiting, deviceID: "phone-b")
                XCTAssertEqual(opened.items.count, 3, what)
                XCTAssertEqual(pins.pins, VaultPins(current: try pin(of: dir), listSealed: true), what)
            }
        }

        // Stopped before its journal: on no list.
        let dir = try copyFiles(m)
        let s = VaultStore(directory: dir, pins: MemoryPins())
        try s.unlock(recoveryCode: m.code)
        s.failKeyChangeAt = .journal
        let never = SoftwareRecipientKey()
        XCTAssertThrowsError(try s.adopt(deviceKey: never, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code))
        XCTAssertEqual(VaultBackup.listing(ofWaitingKey: never.publicKey, in: [dir]), .notListed)
        XCTAssertEqual(VaultBackup.listing(ofWaitingKey: m.key.publicKey, in: [dir]), .inPlace(memberID: "phone-a"))

        // A journal that is never carried out lists nothing.
        let stopped = try copyFiles(m)
        let t = VaultStore(directory: stopped, pins: MemoryPins())
        try t.unlock(recoveryCode: m.code)
        t.failKeyChangeAt = .logins
        let key = SoftwareRecipientKey()
        XCTAssertThrowsError(try t.adopt(deviceKey: key, deviceID: "phone-b", deviceName: "New phone", recoveryCode: m.code))
        let journalURL = stopped.appendingPathComponent("rotation.json")
        let journal = try Data(contentsOf: journalURL)
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: journal) as? [String: Any])
        json["fromHeaderHash"] = Data(count: 32).base64EncodedString()
        let otherHeader = try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
        json = try XCTUnwrap(JSONSerialization.jsonObject(with: journal) as? [String: Any])
        json["fromTheFuture"] = 1
        let withAField = try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
        for (what, bytes) in [("damaged bytes", Data("invented damage".utf8)), ("a journal for another header", otherHeader),
                              ("a journal with a field this version does not know", withAField)] {
            try bytes.write(to: journalURL)
            XCTAssertEqual(VaultBackup.listing(ofWaitingKey: key.publicKey, in: [stopped]), .notListed, what)
        }
        try journal.write(to: journalURL)
        XCTAssertEqual(VaultBackup.listing(ofWaitingKey: key.publicKey, in: [stopped]), .inPendingChange(memberID: "phone-b"))

        // What cannot be read: the journal, then the header.
        for name in ["rotation.json", "header.json"] {
            let path = stopped.appendingPathComponent(name).path
            try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: path)
            defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path) }
            XCTAssertEqual(VaultBackup.listing(ofWaitingKey: key.publicKey, in: [stopped]), .unknown, name)
            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path)
        }
    }
}
