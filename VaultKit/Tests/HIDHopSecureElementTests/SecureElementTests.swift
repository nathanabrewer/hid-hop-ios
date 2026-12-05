import CryptoKit
import XCTest
@testable import HIDHopSecureElement

private func hex(_ s: String) -> Data {
    let digits = Array(s.filter { !$0.isWhitespace })
    return Data(stride(from: 0, to: digits.count, by: 2).map { UInt8(String(digits[$0...$0 + 1]), radix: 16)! })
}

private let serial = hex("0123 a1b2c3d4e5f6 ee")
private let revision608B = hex("00006003")
private let configHash = Data((0..<32).map { UInt8(0xA0 + $0) })

/// A `CMD_SE_INFO_RESP` payload laid out as the document's table.
private func infoPayload(status: UInt8 = 0, flags: UInt8, revision: Data = revision608B, serial: Data = serial,
                         hash: Data = configHash, slot: UInt8 = 0xFF) -> Data {
    Data([status, flags]) + revision + serial + hash + Data([slot])
}

/// Flags of an unused ATECC608B: present, matches blank, random test pattern.
private let blankFlags: UInt8 = 0b10_1001

/// The two 35-byte payloads of a successful challenge or public-key answer.
private func parts(slot: UInt8, _ body: Data) -> (Data, Data) {
    (Data([0x00, slot, 0]) + body.prefix(32), Data([0x00, slot, 1]) + body.suffix(32))
}

/// Feed payloads to a fresh assembler; the step each one produced.
private func assemble(_ payloads: [Data]) -> [SecureElementSlotReplyAssembler.Step] {
    var assembler = SecureElementSlotReplyAssembler()
    return payloads.map { assembler.accept($0) }
}

final class SecureElementParserTests: XCTestCase {
    func testStatusValuesMatchTheDocument() {
        let table: [(UInt8, SecureElementStatus)] = [
            (0x00, .ok), (0x01, .noElement), (0x02, .notProvisioned), (0x03, .busy), (0x04, .declined),
            (0x05, .elementError), (0x06, .badRequest),
        ]
        for (raw, status) in table {
            XCTAssertEqual(SecureElementStatus(rawValue: raw), status)
            XCTAssertEqual(status.rawValue, raw)
        }
        for raw in UInt8(7)...255 {
            XCTAssertEqual(SecureElementStatus(rawValue: raw), .unrecognized(raw))
            XCTAssertEqual(SecureElementStatus(rawValue: raw).rawValue, raw)
        }
    }

    func testInfoForABlankChip() throws {
        let payload = infoPayload(flags: blankFlags)
        XCTAssertEqual(payload.count, SecureElementInfo.payloadLength)
        let info = try XCTUnwrap(SecureElementInfo.parse(payload))
        XCTAssertEqual(info.status, .ok)
        XCTAssertEqual(info.flags, [.present, .matchesBlank608B, .randomIsTestPattern])
        XCTAssertEqual(info.revision, revision608B)
        XCTAssertEqual(info.serial, serial)
        XCTAssertEqual(info.configurationHash, configHash)
        XCTAssertNil(info.challengeSlot)
        XCTAssertEqual(info.slotForChallenge, 0)
        XCTAssertTrue(info.elementPresent)
        XCTAssertEqual(info.partName, "ATECC608B")
        XCTAssertEqual(info.serialText, "01 23 A1 B2 C3 D4 E5 F6 EE")
        XCTAssertEqual(info.configurationFingerprint.count, 64)
        XCTAssertEqual(info.configurationFingerprintShort, "a0a1a2a3\u{2026}bcbdbebf")
    }

    func testInfoFlagsAreReadBitByBit() throws {
        let bits: [(UInt8, SecureElementFlags)] = [
            (0x01, .present), (0x02, .configurationLocked), (0x04, .dataZoneLocked), (0x08, .matchesBlank608B),
            (0x10, .challengeKeyProvisioned), (0x20, .randomIsTestPattern),
        ]
        for (raw, flag) in bits {
            let info = try XCTUnwrap(SecureElementInfo.parse(infoPayload(flags: raw, slot: 3)))
            XCTAssertEqual(info.flags, flag)
            XCTAssertEqual(info.elementPresent, flag == .present)
            // The slot byte means something only with the provisioned flag.
            XCTAssertEqual(info.challengeSlot, flag == .challengeKeyProvisioned ? 3 : nil)
        }
        let provisioned = try XCTUnwrap(SecureElementInfo.parse(infoPayload(flags: 0x17, slot: 2)))
        XCTAssertEqual(provisioned.slotForChallenge, 2)
        XCTAssertTrue(provisioned.configurationLocked)
        XCTAssertTrue(provisioned.dataZoneLocked)
    }

    func testPartNames() throws {
        XCTAssertEqual(try XCTUnwrap(SecureElementInfo.parse(infoPayload(flags: 1, revision: hex("00006002")))).partName,
                       "ATECC608A")
        XCTAssertEqual(try XCTUnwrap(SecureElementInfo.parse(infoPayload(flags: 1, revision: hex("00006004")))).partName,
                       "Revision 00 00 60 04")
    }

    func testInfoThatIsNotOKNeverReportsAnElement() throws {
        // As documented: every field zero except the slot, which is 0xFF.
        let full = try XCTUnwrap(SecureElementInfo.parse(Data([0x01]) + Data(count: 46) + Data([0xFF])))
        XCTAssertEqual(full.status, .noElement)
        XCTAssertFalse(full.elementPresent)
        XCTAssertNil(full.challengeSlot)
        // Fields sent with a failing status are not believed.
        let odd = try XCTUnwrap(SecureElementInfo.parse(infoPayload(status: 0x05, flags: 0x1F, slot: 1)))
        XCTAssertEqual(odd.status, .elementError)
        XCTAssertFalse(odd.elementPresent)
        XCTAssertEqual(odd.flags, [])
        XCTAssertNil(odd.challengeSlot)
        XCTAssertEqual(odd.serial, Data(count: 9))
        XCTAssertEqual(SecureElementInfo.parse(infoPayload(status: 0x7F, flags: 1))?.status, .unrecognized(0x7F))
        // OK without the present flag is not an element either.
        XCTAssertEqual(SecureElementInfo.parse(infoPayload(flags: 0x0E))?.elementPresent, false)
    }

    func testInfoOfAnyOtherLengthIsRejected() {
        let payload = infoPayload(flags: blankFlags)
        XCTAssertNil(SecureElementInfo.parse(Data()))
        for length in 1..<SecureElementInfo.payloadLength {
            XCTAssertNil(SecureElementInfo.parse(payload.prefix(length)), "length \(length)")
            XCTAssertNil(SecureElementInfo.parse((Data([0x01]) + Data(count: 47)).prefix(length)), "refusal \(length)")
        }
        XCTAssertNil(SecureElementInfo.parse(payload + Data([0])))
        XCTAssertNotNil(SecureElementInfo.parse(payload))
    }

    func testParsersIgnoreWhereASliceStarts() throws {
        // A slice keeps its parent's indices; offsets must be relative.
        let framed = Data([0xE9, 48]) + infoPayload(flags: blankFlags)
        XCTAssertEqual(SecureElementInfo.parse(framed.dropFirst(2))?.serial, serial)
        let part = Data([0xEB, 35, 0x00, 0x04, 0x01]) + Data(repeating: 0x11, count: 32)
        XCTAssertEqual(SecureElementSlotFrame.parse(part.dropFirst(2)),
                       .part(slot: 4, index: 1, bytes: Data(repeating: 0x11, count: 32)))
    }

    func testRefusalFrame() {
        XCTAssertEqual(SecureElementSlotFrame.parse(Data([0x02, 0x00])), .refused(status: .notProvisioned, slot: 0))
        XCTAssertEqual(SecureElementSlotFrame.parse(Data([0x04, 0x0F])), .refused(status: .declined, slot: 15))
        // A request too short to carry a slot is refused with slot 0xFF.
        XCTAssertEqual(SecureElementSlotFrame.parse(Data([0x06, 0xFF])),
                       .refused(status: .badRequest, slot: SecureElementSlotFrame.noSlot))
        XCTAssertEqual(SecureElementSlotFrame.parse(Data([0x09, 0x01])), .refused(status: .unrecognized(9), slot: 1))
        // Exactly two bytes: no bare status, nothing trailing.
        XCTAssertNil(SecureElementSlotFrame.parse(Data()))
        XCTAssertNil(SecureElementSlotFrame.parse(Data([0x02])))
        XCTAssertNil(SecureElementSlotFrame.parse(Data([0x02, 0x00, 0x00])))
        XCTAssertNil(SecureElementSlotFrame.parse(Data([0x02, 0x00, 0x00]) + Data(count: 32)))
        // "OK" is never a two-byte frame.
        XCTAssertNil(SecureElementSlotFrame.parse(Data([0x00, 0x00])))
    }

    func testPartFrame() {
        let half = Data((0..<32).map { UInt8($0) })
        XCTAssertEqual(SecureElementSlotFrame.parse(Data([0x00, 0x02, 0x00]) + half), .part(slot: 2, index: 0, bytes: half))
        XCTAssertEqual(SecureElementSlotFrame.parse(Data([0x00, 0x02, 0x01]) + half), .part(slot: 2, index: 1, bytes: half))
        // There are only two parts.
        XCTAssertNil(SecureElementSlotFrame.parse(Data([0x00, 0x02, 0x02]) + half))
        let full = Data([0x00, 0x02, 0x00]) + half
        for length in 0..<full.count {
            XCTAssertNil(SecureElementSlotFrame.parse(full.prefix(length)), "length \(length)")
        }
        XCTAssertNil(SecureElementSlotFrame.parse(full + Data([0])))
        // The first draft's single 66-byte answer is not accepted.
        XCTAssertNil(SecureElementSlotFrame.parse(Data([0x00, 0x02]) + half + half))
    }

    func testTwoPartsJoinInOrder() {
        let body = Data((0..<64).map { UInt8($0) })
        let (first, second) = parts(slot: 3, body)
        XCTAssertEqual(assemble([first, second]),
                       [.needMore, .finished(SecureElementSlotReply(status: .ok, slot: 3, body: body))])
        let challenge = SecureElementChallengeResponse(SecureElementSlotReply(status: .ok, slot: 3, body: body))
        XCTAssertEqual(challenge.signature, body)
        XCTAssertEqual(challenge.slot, 3)
        let key = SecureElementPublicKeyResponse(SecureElementSlotReply(status: .ok, slot: 3, body: body))
        XCTAssertEqual(key.publicKey, body)
    }

    func testARefusalIsOneFrame() {
        XCTAssertEqual(assemble([Data([0x02, 0x00])]),
                       [.finished(SecureElementSlotReply(status: .notProvisioned, slot: 0, body: nil))])
        let response = SecureElementChallengeResponse(SecureElementSlotReply(status: .notProvisioned, slot: 0, body: nil))
        XCTAssertEqual(response.status, .notProvisioned)
        XCTAssertNil(response.signature)
        XCTAssertNil(SecureElementPublicKeyResponse(SecureElementSlotReply(status: .busy, slot: 1, body: nil)).publicKey)
    }

    func testBrokenSequencesNeverYieldAnAnswer() {
        let body = Data((0..<64).map { UInt8($0) })
        let (first, second) = parts(slot: 3, body)
        // A second part with no first before it is discarded; the request
        // keeps waiting and a proper answer after it still joins.
        XCTAssertEqual(assemble([second]), [.ignored])
        XCTAssertEqual(assemble([second, first, second]),
                       [.ignored, .needMore, .finished(SecureElementSlotReply(status: .ok, slot: 3, body: body))])
        // A first part followed by anything but its own second part fails.
        XCTAssertEqual(assemble([first, first]), [.needMore, .failed])
        XCTAssertEqual(assemble([first, Data([0x02, 0x03])]), [.needMore, .failed])
        XCTAssertEqual(assemble([first, parts(slot: 4, body).1]), [.needMore, .failed])
        XCTAssertEqual(assemble([first, second.prefix(34)]), [.needMore, .failed])
        // Nothing of a failed answer is kept for the next frame.
        XCTAssertEqual(assemble([first, first, second]), [.needMore, .failed, .ignored])
        XCTAssertEqual(assemble([Data([0x00])]), [.failed])
        XCTAssertEqual(assemble([Data()]), [.failed])
    }

    func testRandomBytesNeverCrashAParser() {
        var generator = SystemRandomNumberGenerator()
        var assembler = SecureElementSlotReplyAssembler()
        for _ in 0..<4000 {
            let length = Int.random(in: 0...80, using: &generator)
            var bytes = Data((0..<length).map { _ in UInt8.random(in: 0...255, using: &generator) })
            // Lean towards frames that get past the first checks.
            if !bytes.isEmpty, Bool.random(using: &generator) { bytes[0] = UInt8.random(in: 0...6, using: &generator) }
            _ = SecureElementInfo.parse(bytes)
            _ = SecureElementSlotFrame.parse(bytes)
            _ = assembler.accept(bytes)
        }
    }
}

final class SecureElementChallengeTests: XCTestCase {
    private let challenge = Data((0..<32).map { UInt8($0 &* 7 &+ 1) })

    /// A software key standing in for the one an element would hold. It signs
    /// the digest directly, as the element does.
    private struct SoftwareElement {
        let key = P256.Signing.PrivateKey()
        var publicKey: Data { key.publicKey.rawRepresentation }

        func response(serial: Data, slot: UInt8, challenge: Data) throws -> SecureElementChallengeResponse {
            let digest = try XCTUnwrap(SecureElementChallenge.digest(serial: serial, slot: slot, challenge: challenge))
            let signature = try key.signature(for: digest).rawRepresentation
            // Delivered the way the dongle would: two frames, joined.
            let (first, second) = parts(slot: slot, signature)
            guard case .finished(let reply) = assemble([first, second]).last else {
                XCTFail("two well-formed parts did not join")
                throw CancellationError()
            }
            return SecureElementChallengeResponse(reply)
        }
    }

    func testMessageLayout() throws {
        let message = try XCTUnwrap(SecureElementChallenge.message(serial: serial, slot: 5, challenge: challenge))
        XCTAssertEqual(message.count, 23 + 9 + 1 + 32)
        XCTAssertEqual(message.prefix(23), Data("HID-HOP SE challenge v1".utf8))
        XCTAssertEqual(message.dropFirst(23).prefix(9), serial)
        XCTAssertEqual(message[message.startIndex + 32], 5)
        XCTAssertEqual(message.suffix(32), challenge)
        XCTAssertEqual(Data(try XCTUnwrap(SecureElementChallenge.digest(serial: serial, slot: 5, challenge: challenge))),
                       Data(SHA256.hash(data: message)))
    }

    func testDigestRefusesWrongLengths() {
        XCTAssertNil(SecureElementChallenge.digest(serial: serial.prefix(8), slot: 0, challenge: challenge))
        XCTAssertNil(SecureElementChallenge.digest(serial: serial + Data([0]), slot: 0, challenge: challenge))
        XCTAssertNil(SecureElementChallenge.digest(serial: serial, slot: 0, challenge: challenge.prefix(31)))
        XCTAssertNil(SecureElementChallenge.digest(serial: serial, slot: 0, challenge: challenge + Data([0])))
    }

    // KNOWN-ANSWER VECTORS shared with the firmware (docs/SECURE-ELEMENT-BLE.md,
    // "Test vectors"; the firmware checks the same ones in
    // tests/atecc608/se_ble_test.c). Add any new vector the document gains here.
    private static let firmwareVectors: [(serial: String, slot: UInt8, challenge: String, digest: String)] = [
        (serial: "0123a1b2c3d4e5f6ee", slot: 0x00,
         challenge: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         digest: "97e923497d54faabc60c7ee7bf164618a1594d2c4036c74e12941fb0fa58fca9"),
        (serial: "0123a1b2c3d4e5f6ee", slot: 0x0F,
         challenge: String(repeating: "ff", count: 32),
         digest: "04c82bbd4f5e762c7062a96a8a8f743b3f91a9668a3aa60b4dbdab6a54a218c4"),
    ]

    func testFirmwareKnownAnswerDigests() throws {
        XCTAssertFalse(Self.firmwareVectors.isEmpty)
        for vector in Self.firmwareVectors {
            let digest = try XCTUnwrap(SecureElementChallenge.digest(serial: hex(vector.serial), slot: vector.slot,
                                                                     challenge: hex(vector.challenge)))
            XCTAssertEqual(Data(digest), hex(vector.digest), "slot \(vector.slot)")
        }
        // The message the document prints for the first vector.
        XCTAssertEqual(SecureElementChallenge.message(serial: hex("0123a1b2c3d4e5f6ee"), slot: 0,
                                                      challenge: Data((0..<32).map { UInt8($0) })),
                       hex("4849442d484f50205345206368616c6c656e67652076310123a1b2c3d4e5f6ee"
                           + "00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
    }

    func testSoftwareKeyVerifiesThroughTheAppPath() throws {
        let element = SoftwareElement()
        for slot in [UInt8(0), 2, 15] {
            let response = try element.response(serial: serial, slot: slot, challenge: challenge)
            XCTAssertTrue(SecureElementChallenge.verify(signature: try XCTUnwrap(response.signature),
                                                        publicKey: element.publicKey, serial: serial, slot: slot,
                                                        challenge: challenge))
            XCTAssertEqual(SecureElementChallenge.outcome(of: response, publicKey: element.publicKey, serial: serial,
                                                          slot: slot, challenge: challenge), .verified)
        }
    }

    func testWrongChallengeSerialOrSlotEachFail() throws {
        let element = SoftwareElement()
        let signature = try XCTUnwrap(try element.response(serial: serial, slot: 1, challenge: challenge).signature)
        func verify(serial s: Data = serial, slot: UInt8 = 1, challenge c: Data? = nil, key: Data? = nil,
                    signature sig: Data? = nil) -> Bool {
            SecureElementChallenge.verify(signature: sig ?? signature, publicKey: key ?? element.publicKey, serial: s,
                                          slot: slot, challenge: c ?? challenge)
        }
        XCTAssertTrue(verify())

        var otherChallenge = challenge
        otherChallenge[31] ^= 0x01
        XCTAssertFalse(verify(challenge: otherChallenge))

        var otherSerial = serial
        otherSerial[4] ^= 0x80
        XCTAssertFalse(verify(serial: otherSerial))

        XCTAssertFalse(verify(slot: 0))
        XCTAssertFalse(verify(slot: 2))

        // Another key, a damaged signature, and malformed inputs.
        XCTAssertFalse(verify(key: SoftwareElement().publicKey))
        var damaged = signature
        damaged[10] ^= 0x04
        XCTAssertFalse(verify(signature: damaged))
        XCTAssertFalse(verify(signature: signature.prefix(63)))
        XCTAssertFalse(verify(signature: Data(count: 64)))
        XCTAssertFalse(verify(key: Data(count: 64)))
        XCTAssertFalse(verify(key: element.publicKey.prefix(63)))
        XCTAssertFalse(verify(serial: serial.prefix(8)))
    }

    func testASignatureOverTheBareChallengeDoesNotVerify() throws {
        // A key that signed the caller's bytes without the prefix, or with
        // an extra round of hashing, must not pass.
        let element = SoftwareElement()
        let bare = try element.key.signature(for: challenge).rawRepresentation
        XCTAssertFalse(SecureElementChallenge.verify(signature: bare, publicKey: element.publicKey, serial: serial,
                                                     slot: 0, challenge: challenge))
        let digest = try XCTUnwrap(SecureElementChallenge.digest(serial: serial, slot: 0, challenge: challenge))
        let hashedAgain = try element.key.signature(for: Data(digest)).rawRepresentation
        XCTAssertFalse(SecureElementChallenge.verify(signature: hashedAgain, publicKey: element.publicKey,
                                                     serial: serial, slot: 0, challenge: challenge))
    }

    func testOutcomes() throws {
        let element = SoftwareElement()
        func outcome(_ reply: SecureElementSlotReply, key: Data? = nil, slot: UInt8 = 0) -> SecureElementChallenge.Outcome {
            SecureElementChallenge.outcome(of: SecureElementChallengeResponse(reply), publicKey: key, serial: serial,
                                           slot: slot, challenge: challenge)
        }
        func refusal(_ status: SecureElementStatus, slot: UInt8 = 0) -> SecureElementSlotReply {
            SecureElementSlotReply(status: status, slot: slot, body: nil)
        }
        XCTAssertEqual(outcome(refusal(.notProvisioned)), .refused(.notProvisioned))
        XCTAssertEqual(outcome(refusal(.declined)), .refused(.declined))
        XCTAssertEqual(outcome(refusal(.badRequest, slot: 0xFF)), .refused(.badRequest))
        XCTAssertEqual(outcome(refusal(.unrecognized(9))), .refused(.unrecognized(9)))

        let signature = try XCTUnwrap(try element.response(serial: serial, slot: 0, challenge: challenge).signature)
        let good = SecureElementSlotReply(status: .ok, slot: 0, body: signature)
        XCTAssertEqual(outcome(good, key: element.publicKey), .verified)
        // No public key to check against is never a pass.
        XCTAssertEqual(outcome(good, key: nil), .notVerified)
        // An answer for another slot is not an answer to this challenge.
        XCTAssertEqual(outcome(SecureElementSlotReply(status: .ok, slot: 1, body: signature), key: element.publicKey),
                       .wrongSlot)
        XCTAssertEqual(outcome(SecureElementSlotReply(status: .ok, slot: 0, body: Data(count: 64)), key: element.publicKey),
                       .notVerified)
        XCTAssertEqual(outcome(SecureElementSlotReply(status: .ok, slot: 0, body: nil), key: element.publicKey),
                       .notVerified)
    }
}

final class SecureElementWordingTests: XCTestCase {
    func testABlankChipIsDescribedWithoutClaimingProtection() throws {
        let info = try XCTUnwrap(SecureElementInfo.parse(infoPayload(flags: blankFlags)))
        let text = info.statusSummary
        XCTAssertTrue(text.contains("present and answering"))
        XCTAssertTrue(text.contains("holds no keys yet"))
        XCTAssertTrue(text.contains("still kept in the main chip's memory"))
        XCTAssertTrue(text.contains("locking its configuration"))
        XCTAssertTrue(text.contains("permanent"))
        XCTAssertFalse(text.contains("differ"))
        for claim in ["protected", "secured", "safe", "tamper"] {
            XCTAssertFalse(text.lowercased().contains(claim), claim)
        }
    }

    func testAnUnlockedChipThatIsNotBlankSaysSo() throws {
        let info = try XCTUnwrap(SecureElementInfo.parse(infoPayload(flags: 0x01, revision: hex("00006002"))))
        XCTAssertTrue(info.statusSummary.contains("holds no keys yet"))
        XCTAssertTrue(info.statusSummary.contains("differ"))
    }

    func testLockedAndProvisionedSummariesStayWithinWhatIsKnown() throws {
        let locked = try XCTUnwrap(SecureElementInfo.parse(infoPayload(flags: 0x07)))
        XCTAssertTrue(locked.statusSummary.contains("configuration is locked, and so is its data zone"))
        XCTAssertTrue(locked.statusSummary.contains("no evidence"))
        let provisioned = try XCTUnwrap(SecureElementInfo.parse(infoPayload(flags: 0x17, slot: 2)))
        XCTAssertTrue(provisioned.statusSummary.contains("slot 2"))
        XCTAssertTrue(provisioned.statusSummary.contains("no evidence"))
    }

    func testOutcomeWording() {
        typealias Outcome = SecureElementChallenge.Outcome
        XCTAssertEqual(Outcome.verified.title, "Verified by this phone")
        XCTAssertEqual(Outcome.notVerified.title, "Signature did not verify")
        XCTAssertEqual(Outcome.refused(.notProvisioned).title, "This element has no key yet")
        XCTAssertTrue(Outcome.refused(.notProvisioned).isExpected)
        XCTAssertTrue(Outcome.refused(.declined).title.contains("button press was needed"))
        XCTAssertFalse(Outcome.refused(.declined).isExpected)
        XCTAssertFalse(Outcome.notVerified.isExpected)
        for status in (0...9).map({ SecureElementStatus(rawValue: UInt8($0)) }) where status != .ok {
            XCTAssertFalse(Outcome.refused(status).title.isEmpty)
            XCTAssertFalse(Outcome.refused(status).detail.isEmpty)
        }
    }
}
