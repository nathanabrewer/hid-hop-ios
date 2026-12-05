import CryptoKit
import XCTest
@testable import HIDHopCard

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

extension Data { var hexText: String { map { String(format: "%02x", $0) }.joined() } }

/// A software FIDO2 card at the level the phone talks to one: ISO 7816
/// commands in, with chained commands reassembled, replies handed out a
/// hundred bytes at a time, and one "still working" round for a new key.
final class FakeCard: CardTransport {
    var hasFIDO = true, pinSet = false, corruptSignature = false, signsForAnotherSite = false, shortReply = false
    private(set) var apdus: [Data] = []
    private(set) var messages: [Data] = []
    private var incoming = Data(), outgoing = Data(), deferred: Data?
    private let key = P256.Signing.PrivateKey()
    private var keyHandle = Data()
    private var counter: UInt32 = 0
    static let aaguid = Data((1...16).map { UInt8($0) })

    func transmit(_ apdu: Data) async throws -> Data {
        apdus.append(apdu)
        if shortReply { return Data([0x90]) }
        let a = [UInt8](apdu)
        guard a.count >= 4 else { return Data([0x67, 0x00]) }
        var data = Data()
        if a.count > 5 {
            guard a.count >= 5 + Int(a[4]) else { return Data([0x67, 0x00]) }
            data = Data(a[5..<(5 + Int(a[4]))])
        }
        switch a[1] {
        case 0xA4:
            return hasFIDO && data == CardLink.fidoAID ? Data("FIDO_2_0".utf8) + Data([0x90, 0x00]) : Data([0x6A, 0x82])
        case 0x10:
            incoming.append(data)
            if a[0] & 0x10 != 0 { return Data([0x90, 0x00]) }
            let message = incoming
            incoming = Data()
            messages.append(message)
            let reply = answer(message)
            if message.first == 0x01 {
                deferred = reply
                return Data([0x01, 0x91, 0x00])
            }
            outgoing = reply
            return nextPiece()
        case 0x11:
            guard let reply = deferred else { return Data([0x69, 0x85]) }
            deferred = nil
            outgoing = reply
            return nextPiece()
        case 0xC0:
            return nextPiece()
        default:
            return Data([0x6D, 0x00])
        }
    }

    private func nextPiece() -> Data {
        let piece = Data(outgoing.prefix(100))
        outgoing = Data(outgoing.dropFirst(100))
        return piece + (outgoing.isEmpty ? Data([0x90, 0x00]) : Data([0x61, UInt8(min(outgoing.count, 255))]))
    }

    private func sha(_ text: String) -> Data { Data(SHA256.hash(data: Data(text.utf8))) }
    private var counterBytes: Data { Data((0..<4).reversed().map { UInt8(counter >> (UInt32($0) * 8) & 0xff) }) }

    private func answer(_ message: Data) -> Data {
        let body = Data(message.dropFirst())
        switch message.first {
        case 0x04:
            return Data([0]) + CBOR.mapOf([
                .int(1): .array([.text("U2F_V2"), .text("FIDO_2_0"), .text("FIDO_2_1")]),
                .int(2): .array([.text("hmac-secret")]),
                .int(3): .bytes(Self.aaguid),
                .int(4): .mapOf([.text("rk"): .bool(true), .text("clientPin"): .bool(pinSet)]),
                .int(0x14): .int(64),
            ]).encoded()
        case 0x01:
            guard let p = try? CBOR.decode(body), let rp = p[2]?["id"]?.stringValue, p[1]?.dataValue?.count == 32,
                  p[3]?["id"]?.dataValue != nil, p[4]?.arrayValue?.first?["alg"]?.intValue == -7 else { return Data([0x14]) }
            if pinSet { return Data([0x36]) }
            keyHandle = Data((0..<64).map { _ in UInt8.random(in: 0...255) })
            counter += 1
            let point = key.publicKey.x963Representation
            let cose = CBOR.mapOf([.int(1): .int(2), .int(3): .int(-7), .int(-1): .int(1),
                                   .int(-2): .bytes(Data(point.dropFirst().prefix(32))), .int(-3): .bytes(Data(point.suffix(32)))]).encoded()
            let authData = sha(rp) + Data([0x41]) + counterBytes + Self.aaguid + Data([0x00, 0x40]) + keyHandle + cose
            return Data([0]) + CBOR.mapOf([.int(1): .text("packed"), .int(2): .bytes(authData), .int(3): .map([])]).encoded()
        case 0x02:
            guard let p = try? CBOR.decode(body), let rp = p[1]?.stringValue, let hash = p[2]?.dataValue,
                  let id = p[3]?.arrayValue?.first?["id"]?.dataValue else { return Data([0x14]) }
            guard !keyHandle.isEmpty, id == keyHandle else { return Data([0x2E]) }
            counter += 1
            let authData = sha(signsForAnotherSite ? "elsewhere.example" : rp) + Data([0x01]) + counterBytes
            let signed = authData + (corruptSignature ? Data(hash.reversed()) : hash)
            let signature = (try! key.signature(for: signed)).derRepresentation
            return Data([0]) + CBOR.mapOf([.int(2): .bytes(authData), .int(3): .bytes(signature)]).encoded()
        default:
            return Data([0x01])
        }
    }
}

final class CBORTests: XCTestCase {
    func testEncodingMatchesTheStandardsExamples() {
        let cases: [(CBOR, String)] = [
            (.int(0), "00"), (.int(23), "17"), (.int(24), "1818"), (.int(1000), "1903e8"), (.int(1_000_000), "1a000f4240"),
            (.int(-1), "20"), (.int(-7), "26"), (.int(-100), "3863"), (.int(-1000), "3903e7"),
            (.bytes(hex("01020304")), "4401020304"), (.text("a"), "6161"), (.text("IETF"), "6449455446"), (.text("ü"), "62c3bc"),
            (.array([.int(1), .int(2), .int(3)]), "83010203"), (.bool(false), "f4"), (.bool(true), "f5"), (.null, "f6"),
            (.mapOf([.text("a"): .int(1), .text("b"): .array([.int(2), .int(3)])]), "a26161016162820203"),
            (.unsigned(UInt64.max), "1bffffffffffffffff"),
        ]
        for (value, expected) in cases {
            XCTAssertEqual(value.encoded().hexText, expected)
            XCTAssertEqual(try CBOR.decode(hex(expected)), value, expected)
        }
    }

    func testMapKeysAreWrittenInTheOrderCardsRequire() {
        // Given backwards: integers come before strings, shorter strings before longer, then alphabetical.
        let map = CBOR.mapOf([.text("type"): .int(1), .text("alg"): .int(2), .text("id"): .int(3), .int(3): .int(4), .int(1): .int(5), .int(-1): .int(6)])
        XCTAssertEqual(map.encoded().hexText, "a601050304200662696403" + "63616c6702" + "647479706501")
    }

    func testWhatACardSendsIsNotTrusted() {
        XCTAssertThrowsError(try CBOR.decode(hex("1903")))                    // cut short
        XCTAssertThrowsError(try CBOR.decode(hex("4401")))                    // a string longer than what is there
        XCTAssertThrowsError(try CBOR.decode(hex("9bffffffffffffffff")))      // an array of 2^64 items
        XCTAssertThrowsError(try CBOR.decode(hex("bb0000000100000000")))      // a map of 2^32 pairs
        XCTAssertThrowsError(try CBOR.decode(hex("9f0102ff")))                // indefinite length
        XCTAssertThrowsError(try CBOR.decode(hex("c11a514b67b0")))            // a tag
        XCTAssertThrowsError(try CBOR.decode(hex("f93c00")))                  // a float
        XCTAssertThrowsError(try CBOR.decode(hex("0000")))                    // something after the value
        XCTAssertThrowsError(try CBOR.decode(hex("62c328")))                  // text that is not UTF-8
        XCTAssertThrowsError(try CBOR.decode(Data(repeating: 0x81, count: 40) + Data([0x00]))) { XCTAssertEqual($0 as? CBOR.DecodeError, .tooDeep) }
        XCTAssertThrowsError(try CBOR.decode(Data()))
        XCTAssertEqual(try CBOR.decodeFirst(hex("0102")).length, 1)
    }
}

final class CardTests: XCTestCase {
    func testTheCheckPassesOnAWorkingCard() async throws {
        let card = FakeCard()
        var steps: [CardCheck.Step] = []
        try await CardCheck.run(card) { steps.append($0) }
        XCTAssertEqual(steps.count, 5)
        XCTAssertEqual(steps.first, .found("FIDO_2_0"))
        guard case .described(let info) = steps[1] else { return XCTFail() }
        XCTAssertEqual(info.versions, ["U2F_V2", "FIDO_2_0", "FIDO_2_1"])
        XCTAssertEqual(info.aaguidText, "01020304-0506-0708-090a-0b0c0d0e0f10")
        XCTAssertEqual(info.pinIsSet, false)
        XCTAssertEqual(info.freePasskeySlots, 64)
        XCTAssertEqual(steps[2], .madeKey(handleLength: 64, attestation: "packed"))
        XCTAssertEqual(steps[3], .signed(signCount: 2, userVerified: false))
        XCTAssertEqual(steps.last, .verified)
        // The new key took a "still working" round, and its long reply came in pieces.
        XCTAssertTrue(card.apdus.contains(hex("8011000000")))
        XCTAssertTrue(card.apdus.contains { $0.prefix(4) == hex("00c00000") })
        // The key was asked for without being kept on the card: no "rk" option was sent.
        XCTAssertNil(try CBOR.decode(Data(card.messages[1].dropFirst()))[7])
    }

    func testCommandsAreByteForByteWhatTheReferenceLibraryBuilds() async throws {
        // Vectors from python-fido2's own CBOR encoder, the library already proven with a real card.
        let fake = FakeCard()
        let card = CardLink(fake)
        _ = try await card.makeCredential(clientDataHash: Data(0..<32), rpID: CardCheck.rpID, rpName: "HID-HOP card check",
                                          userID: Data(0..<16), userName: "card-check")
        XCTAssertEqual(fake.messages[0].hexText, "01a4015820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f02a26269647819686964686f702d636172642d636865636b2e6578616d706c65646e616d65724849442d484f50206361726420636865636b03a262696450000102030405060708090a0b0c0d0e0f646e616d656a636172642d636865636b0481a263616c672664747970656a7075626c69632d6b6579")
        do {
            _ = try await card.getAssertion(rpID: CardCheck.rpID, clientDataHash: Data(0..<32), credentialID: Data(0..<64))
            XCTFail("an unknown key handle must be refused")
        } catch { XCTAssertEqual(error as? CardError, .ctap(0x2e)) }
        XCTAssertEqual(fake.messages[1].hexText, "02a3017819686964686f702d636172642d636865636b2e6578616d706c65025820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0381a26269645840000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f64747970656a7075626c69632d6b6579")
        // The framing: select first, then NFCCTAP_MSG with the keepalive flag, a length and a trailing Le.
        XCTAssertEqual(fake.apdus[0].prefix(4).hexText, "80108000")
        XCTAssertEqual(Int(fake.apdus[0][4]), fake.messages[0].count)
        XCTAssertEqual(fake.apdus[0].count, 5 + fake.messages[0].count + 1)
        XCTAssertEqual(fake.apdus[0].last, 0x00)
    }

    func testALongCommandGoesInChainedBlocks() async throws {
        let fake = FakeCard()
        do {
            _ = try await CardLink(fake).getAssertion(rpID: CardCheck.rpID, clientDataHash: Data(0..<32), credentialID: Data(repeating: 7, count: 600))
            XCTFail()
        } catch { XCTAssertEqual(error as? CardError, .ctap(0x2e)) }       // it arrived whole and was understood
        XCTAssertEqual(fake.apdus.map(\.count), [255, 255, fake.apdus[2].count])
        XCTAssertEqual(fake.apdus[0].prefix(5).hexText, "90108000fa")       // "more to come"
        XCTAssertEqual(fake.apdus[2].first, 0x80)
        XCTAssertEqual(fake.messages[0].count, 250 + 250 + fake.apdus[2].count - 6)
    }

    func testCardsThatDoNotPass() async {
        func failure(_ setUp: (FakeCard) -> Void) async -> CardError? {
            let card = FakeCard()
            setUp(card)
            do { try await CardCheck.run(card); return nil } catch { return error as? CardError }
        }
        var e = await failure { $0.hasFIDO = false }
        XCTAssertEqual(e, .notAFIDOCard)
        e = await failure { $0.pinSet = true }
        XCTAssertEqual(e, .ctap(0x36))
        XCTAssertTrue(e?.message.contains("PIN") == true)
        e = await failure { $0.corruptSignature = true }
        XCTAssertEqual(e, .badSignature)
        e = await failure { $0.signsForAnotherSite = true }
        XCTAssertEqual(e, .badSignature)
        e = await failure { $0.shortReply = true }
        XCTAssertEqual(e, .malformed("no status"))
        e = await failure { _ in }
        XCTAssertNil(e)
    }

    func testAuthenticatorDataFromACardIsReadWithCare() {
        XCTAssertThrowsError(try AuthenticatorData(Data(count: 10)))
        var withKey = Data(count: 32) + Data([0x41, 0, 0, 0, 9]) + Data(count: 16) + Data([0x00, 0x40])
        XCTAssertThrowsError(try AuthenticatorData(withKey))                 // says 64 bytes of handle, has none
        withKey += Data(count: 64) + Data([0xa0])
        XCTAssertThrowsError(try AuthenticatorData(withKey))                 // an empty key
        let plain = try? AuthenticatorData(Data(count: 32) + Data([0x05, 0, 0, 1, 2]))
        XCTAssertEqual(plain?.signCount, 258)
        XCTAssertEqual(plain?.userPresent, true)
        XCTAssertEqual(plain?.userVerified, true)
        XCTAssertNil(plain?.publicKey)
    }
}
