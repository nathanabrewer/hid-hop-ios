import XCTest
@testable import HIDHopStatusLight

final class StatusLightSettingsTests: XCTestCase {
    func testValuesMatchTheFirmware() {
        // docs/STATUS-LIGHT.md: mode 0 normal, 1 dim, 2 quiet, 3 dark.
        XCTAssertEqual(StatusLightMode.allCases.map(\.rawValue), [0, 1, 2, 3])
        XCTAssertEqual(StatusLightMode.allCases, [.normal, .dim, .quiet, .dark])
        XCTAssertNil(StatusLightMode(rawValue: 4))
        XCTAssertEqual(StatusLightSettings(), StatusLightSettings(mode: .normal, reduceMotion: false))
    }

    func testRequestBytes() {
        XCTAssertEqual(StatusLightSettings().requestBytes, [0, 0])
        XCTAssertEqual(StatusLightSettings(mode: .quiet, reduceMotion: true).requestBytes, [2, 1])
        XCTAssertEqual(StatusLightSettings(mode: .dark, reduceMotion: false).requestBytes, [3, 0])
        for mode in StatusLightMode.allCases {
            for reduce in [false, true] {
                let bytes = StatusLightSettings(mode: mode, reduceMotion: reduce).requestBytes
                XCTAssertEqual(bytes, [mode.rawValue, reduce ? 1 : 0])
            }
        }
    }

    func testOnlyGoingDarkNeedsConfirmation() {
        for from in StatusLightMode.allCases {
            for to in StatusLightMode.allCases {
                for reduce in [false, true] {
                    let current = StatusLightSettings(mode: from, reduceMotion: false)
                    let wanted = StatusLightSettings(mode: to, reduceMotion: reduce)
                    XCTAssertEqual(current.needsConfirmation(toChangeTo: wanted), to == .dark && from != .dark,
                                   "\(from) to \(to)")
                }
            }
        }
    }
}

final class StatusLightReplyTests: XCTestCase {
    func testEveryDefinedReplyParses() throws {
        for mode in StatusLightMode.allCases {
            for motion in UInt8(0)...1 {
                let reply = try XCTUnwrap(StatusLightReply.parse(Data([0x00, mode.rawValue, motion])))
                XCTAssertEqual(reply.status, .ok)
                XCTAssertEqual(reply.settings, StatusLightSettings(mode: mode, reduceMotion: motion == 1))
            }
        }
    }

    func testTheDocumentsExample() throws {
        // F0 03 00 02 01: OK, quiet, motion reduced. The payload follows the header.
        let reply = try XCTUnwrap(StatusLightReply.parse(Data([0x00, 0x02, 0x01])))
        XCTAssertEqual(reply, StatusLightReply(status: .ok, settings: .init(mode: .quiet, reduceMotion: true)))
    }

    func testARefusalStillCarriesTheSettingsInForce() throws {
        let refused = try XCTUnwrap(StatusLightReply.parse(Data([0x06, 0x01, 0x00])))
        XCTAssertEqual(refused.status, .badRequest)
        XCTAssertEqual(refused.settings, StatusLightSettings(mode: .dim, reduceMotion: false))
        let unsaved = try XCTUnwrap(StatusLightReply.parse(Data([0x05, 0x03, 0x01])))
        XCTAssertEqual(unsaved.status, .notSaved)
        XCTAssertEqual(unsaved.settings, StatusLightSettings(mode: .dark, reduceMotion: true))
    }

    func testStatusValues() {
        XCTAssertEqual(StatusLightReplyStatus(rawValue: 0), .ok)
        XCTAssertEqual(StatusLightReplyStatus(rawValue: 5), .notSaved)
        XCTAssertEqual(StatusLightReplyStatus(rawValue: 6), .badRequest)
        for raw in UInt8(0)...255 {
            let status = StatusLightReplyStatus(rawValue: raw)
            XCTAssertEqual(status.rawValue, raw)
            if ![0, 5, 6].contains(raw) { XCTAssertEqual(status, .unrecognized(raw)) }
        }
    }

    func testWrongLengthsAreRejectedWhole() {
        for count in [0, 1, 2, 4, 5, 48] {
            XCTAssertNil(StatusLightReply.parse(Data(count: count)), "\(count) bytes")
        }
    }

    func testUnknownValuesAreNeverGuessed() {
        for mode in UInt8(4)...255 {
            XCTAssertNil(StatusLightReply.parse(Data([0, mode, 0])))
        }
        for motion in UInt8(2)...255 {
            XCTAssertNil(StatusLightReply.parse(Data([0, 0, motion])))
        }
    }

    func testANonzeroStartIndexIsNotUsedAsAnOffset() throws {
        // The payload is usually a slice of the frame.
        let frame = Data([0xF0, 0x03, 0x00, 0x03, 0x01])
        let reply = try XCTUnwrap(StatusLightReply.parse(frame.dropFirst(2)))
        XCTAssertEqual(reply.settings, StatusLightSettings(mode: .dark, reduceMotion: true))
    }

    func testOutcomeComparesWhatTheDongleReports() throws {
        let wanted = StatusLightSettings(mode: .quiet, reduceMotion: true)
        let same = StatusLightReply(status: .ok, settings: wanted)
        XCTAssertEqual(StatusLightChangeOutcome(wanted: wanted, reply: same), .applied)
        // OK, but the dongle reports something else: not applied.
        let other = StatusLightReply(status: .ok, settings: .init(mode: .quiet, reduceMotion: false))
        XCTAssertEqual(StatusLightChangeOutcome(wanted: wanted, reply: other), .notApplied(.ok))
        // The status decides even if the settings happen to match.
        let unsaved = StatusLightReply(status: .notSaved, settings: wanted)
        XCTAssertEqual(StatusLightChangeOutcome(wanted: wanted, reply: unsaved), .notApplied(.notSaved))
        let refused = StatusLightReply(status: .badRequest, settings: .init())
        XCTAssertEqual(StatusLightChangeOutcome(wanted: wanted, reply: refused), .notApplied(.badRequest))
    }
}

final class StatusLightWordingTests: XCTestCase {
    func testEveryModeHasATitleAndOneLine() {
        var titles = Set<String>()
        for mode in StatusLightMode.allCases {
            XCTAssertFalse(mode.title.isEmpty)
            titles.insert(mode.title)
            XCTAssertFalse(mode.summary.isEmpty)
            XCTAssertFalse(mode.summary.contains("\n"))
            XCTAssertLessThanOrEqual(mode.summary.count, 90, mode.title)
        }
        XCTAssertEqual(titles.count, StatusLightMode.allCases.count)
    }

    func testTheLimitsAreStated() {
        // Dark: said at the moment it is chosen, naming both things lost and
        // that they still work.
        let dark = StatusLightWording.darkConfirmMessage
        XCTAssertTrue(dark.contains("press its button"))
        XCTAssertTrue(dark.contains("pair"))
        XCTAssertTrue(dark.contains("still work"))
        XCTAssertTrue(dark.contains("update mode"))
        XCTAssertTrue(StatusLightMode.dark.summary.contains("waiting for you"))
        // Update mode: said always, and plainly outside these settings.
        XCTAssertTrue(StatusLightWording.updateModeNote.contains("update mode"))
        XCTAssertTrue(StatusLightWording.updateModeNote.contains("whatever is chosen here"))
        // Quiet names the three moments that still light up.
        let quiet = StatusLightMode.quiet.summary
        XCTAssertTrue(quiet.contains("pairing") && quiet.contains("button press") && quiet.contains("problem"))
    }

    func testProblemsAreShownOnlyWhenTheChangeWasNotMade() {
        XCTAssertNil(StatusLightWording.problem(.applied))
        for status: StatusLightReplyStatus in [.ok, .notSaved, .badRequest, .unrecognized(9)] {
            let text = StatusLightWording.problem(.notApplied(status))
            XCTAssertNotNil(text)
            XCTAssertTrue(text?.contains("Nothing was changed") ?? false)
        }
    }
}
