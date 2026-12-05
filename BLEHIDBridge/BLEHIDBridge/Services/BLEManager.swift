/*
 * HID-HOP - BLE Manager
 *
 * Talks to every paired HID-HOP dongle at once. Each dongle gets its own
 * DongleLink (characteristics, PIN session, log sync). One link is "active":
 * it drives the remote-control UI and the published single-device properties
 * the views use. Every known dongle is kept connected, or has a pending
 * connect that iOS completes whenever it comes back into range (also with the
 * app in the background), and each link subscribes to the dongle's response
 * characteristic so a sign-in is heard the moment the dongle records it.
 */

import Foundation
import CoreBluetooth
import Combine
import Security
import UIKit
import UserNotifications
import LocalAuthentication
import HIDHopSecureElement
import HIDHopStatusLight

// MARK: - Connection State

enum ConnectionState {
    case disconnected
    case scanning
    case connecting
    case connected
}

// MARK: - Discovered Device

struct DiscoveredDevice: Identifiable {
    let id: UUID
    let peripheral: CBPeripheral
    let name: String
    let rssi: Int
}

/// Summary of one known dongle for lists and the switcher.
struct DongleSummary: Identifiable, Equatable {
    let id: UUID
    let name: String
    let state: ConnectionState
    let authenticated: Bool
    let needsPin: Bool
    let lastSync: Date?
}

// MARK: - Audit log model
//
// Everything from here to "Typing with acknowledgement" is plain Foundation
// with no Bluetooth or UI, so it can be compiled and checked on its own. The
// layouts are the firmware's (docs/AUDIT-LOG-TOUCHLESS.md and
// inc/fido_log_store.h in the firmware repository); section numbers below
// refer to that note.

/// One FIDO2 audit record as stored on the dongle. Version 2 is 60 bytes: the
/// 47 of version 1 at the same offsets, then 13 more (3.1).
struct StoredRecord: Codable, Equatable {
    let seq: UInt32
    let boot: UInt16
    let uptimeMs: UInt32
    let op: UInt8      // RecordOp
    let result: UInt8  // CTAP status (0 = approved)
    let slot: UInt8
    let flags: UInt8
    let rpIdHash: Data // 32 bytes
    /// When this phone first received the record; the sign-in happened no later.
    var firstSeen: Date
    /// The record as the key sent it: 60 bytes, or 47 for one older firmware
    /// wrote (and for the 0xD8 push, which carries only the first 47). Nil in
    /// copies saved before the app kept whole records.
    var raw: Data?

    /// Whether `d` is a whole record as the key keeps one: 47 bytes of
    /// version 1 (written by older firmware) or 60 bytes of version 2,
    /// as the firmware itself serves them. A read (0xD3) or a record push
    /// (0xFA) is taken only then; the 0xD8 push carries the first 47 bytes of
    /// either version.
    static func isWhole(_ d: Data) -> Bool {
        (d.count == 47 && d.first == 1) || (d.count == 60 && d.first == 2)
    }

    static func parse(_ d: Data, seen: Date) -> StoredRecord? {
        guard d.count >= 47 else { return nil }
        let b = [UInt8](d)
        return StoredRecord(seq: le32(b, 1), boot: le16(b, 5), uptimeMs: le32(b, 7),
                            op: b[11], result: b[12], slot: b[13], flags: b[14],
                            rpIdHash: Data(b[15..<47]), firstSeen: seen, raw: Data(b))
    }

    /// The bytes after the first 47, when this copy is a whole version 2
    /// record. A later version may lay them out differently, so it is not read.
    private var v2: [UInt8]? {
        guard let raw, raw.count >= 60, raw.first == 2 else { return nil }
        return [UInt8](raw)
    }
    var version: UInt8? { raw?.first }
    /// The ring-wide update counter when the key last wrote this record.
    var update: UInt32? { v2.map { le32($0, 47) } }
    /// RecordAuth: a press, a phone approval, a PIN token, a token approved on the phone.
    var authorisedBy: UInt8? { v2?[51] }
    /// The user-present (bit 0) and user-verified (bit 1) bits actually signed; 0 if nothing was.
    var signedBits: UInt8? { v2?[52] }
    /// RecordSession, for a signing session's record.
    var sessionState: UInt8? { v2?[53] }
    /// Checks that found no passkey, folded into this sign-in (3.4).
    var foldedChecks: UInt8? { v2?[54] }
    /// Signatures made without a press for this sign-in's site just before it (3.4).
    var foldedSilent: UInt8? { v2?[55] }
    /// Further assertions released after this sign-in, or requests signed in this session.
    var furtherCount: UInt32? { v2.map { le32($0, 56) } }

    /// Whether `o` is the same record as far as the key may ever change one:
    /// an update in place may change only the result byte and the bytes from
    /// offset 47 on (3.1). Compared field by field, so a copy saved before the
    /// app kept whole records still compares; the version byte only when both
    /// copies have it.
    func sameOnKey(as o: StoredRecord) -> Bool {
        fixedDifferences(from: o).isEmpty
    }

    /// The fields the key may never change in place where `o` differs.
    func fixedDifferences(from o: StoredRecord) -> [String] {
        var out: [String] = []
        if seq != o.seq { out.append("number") }
        if let a = version, let b = o.version, a != b { out.append("format") }
        if boot != o.boot || uptimeMs != o.uptimeMs { out.append("time") }
        if op != o.op { out.append("kind") }
        if slot != o.slot { out.append("key slot") }
        if flags != o.flags { out.append("evidence") }
        if rpIdHash != o.rpIdHash { out.append("site") }
        return out
    }
}

/// What a record read from the key does to the copy this phone holds (3.1).
enum RecordMerge: Equatable {
    case added
    /// The key rewrote the record in place (a higher update counter): the
    /// newer copy replaces the one held.
    case updated
    case unchanged
    /// The key reported this record with a field it may never change set
    /// differently, two different records under one update counter, or a
    /// rewrite no firmware makes (see `implausibleRewrite`). The copy held
    /// stays; the other is kept beside it.
    case conflict
    /// A copy with a lower update counter than the one held. From a push
    /// that is an older copy that waited behind a read; from a sync read it
    /// is read again, and kept beside as a conflict if it comes back lower.
    case older

    static func judge(held: StoredRecord, read: StoredRecord) -> RecordMerge {
        guard held.sameOnKey(as: read) else { return .conflict }
        switch (held.update, read.update) {
        case (nil, _?):
            // The first whole copy of a record held without its counter.
            return .updated
        case let (h?, r?):
            if r > h { return implausibleRewrite(from: held, to: read) ? .conflict : .updated }
            if r < h { return .older }
            return held.raw == read.raw ? .unchanged : .conflict
        case (_?, nil):
            // A 47-byte copy cannot show it is newer than the whole one held.
            return .unchanged
        case (nil, nil):
            if held.result == read.result { return .unchanged }
            // Neither copy says which is newer. A version 2 record seen
            // through 47 bytes may have had its result rewritten; the sync
            // reads it whole. Older firmware never rewrites a record.
            return read.version == 2 ? .unchanged : .conflict
        }
    }

    /// A rewrite in place the firmware never makes, though only free bytes
    /// changed: a failed result turned to approved, a folded or further
    /// count going down, or who authorised it and what was signed changing.
    /// The firmware sets the result only to record a failure, and only ever
    /// raises those counts.
    static func implausibleRewrite(from held: StoredRecord, to read: StoredRecord) -> Bool {
        if held.result != 0 && read.result == 0 { return true }
        if let a = held.foldedChecks, let b = read.foldedChecks, b < a { return true }
        if let a = held.foldedSilent, let b = read.foldedSilent, b < a { return true }
        if let a = held.furtherCount, let b = read.furtherCount, b < a { return true }
        if held.authorisedBy != read.authorisedBy || held.signedBits != read.signedBits { return true }
        return false
    }
}

/// The key's answer to the new format's stats request (0xF2): 27 bytes.
struct LogStats: Equatable {
    let format: UInt8
    let count: UInt16
    let nextSeq: UInt32
    let boot: UInt16
    let update: UInt32
    let requestsTotal: UInt32
    let silentTotal: UInt32
    let burstsTotal: UInt32
    /// The slot of the burst still open; nil when none is (0xff).
    let openBurst: UInt8?
    let epochs: UInt8
    /// The log's random identity (8 bytes at offset 27), made when a log
    /// begins; nil from firmware before it, which sends 27 bytes.
    let logId: Data?

    /// The ring holds 64 records (FLS_RING_SLOTS); a larger count is refused
    /// rather than read index by index.
    static let ringSlots: UInt16 = 64

    static func parse(_ d: Data) -> LogStats? {
        guard d.count == 27 || d.count == 35, le16([UInt8](d), 1) <= ringSlots else { return nil }
        let b = [UInt8](d)
        return LogStats(format: b[0], count: le16(b, 1), nextSeq: le32(b, 3), boot: le16(b, 7),
                        update: le32(b, 9), requestsTotal: le32(b, 13), silentTotal: le32(b, 17),
                        burstsTotal: le32(b, 21), openBurst: b[25] == 0xff ? nil : b[25], epochs: b[26],
                        logId: d.count == 35 ? Data(b[27..<35]) : nil)
    }

    var firstSeq: UInt32 { nextSeq &- UInt32(count) }

    /// The 0xD1 index of `seq` in this snapshot of the ring; nil outside it.
    func index(of seq: UInt32) -> UInt16? {
        let i = seq &- firstSeq
        return i < UInt32(count) ? UInt16(i) : nil
    }
}

/// The key's totals of requests made without a press (0xF2).
struct LogTotals: Codable, Equatable {
    let requests: UInt32
    let silent: UInt32
    let bursts: UInt32
}

/// What this phone last learned from a key that speaks the new format.
struct LogV2Seen: Codable, Equatable {
    /// The next round asks for records updated after this: the update
    /// counter of the stats read before the last round that completed. Never
    /// the highest counter read from a record, which could skip one written
    /// during the scan.
    var since: UInt32
    /// The highest update counter the key reported.
    var update: UInt32
    var requestsTotal: UInt32
    var silentTotal: UInt32
    var burstsTotal: UInt32
    var openBurst: UInt8?
    var epochs: UInt8
    /// When this phone last saw the key's count of requests without a press
    /// go down: up to a minute of it lost to a power cut. Nil if never.
    var countsLost: Date? = nil
    /// The log id the key reported for this log; nil before it gave one.
    var logId: Data? = nil
    /// The totals from the latest stats read, for display. The fields above
    /// move on only after a round that read every burst slot; these are
    /// shown whatever the round's bursts did.
    var latest: LogTotals? = nil

    var shownTotals: LogTotals {
        latest ?? LogTotals(requests: requestsTotal, silent: silentTotal, bursts: burstsTotal)
    }

    /// Whether anything about the bursts may have changed since: then every
    /// slot is read again.
    func burstsMoved(_ s: LogStats) -> Bool {
        s.requestsTotal != requestsTotal || s.silentTotal != silentTotal
            || s.burstsTotal != burstsTotal || s.openBurst != openBurst
    }
}

/// One round of the new format's sync: which records to read, and the
/// `since` for the next round. Bookkeeping only; BLEManager sends.
struct LogV2Round {
    let stats: LogStats
    let since: UInt32
    private(set) var updated: [UInt32] = []
    private var cursor: UInt32 = 0
    private var pages = 0
    /// False once anything in this round was not read as planned (a page
    /// that did not move on, a record that was not the one asked for, a read
    /// that came back empty). The next round then asks from the old `since`.
    var clean = true

    init(stats: LogStats, since: UInt32) {
        self.stats = stats
        self.since = since
    }

    /// Take one page of the updated list (0xF5). Returns the from_seq to ask
    /// for next, or nil when the list is complete.
    mutating func take(nextFrom: UInt32, seqs: [UInt32]) -> UInt32? {
        pages += 1
        for s in seqs where !updated.contains(s) { updated.append(s) }
        if nextFrom == UInt32.max { return nil }
        // A ring of 64 fills at most five pages of 13. A page that does not
        // move on, or more pages than that, ends the list here.
        guard nextFrom > cursor, pages < 8 else { clean = false; return nil }
        cursor = nextFrom
        return nextFrom
    }

    /// The records to read with 0xD1, oldest first: every record in the ring
    /// this phone does not hold, every held one the key listed as updated,
    /// and any `recheck` names. Indices are from this round's stats.
    func reads(held: (UInt32) -> Bool, recheck: Set<UInt32> = []) -> [(index: UInt16, seq: UInt32)] {
        let listed = Set(updated).union(recheck)
        var out: [(index: UInt16, seq: UInt32)] = []
        for i in 0..<UInt32(stats.count) {
            let seq = stats.firstSeq &+ i
            if !held(seq) || listed.contains(seq) { out.append((UInt16(i), seq)) }
        }
        return out
    }

    /// The `since` for the next round: this round's stats update counter,
    /// if every read went as planned.
    var nextSince: UInt32? { clean ? stats.update : nil }
}

/// A burst (3.2): the key's summary of requests made one after another
/// without a press, 104 bytes, with the list of sites it signed for without
/// a press. Counts are facts; the sites the requesting program named and the
/// last result it was given are its claims.
struct StoredBurst: Codable, Equatable {
    struct Site: Codable, Equatable {
        /// SHA-256 of the RP ID.
        let site: Data
        var count: UInt16
        /// Bit 0: the user-verified bit was signed. Bit 1: a PIN token allowed it.
        let flags: UInt8
        var userVerified: Bool { flags & 0x01 != 0 }
        var token: Bool { flags & 0x02 != 0 }

        static func parse(_ d: Data) -> Site? {
            guard d.count == 36 else { return nil }
            let b = [UInt8](d)
            return Site(site: Data(b[0..<32]), count: le16(b, 32), flags: b[34])
        }
    }

    // Set when the burst began; they never change, and together they tell
    // one burst from another whatever slot it is read from.
    let afterSeq: UInt32
    let silentAtBegin: UInt32
    let firstBoot: UInt16
    let firstUptimeMs: UInt32
    // Facts that only grow.
    var answered: UInt32
    var refused: UInt16
    var pinRequests: UInt16
    var stepSilent: UInt8
    var stepPin: UInt8
    var powerCycles: UInt16
    var latestBoot: UInt16
    var latestUptimeMs: UInt32
    /// BurstKind bits: the kinds of request the key saw.
    var ops: UInt16
    var closed: Bool
    var sites: [Site]
    // What the requesting program claimed.
    var latestResult: UInt8
    var siteChanges: UInt16
    var firstSite: Data
    var latestSite: Data
    /// The slot it was last read from, and whether it was the key's open
    /// burst then.
    var slot: UInt8
    var open: Bool
    var firstSeen: Date
    /// When the phone read the version its latest moment comes from.
    var latestSeen: Date
    /// The burst as the key last sent it.
    var raw: Data
    /// True when the latest read could not get the whole silent-site list
    /// (a flash error, or a list lost to a power cut as the burst began).
    /// The sites held are kept, and the slot is read again in later syncs.
    /// Nil in files from before it was kept.
    var sitesUnavailable: Bool?
    /// Signatures made without a press in this burst, exactly: the key's
    /// silent total from the stats of the sync that last found this burst
    /// open, less the total when it began. Nil when no such sync has.
    var exactSilent: UInt32?

    static let length = 104
    static let half = 52
    /// A burst's list holds 8 entries; reads over time keep at most twice
    /// that many distinct (site, flags) pairs.
    static let sitesKept = 16

    static func parse(_ d: Data, sites: [Data], slot: UInt8, open: Bool, seen: Date,
                      sitesUnavailable: Bool = false) -> StoredBurst? {
        guard d.count == length, d.first == 1 else { return nil }
        let b = [UInt8](d)
        var list: [Site] = []
        var short = sitesUnavailable
        for s in sites.prefix(8) {
            guard let site = Site.parse(s) else { return nil }
            // No site hash: a list the key holds as zeros (the open burst's,
            // missing at power-up), not a site that was read.
            if site.site.allSatisfy({ $0 == 0 }) { short = true; continue }
            list.append(site)
        }
        // The burst counts its own list (byte 39). Fewer sites read than
        // that is a list not fully read, whatever the 0xF9 answers said.
        if list.count < siteEntries(d) { short = true }
        return StoredBurst(afterSeq: le32(b, 1), silentAtBegin: le32(b, 15), firstBoot: le16(b, 21),
                           firstUptimeMs: le32(b, 23), answered: le32(b, 5), refused: le16(b, 9),
                           pinRequests: le16(b, 11), stepSilent: b[13], stepPin: b[14], powerCycles: le16(b, 19),
                           latestBoot: le16(b, 27), latestUptimeMs: le32(b, 29), ops: le16(b, 33),
                           closed: b[38] != 0, sites: list, latestResult: b[35], siteChanges: le16(b, 36),
                           firstSite: Data(b[40..<72]), latestSite: Data(b[72..<104]), slot: slot, open: open,
                           firstSeen: seen, latestSeen: seen, raw: Data(b),
                           sitesUnavailable: short ? true : nil)
    }

    /// The entries in the silent-site list, as the burst itself counts them.
    static func siteEntries(_ d: Data) -> Int {
        guard d.count > 39 else { return 0 }
        return min(8, Int([UInt8](d)[39]))
    }

    /// The fields set when it began, from the first half alone.
    static func identity(_ firstHalf: Data) -> [UInt8]? {
        guard firstHalf.count >= 27, firstHalf.first == 1 else { return nil }
        let b = [UInt8](firstHalf)
        return Array(b[1..<5]) + Array(b[15..<19]) + Array(b[21..<27])
    }

    var identity: [UInt8] { Self.identity(raw) ?? [] }

    func sameBurst(as o: StoredBurst) -> Bool {
        afterSeq == o.afterSeq && silentAtBegin == o.silentAtBegin
            && firstBoot == o.firstBoot && firstUptimeMs == o.firstUptimeMs
    }

    /// Signatures made without a press, by the list's own counts.
    var signedWithoutPress: Int { sites.reduce(0) { $0 + Int($1.count) } }

    /// The count Activity shows. For the burst still open: the key's own
    /// total less the one at its beginning, from the stats read at the start
    /// of the last sync, or the list's sum when that is higher (a signature
    /// made during the sync is in the list and not in the total); so far, as
    /// of that sync (`fromKeyTotal`). Otherwise the list's sum, which a power
    /// cut can leave short by up to the last minute (3.3). None when the list
    /// could not be read and no total says more, since a sum of part of it
    /// would undercount, and none when nothing was signed.
    func signedCount(stillOpen: Bool) -> (count: Int, fromKeyTotal: Bool)? {
        if stillOpen, let exact = exactSilent {
            let n = max(Int(exact), signedWithoutPress)
            return n > 0 ? (n, true) : nil
        }
        if sitesUnavailable == true || sites.isEmpty { return nil }
        return (signedWithoutPress, false)
    }

    /// Something in the burst says it signed without a press: its list, its
    /// own count of entries, its kinds, or the key's total.
    var signedSomething: Bool {
        !sites.isEmpty || Self.siteEntries(raw) > 0 || ops & 0b11_1000 != 0 || (exactSilent ?? 0) > 0
    }

    /// Take a later read of the same burst. Counts keep the higher value: a
    /// power cut can take back up to a minute of the key's counts (3.3), and
    /// what this phone saw stays. Returns whether anything changed.
    @discardableResult
    mutating func absorb(_ n: StoredBurst) -> Bool {
        let before = self
        answered = max(answered, n.answered)
        refused = max(refused, n.refused)
        pinRequests = max(pinRequests, n.pinRequests)
        stepSilent = max(stepSilent, n.stepSilent)
        stepPin = max(stepPin, n.stepPin)
        powerCycles = max(powerCycles, n.powerCycles)
        siteChanges = max(siteChanges, n.siteChanges)
        ops |= n.ops
        closed = closed || n.closed
        if (n.latestBoot, n.latestUptimeMs) >= (latestBoot, latestUptimeMs) {
            latestBoot = n.latestBoot
            latestUptimeMs = n.latestUptimeMs
            latestResult = n.latestResult
            latestSite = n.latestSite
            latestSeen = n.latestSeen
        }
        if firstSite.allSatisfy({ $0 == 0 }) { firstSite = n.firstSite }
        // A read that could not get the list adds what it did get and takes
        // nothing away; a later complete read clears the mark.
        sitesUnavailable = n.sitesUnavailable == true ? true : nil
        for s in n.sites {
            if let i = sites.firstIndex(where: { $0.site == s.site && $0.flags == s.flags }) {
                sites[i].count = max(sites[i].count, s.count)
            } else if sites.count < Self.sitesKept {
                sites.append(s)
            } else {
                // More distinct sites than any honest list can hold: the
                // ones held stay, and the row says the list is incomplete.
                sitesUnavailable = true
            }
        }
        slot = n.slot
        open = n.open && !closed
        raw = n.raw
        return self != before
    }
}

/// A note in a log that is not a record: the key ran other firmware (3.1).
struct OtherFirmwareNote: Codable, Equatable {
    /// When this phone saw the key report it.
    let seen: Date
    /// The key's count of stretches written by other firmware then (every
    /// stretch, merged ones included; it stops at 255).
    let epochs: UInt8
}

/// Pins a moment of a dongle power session (boot, uptime) to wall-clock time.
struct TimeAnchor: Codable, Equatable {
    let boot: UInt16
    let uptimeMs: UInt32
    let unixMs: Int64

    static func parse(_ d: Data) -> TimeAnchor? {
        guard d.count == 12 else { return nil }
        let b = [UInt8](d)
        return TimeAnchor(boot: le16(b, 0), uptimeMs: le32(b, 2),
                          unixMs: Int64(le32(b, 6)) * 1000 + Int64(le16(b, 10)))
    }
}

/// How well a record's time is known.
enum RecordTime: Equatable {
    /// Dated by a clock anchor from the same power session (good to seconds).
    case exact(Date)
    /// No phone saw that power session; bounded by what is known around it.
    case window(after: Date?, before: Date?)

    /// Best single date for ordering (exact, else the tightest upper bound).
    var sortDate: Date? {
        switch self {
        case .exact(let d): return d
        case .window(let a, let b): return b ?? a
        }
    }
}

/// Everything this phone knows about one dongle's log; persisted per dongle.
///
/// The phone's copy is the record that survives the dongle: nothing the
/// dongle reports (a lower sequence, sequence 0, count 0, an error) deletes
/// or replaces it. When the dongle's log starts again below what is held
/// (erased, downgraded, or answering before its log was ready), what is held
/// is kept whole as an earlier log and a new one begins beside it.
/// Why this phone took the key's log to have started again. Kept with the
/// earlier log as its raw value, so a reason a later app version adds reads
/// as none here rather than spoiling the file.
enum RestartReason: String {
    /// The key reports a log id other than the one it gave before.
    case idChanged
    /// The key gave an id for this log and now gives none.
    case idGone
    /// A record number or the update counter went below one held.
    case numbersBack
    /// The silent total or the burst total went below one seen.
    case totalDown
}

/// What the key said about which log it keeps, as read with the current
/// log's stats: `id` is nil when it gave none.
struct LogIdentity: Codable, Equatable {
    var id: Data?
}

struct DongleLogStore: Codable {
    var name: String?
    var records: [UInt32: StoredRecord] = [:]
    var anchors: [TimeAnchor] = []
    var lastNotifiedSeq: UInt32?
    var lastSync: Date?
    /// The logs held before each restart, oldest first. Optional so that
    /// files written before it was added still decode.
    var earlier: [EarlierLog]?
    /// Set when a saved copy exists but could not be read (the phone locked,
    /// for one): this store is then never saved over it.
    var heldBack = false
    /// Versions of a held record the key reported later that differ where
    /// the key may never change a record, by sequence number. The record held
    /// stays as it was; these are kept beside it, first ones first.
    var changed: [UInt32: [StoredRecord]]?
    /// Bursts of requests made without a press, in the current log.
    var bursts: [StoredBurst]?
    /// Times the key reported that other firmware had written to its log.
    var notes: [OtherFirmwareNote]?
    /// What the key's firmware answered to the new format: 2 when it speaks
    /// it, 1 when it does not know the request (older firmware). Nil until
    /// asked. Any other value is the format its stats reply carried, which
    /// this app does not read (it then reads the log the older way).
    var logFormat: UInt8?
    /// The new format's bookkeeping for the current log.
    var seen: LogV2Seen?

    /// One log held before the dongle's log restarted. Its sequence and boot
    /// numbers belong to the numbering the dongle used then, so its records
    /// are dated only with its own clock anchors.
    struct EarlierLog: Codable {
        var records: [UInt32: StoredRecord]
        var anchors: [TimeAnchor]
        /// When this phone saw the dongle's log start again after it.
        var restartSeen: Date
        var changed: [UInt32: [StoredRecord]]?
        var bursts: [StoredBurst]?
        var notes: [OtherFirmwareNote]?
        /// The key's id for that log, when it gave one.
        var logId: Data?
        /// Why the log after it was taken to be a new one (a `RestartReason`
        /// raw value); nil in files written before reasons were kept.
        var restartReason: String?

        var reason: RestartReason? { restartReason.flatMap(RestartReason.init(rawValue:)) }
    }

    /// What the key said about the current log's id, read with its stats:
    /// nil until a stats reply was taken for this log.
    var logIdentity: LogIdentity?

    enum CodingKeys: String, CodingKey {
        case name, records, anchors, lastNotifiedSeq, lastSync, earlier, changed, bursts, notes, logFormat, seen,
             logIdentity
    }

    /// Versions kept beside one record. Past this the newest replaces the
    /// last kept, so the first ones and the latest are always there.
    static let changedVersionsKept = 16

    var maxSeq: UInt32? { records.keys.max() }

    /// The dongle's log starts below what this phone holds. What is held is
    /// kept as an earlier log; the anchors read in this sync (`fresh`) use
    /// the dongle's new numbering, so they go with the new log only.
    mutating func beginAfterRestart(seen: Date, fresh: [TimeAnchor], reason: RestartReason? = nil) {
        // An anchor read in this sync is the very value in `fresh`; one held
        // from before with the same boot and uptime but another time is the
        // old log's (boot numbers repeat across logs) and stays with it.
        let held = anchors.filter { !fresh.contains($0) }
        if !records.isEmpty || !held.isEmpty || !(bursts ?? []).isEmpty || !(notes ?? []).isEmpty {
            earlier = (earlier ?? []) + [EarlierLog(records: records, anchors: held, restartSeen: seen,
                                                    changed: changed, bursts: bursts, notes: notes,
                                                    logId: currentIdentity?.id, restartReason: reason?.rawValue)]
        }
        records = [:]
        anchors = []
        changed = nil
        bursts = nil
        notes = nil
        self.seen = nil
        logIdentity = nil
        lastNotifiedSeq = nil
        fresh.forEach { addAnchor($0) }
    }

    /// What the key said about the current log's id. Files written before
    /// it was kept separately carry it in `seen`.
    var currentIdentity: LogIdentity? { logIdentity ?? seen.map { LogIdentity(id: $0.logId) } }

    /// The last log id this phone saw from the key: the current log's, else
    /// that of the latest earlier log that had one.
    var lastLogId: Data? { currentIdentity?.id ?? earlier?.last(where: { $0.logId != nil })?.logId }

    /// The key's log id (stats bytes 27 to 34) against what this phone saw.
    /// A log that carries an id is another log when the key reports a
    /// different id, or none: the identity that showed it was the same log
    /// is gone, so continuity is not assumed. A log without one (from
    /// firmware before ids, or a stretch when the key gave none) is checked
    /// against the last id ever seen: the same id again is the same log as
    /// before the stretch, another is a new one, so a log without an id is
    /// never merged into one with a different id. An id where none was ever
    /// seen is the first run of firmware that gives one, over the same log:
    /// recorded, not a restart; the other signals still guard that moment.
    func idReason(_ now: Data?) -> RestartReason? {
        if let had = currentIdentity?.id {
            guard let now else { return .idGone }
            return now == had ? nil : .idChanged
        }
        guard let now, let had = lastLogId else { return nil }
        return now == had ? nil : .idChanged
    }

    /// Why the key's log is a new one, or nil when it carries on. The id
    /// settles it first (see `idReason`). Then a next sequence number at or
    /// below the newest record held, or, from a key that speaks the new
    /// format, an update counter, silent total or burst total below one it
    /// reported before: the key writes each of those to flash before it
    /// rises, so only an erase lowers them.
    /// The count of requests without a press is not among them: the key
    /// writes it only when a burst begins and once a minute, so a power cut
    /// can take back up to a minute of it (see `noteCountsLost`). The boot
    /// number is never one: a power-up that writes nothing leaves the next
    /// showing the same one.
    func restartReason(nextSeq: UInt32, stats: LogStats? = nil) -> RestartReason? {
        if let stats, let reason = idReason(stats.logId) { return reason }
        if let held = maxSeq, nextSeq <= held { return .numbersBack }
        guard let stats, let seen else { return nil }
        if stats.update < seen.update { return .numbersBack }
        if stats.silentTotal < seen.silentTotal || stats.burstsTotal < seen.burstsTotal { return .totalDown }
        return nil
    }

    func restarted(nextSeq: UInt32, stats: LogStats? = nil) -> Bool {
        restartReason(nextSeq: nextSeq, stats: stats) != nil
    }

    /// A count of requests without a press below the last one seen, in a
    /// log that did not restart: up to a minute of counts lost to a power
    /// cut. Noted quietly; nothing held changes.
    mutating func noteCountsLost(_ stats: LogStats, at date: Date) {
        guard let s = seen, stats.requestsTotal < s.requestsTotal else { return }
        seen?.countsLost = date
    }

    /// Take a record read from the key. A new one is added. One held is
    /// replaced only by the key's own rewrite of it in place (a higher update
    /// counter), keeping when it was first seen. A version that differs where
    /// the key may never change a record is kept beside the one held, which
    /// stays; with `keepConflict` false it is not kept, because the caller
    /// keeps it until a restart has been ruled out. A copy with a lower
    /// update counter is left out, unless `olderIsConflict` (a sync read
    /// that came back lower a second time): then it is kept beside too.
    @discardableResult
    mutating func mergeRecord(_ rec: StoredRecord, keepConflict: Bool = true,
                              olderIsConflict: Bool = false) -> RecordMerge {
        guard let held = records[rec.seq] else {
            records[rec.seq] = rec
            return .added
        }
        var verdict = RecordMerge.judge(held: held, read: rec)
        if verdict == .older, olderIsConflict { verdict = .conflict }
        switch verdict {
        case .updated:
            var newer = rec
            newer.firstSeen = held.firstSeen
            records[rec.seq] = newer
        case .conflict where keepConflict:
            var all = changed ?? [:]
            var versions = all[rec.seq] ?? []
            if !versions.contains(where: { $0.raw == rec.raw }) {
                if versions.count >= Self.changedVersionsKept { versions.removeLast() }
                versions.append(rec)
                all[rec.seq] = versions
                changed = all
            }
        default:
            break
        }
        return verdict
    }

    /// Take a burst read from the key. One already held (the same burst,
    /// whatever slot) takes the later read's counts where they are higher; a
    /// new one is added. None is ever removed: a slot the key reuses holds a
    /// new burst, and the old one stays here.
    @discardableResult
    mutating func mergeBurst(_ b: StoredBurst) -> RecordMerge {
        var list = bursts ?? []
        defer { bursts = list }
        if b.open {
            for i in list.indices where !list[i].sameBurst(as: b) { list[i].open = false }
        }
        if let i = list.firstIndex(where: { $0.sameBurst(as: b) }) {
            return list[i].absorb(b) ? .updated : .unchanged
        }
        list.append(b)
        return .added
    }

    /// The key says which burst is open now (nil: none). Every other one held
    /// is shown as no longer open.
    mutating func settleOpenBurst(identity: [UInt8]?) {
        guard var list = bursts else { return }
        for i in list.indices where list[i].open && list[i].identity != identity { list[i].open = false }
        bursts = list
    }

    /// The open burst's exact count, from stats read in the same sync that
    /// found it open (`silentTotal`, 0xF2). A total below the one at its
    /// beginning does not fit it, so no exact count is claimed.
    mutating func countOpenBurst(identity: [UInt8], silentTotal: UInt32) {
        guard var list = bursts, let i = list.firstIndex(where: { $0.identity == identity }) else { return }
        let b = list[i]
        list[i].exactSilent = silentTotal >= b.silentAtBegin ? silentTotal - b.silentAtBegin : nil
        // The key's total says more was signed than the list accounts for:
        // the list is short (a power cut, or a list missing at power-up).
        if let exact = list[i].exactSilent, Int(exact) > b.signedWithoutPress { list[i].sitesUnavailable = true }
        bursts = list
    }

    /// Slots to read again for a list the key could not read: those whose
    /// latest burst held still lacks it. A slot the key has since given to a
    /// newer burst is not, as the old list is gone with it.
    var slotsMissingSites: Set<UInt8> {
        var latest: [UInt8: StoredBurst] = [:]
        for b in bursts ?? [] {
            if let held = latest[b.slot], (held.firstSeen, held.afterSeq) > (b.firstSeen, b.afterSeq) { continue }
            latest[b.slot] = b
        }
        return Set(latest.values.filter { $0.sitesUnavailable == true }.map(\.slot))
    }

    /// The key's count of stretches written by other firmware (0xF2 byte 26,
    /// every stretch, stopping at 255). Any rise past what this phone last
    /// saw adds one note; the same count is never noted twice in a row.
    mutating func noteOtherFirmware(epochs: UInt8, at date: Date) {
        guard epochs > (seen?.epochs ?? 0), notes?.last?.epochs != epochs else { return }
        notes = (notes ?? []) + [OtherFirmwareNote(seen: date, epochs: epochs)]
    }

    /// Keep an anchor once. The same moment read again (from the key, or as
    /// this phone saw it) has the same boot and uptime and a time within the
    /// link's jitter; another power-up with the same boot number and uptime
    /// is seconds or more apart, and is kept as its own.
    mutating func addAnchor(_ a: TimeAnchor) {
        if anchors.contains(where: {
            $0.boot == a.boot && $0.uptimeMs == a.uptimeMs && abs($0.unixMs - a.unixMs) <= TimeResolver.jitterMs
        }) { return }
        anchors.append(a)
        if anchors.count > 300 { anchors.removeFirst(anchors.count - 300) }
    }

    static func url(_ id: UUID) -> URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("dongle-logs", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("\(id.uuidString).json")
    }

    /// The saved copy. One that is there but cannot be read is never taken
    /// for none: the store comes back held back, so nothing saves over it.
    /// One that reads but does not decode is moved aside, never overwritten.
    static func load(_ id: UUID) -> DongleLogStore {
        let file = url(id)
        guard FileManager.default.fileExists(atPath: file.path) else { return DongleLogStore() }
        guard let data = try? Data(contentsOf: file) else {
            var held = DongleLogStore()
            held.heldBack = true
            return held
        }
        if let s = try? JSONDecoder().decode(DongleLogStore.self, from: data) { return s }
        let stamp = Int(Date().timeIntervalSince1970)
        let aside = file.deletingPathExtension().appendingPathExtension("unreadable-\(stamp).json")
        guard (try? FileManager.default.moveItem(at: file, to: aside)) != nil else {
            var held = DongleLogStore()
            held.heldBack = true
            return held
        }
        return DongleLogStore()
    }

    func save(_ id: UUID) {
        guard !heldBack, let data = try? JSONEncoder().encode(self) else { return }
        // Readable after first unlock so background Bluetooth wakeups can append.
        try? data.write(to: Self.url(id), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}

/// Dates log records from clock anchors. The dongle has no RTC; it stamps each
/// record with (boot counter, ms since power-up). A connecting phone writes its
/// clock in, which pins one moment of that power session to real time and so
/// dates every record of the session, before or after the phone arrived.
/// A session no phone saw gets a window: after the last known moment of an
/// earlier session, before the first known moment of a later one, and never
/// later than when this phone first received the record.
enum TimeResolver {
    /// Signed ms from `from` to `to` within one power session. Uptime is a
    /// 32-bit ms counter, so this holds within ±24.8 days of the anchor.
    static func delta(_ from: UInt32, _ to: UInt32) -> Int64 {
        Int64(Int32(bitPattern: to &- from))
    }

    /// How far apart two anchors of one power-up may put its power-on time
    /// (unix ms less uptime). The phone stamps an anchor when the key's
    /// answer arrives, a Bluetooth connection event or a few later, and
    /// anchors left by other phones carry their own clocks: up to 2 s
    /// between them. The key's uptime runs on its low-frequency clock, which
    /// a crystal keeps within 20 to 50 ppm and the calibrated RC within about
    /// 250: 250 ppm of the larger uptime, about 18 minutes at the 32-bit
    /// counter's 49.7 days. Two power-ups with the same boot number are told
    /// apart by more than the earlier anchor's own uptime (the later one
    /// began after that anchor was taken), and that is far above this for
    /// any anchor taken past the first 2 s.
    static let jitterMs: Int64 = 2000
    static func tolerance(_ a: TimeAnchor, _ b: TimeAnchor) -> Int64 {
        jitterMs + Int64(max(a.uptimeMs, b.uptimeMs) / 4000)
    }

    /// The anchors of the one power-up that records of a boot number can
    /// come from: the last one that used it, since a power-up that writes
    /// anything moves the boot counter on. Anchors of a boot number group
    /// into power-ups by their implied power-on time. Nil when the groups
    /// cannot be told apart: then no record of that boot number is given an
    /// exact time.
    static func lastPowerUp(_ anchors: [TimeAnchor]) -> [TimeAnchor]? {
        let sorted = anchors.sorted { powerOn($0) < powerOn($1) }
        var groups: [[TimeAnchor]] = []
        for a in sorted {
            guard let group = groups.last else { groups.append([a]); continue }
            // One power-up: the power-on times agree within the tolerance
            // with every anchor of the group (not just the nearest, so a
            // group can't creep). Two: this one was powered on after every
            // anchor of the group before it was taken. Both, or neither, and
            // they can't be told apart.
            let same = group.allSatisfy { powerOn(a) - powerOn($0) <= tolerance($0, a) }
            let apart = group.allSatisfy { powerOn(a) > $0.unixMs }
            switch (same, apart) {
            case (true, false): groups[groups.count - 1].append(a)
            case (false, true): groups.append([a])
            default: return nil
            }
        }
        return groups.last
    }

    static func powerOn(_ a: TimeAnchor) -> Int64 { a.unixMs - Int64(a.uptimeMs) }

    /// What one log's anchors and records say about time.
    struct Context {
        /// Per boot number, the anchors records of it may be dated from;
        /// nil where its power-ups cannot be told apart.
        private var byBoot: [UInt16: [TimeAnchor]?] = [:]
        private var known: [(boot: UInt16, date: Date)] = []
        private(set) var exact: [UInt32: Date] = [:]

        init(records: [UInt32: StoredRecord], anchors: [TimeAnchor]) {
            for (boot, list) in Dictionary(grouping: anchors, by: \.boot) {
                byBoot[boot] = .some(TimeResolver.lastPowerUp(list))
            }
            // Every anchor is a known moment for the windows of other boots,
            // the earlier power-ups with a repeated number included.
            known = anchors.map { ($0.boot, Date(timeIntervalSince1970: Double($0.unixMs) / 1000)) }
            for r in records.values {
                guard let d = exactDate(boot: r.boot, uptimeMs: r.uptimeMs, seen: r.firstSeen) else { continue }
                exact[r.seq] = d
                known.append((r.boot, d))
            }
        }

        /// From the nearest anchor of the record's power-up, which keeps
        /// clock drift smallest; nil when no phone saw that power-up, when its
        /// power-ups can't be told apart, or when that time would fall after
        /// this phone first received it (then it is not from that power-up).
        func exactDate(boot: UInt16, uptimeMs: UInt32, seen: Date) -> Date? {
            guard let group = byBoot[boot] ?? nil, let a = group.min(by: {
                abs(delta($0.uptimeMs, uptimeMs)) < abs(delta($1.uptimeMs, uptimeMs))
            }) else { return nil }
            let span = delta(a.uptimeMs, uptimeMs)
            let ms = a.unixMs + span
            // The anchor's own jitter plus the key's clock drift over the span.
            let latest = Int64(seen.timeIntervalSince1970 * 1000) + TimeResolver.jitterMs + abs(span) / 4000
            guard ms <= latest else { return nil }
            return Date(timeIntervalSince1970: Double(ms) / 1000)
        }

        /// A moment of power session `boot`, which the phone knew of by `seen`.
        func time(boot: UInt16, uptimeMs: UInt32, seen: Date) -> RecordTime {
            if let d = exactDate(boot: boot, uptimeMs: uptimeMs, seen: seen) { return .exact(d) }
            let after = known.filter { $0.boot < boot }.map(\.date).max()
            let later = known.filter { $0.boot > boot }.map(\.date).min()
            return .window(after: after, before: [later, seen].compactMap { $0 }.min())
        }
    }

    static func resolve(_ store: DongleLogStore) -> [UInt32: RecordTime] {
        resolve(records: store.records, anchors: store.anchors)
    }

    /// One log's records, dated with that log's own anchors only.
    static func resolve(records: [UInt32: StoredRecord], anchors: [TimeAnchor]) -> [UInt32: RecordTime] {
        let context = Context(records: records, anchors: anchors)
        var out: [UInt32: RecordTime] = [:]
        for r in records.values {
            if let d = context.exact[r.seq] { out[r.seq] = .exact(d); continue }
            out[r.seq] = context.time(boot: r.boot, uptimeMs: r.uptimeMs, seen: r.firstSeen)
        }
        return out
    }
}

/// One record ready for display, from any dongle.
struct FIDORecord: Identifiable {
    var id: String { "\(dongleID.uuidString)-\(log)-\(seq)" }
    let dongleID: UUID
    let dongleName: String
    /// Which of the dongle's logs it is from: 0 for the oldest held, rising
    /// with each restart. Sequence numbers repeat across logs.
    let log: Int
    let seq: UInt32
    let boot: UInt16
    let uptimeMs: UInt32
    let op: UInt8
    let result: UInt8
    let slot: UInt8
    let flags: UInt8
    let rpIdHash: Data
    let time: RecordTime
    /// The whole record held, for the fields of version 2.
    let stored: StoredRecord
    /// Versions the key reported later that differ where it may never
    /// change a record. The one shown is the one this phone saw first.
    let changedOnKey: [StoredRecord]
    /// Written by firmware older than the key runs now, which kept requests
    /// made without a press as ordinary records.
    let fromOlderFirmware: Bool

    var sortDate: Date? { time.sortDate }
}

/// One burst ready for display.
struct BurstRow: Identifiable {
    var id: String {
        "\(dongleID.uuidString)-\(log)-burst-\(burst.afterSeq)-\(burst.firstBoot)-\(burst.firstUptimeMs)"
    }
    let dongleID: UUID
    let dongleName: String
    let log: Int
    let burst: StoredBurst
    let first: RecordTime
    let latest: RecordTime
    /// Still the key's open burst at the last sync (current log only).
    let stillOpen: Bool

    var sortDate: Date? { latest.sortDate }
}

/// The key reported that other firmware wrote to its log.
struct OtherFirmwareRow: Identifiable {
    var id: String { "\(dongleID.uuidString)-\(log)-epochs-\(note.epochs)-\(note.seen.timeIntervalSince1970)" }
    let dongleID: UUID
    let dongleName: String
    let log: Int
    let note: OtherFirmwareNote
}

/// Where a dongle's log started again: everything below it on the list is
/// from the log this phone held before (`log`), kept as it was.
struct LogRestart: Identifiable {
    var id: String { "\(dongleID.uuidString)-restart-\(log)" }
    let dongleID: UUID
    let dongleName: String
    /// The log that ends here.
    let log: Int
    /// When this phone saw the dongle's log start again.
    let seen: Date
    /// Why this phone took it for a new log; nil for restarts saved before
    /// reasons were kept.
    let reason: RestartReason?
}

/// One row of the Activity list: a record, a burst, a note, or a restart
/// between two logs.
enum ActivityEntry: Identifiable {
    case record(FIDORecord)
    case burst(BurstRow)
    case otherFirmware(OtherFirmwareRow)
    case restart(LogRestart)

    var id: String {
        switch self {
        case .record(let r): return r.id
        case .burst(let b): return b.id
        case .otherFirmware(let n): return n.id
        case .restart(let m): return m.id
        }
    }
}

/// Builds the Activity list from the stores.
enum ActivityBuilder {
    typealias Row = (entry: ActivityEntry, date: Date?)

    /// One dongle's rows, newest first: its current log, then for each
    /// restart the marker and the log held before it. Within a log, records,
    /// bursts and notes go by date, newest first; equal or unknown dates go
    /// by their place in the key's own sequence (a burst began after the
    /// record before `afterSeq`). The order between logs is the dongle's,
    /// whatever the dates say.
    static func rows(id: UUID, name: String, store: DongleLogStore) -> [Row] {
        let held = store.earlier ?? []
        let speaksV2 = store.logFormat == 2
        var list: [Row] = []
        for index in stride(from: held.count, through: 0, by: -1) {
            let current = index == held.count
            let records = current ? store.records : held[index].records
            let anchors = current ? store.anchors : held[index].anchors
            let changed = (current ? store.changed : held[index].changed) ?? [:]
            let bursts = (current ? store.bursts : held[index].bursts) ?? []
            let notes = (current ? store.notes : held[index].notes) ?? []
            let context = TimeResolver.Context(records: records, anchors: anchors)
            let times = TimeResolver.resolve(records: records, anchors: anchors)
            var items: [(row: Row, pos: Double)] = []
            for r in records.values {
                let rec = FIDORecord(dongleID: id, dongleName: name, log: index, seq: r.seq, boot: r.boot,
                                     uptimeMs: r.uptimeMs, op: r.op, result: r.result, slot: r.slot,
                                     flags: r.flags, rpIdHash: r.rpIdHash,
                                     time: times[r.seq] ?? .window(after: nil, before: r.firstSeen),
                                     stored: r, changedOnKey: changed[r.seq] ?? [],
                                     fromOlderFirmware: speaksV2 && r.raw?.count == 47 && r.version == 1)
                items.append(((.record(rec), rec.sortDate), Double(r.seq)))
            }
            for b in bursts {
                let row = BurstRow(dongleID: id, dongleName: name, log: index, burst: b,
                                   first: context.time(boot: b.firstBoot, uptimeMs: b.firstUptimeMs, seen: b.firstSeen),
                                   latest: context.time(boot: b.latestBoot, uptimeMs: b.latestUptimeMs, seen: b.latestSeen),
                                   stillOpen: current && b.open && !b.closed)
                items.append(((.burst(row), row.sortDate), Double(b.afterSeq) - 0.5))
            }
            for n in notes {
                let row = OtherFirmwareRow(dongleID: id, dongleName: name, log: index, note: n)
                items.append(((.otherFirmware(row), n.seen), Double.greatestFiniteMagnitude))
            }
            items.sort {
                if let a = $0.row.date, let b = $1.row.date, a != b { return a > b }
                return $0.pos > $1.pos
            }
            if index < held.count {
                // The marker takes the date of the newest row below it.
                let mark = LogRestart(dongleID: id, dongleName: name, log: index, seen: held[index].restartSeen,
                                      reason: held[index].reason)
                list.append((.restart(mark), items.first?.row.date ?? held[index].restartSeen))
            }
            list += items.map(\.row)
        }
        return list
    }

    /// The dongles' lists merged by date, each keeping its own order.
    static func merge(_ lists: [[Row]]) -> [ActivityEntry] {
        var heads = Array(repeating: 0, count: lists.count)
        var merged: [ActivityEntry] = []
        while true {
            var pick: Int?
            for i in lists.indices where heads[i] < lists[i].count {
                guard let p = pick else { pick = i; continue }
                // Newer first; an undated row waits behind dated ones.
                switch (lists[i][heads[i]].date, lists[p][heads[p]].date) {
                case let (a?, b?) where a > b: pick = i
                case (_?, nil): pick = i
                default: break
                }
            }
            guard let i = pick else { break }
            merged.append(lists[i][heads[i]].entry)
            heads[i] += 1
        }
        return merged
    }
}

private func le16(_ b: [UInt8], _ i: Int) -> UInt16 { UInt16(b[i]) | (UInt16(b[i + 1]) << 8) }
private func le32(_ b: [UInt8], _ i: Int) -> UInt32 {
    UInt32(b[i]) | (UInt32(b[i + 1]) << 8) | (UInt32(b[i + 2]) << 16) | (UInt32(b[i + 3]) << 24)
}

/// After a PIN set or change whose outcome this phone did not see, the key
/// may hold it for a press for 30 s from when it parked it. It parked it, if
/// at all, by the time this phone lost track of it (the last fragment had
/// reached it), so 32 s from then covers the park with a margin for the
/// key's own handling. Kept per key on its connection: no PIN request goes
/// to that key until the hold ends, whichever screen asks.
struct PinHold: Equatable {
    static let seconds: TimeInterval = 32
    private(set) var until: Date = .distantPast

    /// Start or extend the hold; never shortens one already running.
    mutating func begin(at now: Date) { until = max(until, now.addingTimeInterval(Self.seconds)) }
    func blocks(at now: Date) -> Bool { now < until }
}

// MARK: - Typing with acknowledgement

/// One thing for the dongle to type: a run of text, or a single key.
enum TypeStep {
    case text(String)
    case key(SpecialKey)
}

enum TypeOutcome: Equatable {
    case done
    /// Stopped on request before step `at`; the earlier steps were typed.
    case stopped(at: Int)
    case failed(String)
}

/// Lets the caller stop a typing job between steps from any thread.
final class TypeAbort {
    private let lock = NSLock()
    private var flag = false
    var aborted: Bool {
        get { lock.lock(); defer { lock.unlock() }; return flag }
        set { lock.lock(); flag = newValue; lock.unlock() }
    }
}

final class TypeJob {
    let steps: [TypeStep]
    let abort: TypeAbort?
    let completion: (TypeOutcome) -> Void
    var index = 0
    var retried = false
    /// Tells a timeout which send it belongs to.
    var token = 0

    init(steps: [TypeStep], abort: TypeAbort?, completion: @escaping (TypeOutcome) -> Void) {
        self.steps = steps; self.abort = abort; self.completion = completion
    }
}

/// Messages the dongle relays from the computer it is plugged into, and the
/// tap on the notification they can raise. The vault sets these.
enum BrowserRelay {
    static let fillCategory = "HIDHOP_FILL"
    /// A relayed line and the dongle it came through (main queue).
    static var lineHandler: ((Data, UUID) -> Void)?
    /// The user tapped a fill notification (main queue).
    static var notificationTapped: (() -> Void)?
}

// MARK: - Status light

/// What is known about a dongle's status light settings on this connection.
enum StatusLightProbe {
    /// Not asked yet (no unlocked session so far).
    case unknown
    case asking
    /// The dongle refused the question or did not answer: it has no
    /// adjustable light, and the app shows no controls for one.
    case absent
    /// The settings the dongle last reported.
    case present(StatusLightSettings)
}

/// Why a status light request got no usable reply.
enum StatusLightLinkError: Error, Equatable {
    case notConnected
    case busy
    case timeout
    /// The dongle's ordinary error reply to the command (its status code).
    case refused(UInt8)
    case malformed
}

// MARK: - Secure element

/// What is known about a dongle's secure element on this connection.
enum SecureElementProbe {
    /// Not asked yet (no unlocked session so far).
    case unknown
    case asking
    /// The dongle refused the question, did not answer, or said it has none.
    case absent
    case present(SecureElementInfo)
}

/// Why a secure-element request got no usable reply.
enum SecureElementLinkError: Error, Equatable {
    case notConnected
    case busy
    case timeout
    /// The dongle's ordinary error reply to the command (its status code).
    case refused(UInt8)
    case malformed
    case tooLong
    /// The slot is outside 0...15, so no request was built or sent.
    case badSlot

    var message: String {
        switch self {
        case .notConnected: return "That dongle is not connected and unlocked."
        case .busy: return "The dongle is still answering the last request."
        case .timeout: return "The dongle did not answer in time."
        case .refused(0x03): return "The dongle's session had lapsed. It is unlocking again; try once more."
        case .refused(let code):
            return "The dongle refused the request (\(StatusCode(rawValue: code)?.description ?? "code \(code)"))."
        case .malformed: return "The dongle's answer was not in a form this app understands."
        case .tooLong: return "This Bluetooth connection cannot carry the request."
        case .badSlot: return "The dongle named a key slot the element does not have, so nothing was sent."
        }
    }
}

// MARK: - Per-dongle link

/// Which sign-in log format this connection speaks.
enum LinkLogFormat {
    /// Not asked on this connection yet.
    case unknown
    /// The dongle answered the announcement: the new format's ops.
    case v2
    /// The dongle does not know the announcement (older firmware).
    case v1
}

/// One burst slot being read: two halves, the site list, then the first
/// half again to make sure the slot still holds the same burst.
struct BurstRead {
    let slot: UInt8
    var firstHalf: Data?
    var secondHalf: Data?
    /// How long the site list is, by the latest word from the dongle.
    var entries = 0
    var sites: [Data] = []
    /// The dongle could not read the list: no more entries are asked for.
    var sitesUnavailable = false
    var verifying = false
}

/// One security-key PIN operation from the phone: the dongle it is for,
/// fixed when it starts, and an id of its own. The press prompt carries both,
/// so only the screen whose request the dongle holds shows it, and never for
/// another dongle.
struct PinExchange: Equatable {
    let dongleID: UUID
    let id = UUID()
}

/// The phone's PIN request is waiting for a press on this dongle.
struct PressPrompt: Equatable {
    let exchange: PinExchange
    let dongleName: String
    /// The dongle reported its status light set to dark, so it shows nothing.
    let lightDark: Bool

    var dongleID: UUID { exchange.dongleID }
}

/// What the Activity screen says about one dongle above the list.
struct DongleLogHeader: Identifiable, Equatable {
    let id: UUID
    let name: String
    /// 1: the dongle's firmware does not separate requests made without a
    /// press. 2: it does. Nil: not asked yet. Any other value: its stats
    /// carried a format this app does not read.
    let logFormat: UInt8?
    let seen: LogV2Seen?
    /// The last sync was refused or went unanswered, and the retries ran out.
    var syncGaveUp = false
}

final class DongleLink {
    let id: UUID
    var peripheral: CBPeripheral
    var name: String
    var cmd: CBCharacteristic?
    var resp: CBCharacteristic?
    var state: ConnectionState = .disconnected

    // PIN session
    var authenticated = false
    var needsPin = false
    var attemptsRemaining = 3
    var pendingPin: String?
    var pendingPinFromStore = false
    var lastSilentAuthAttempt: Date?
    var pendingDeviceName: String?

    // Log sync: time sync -> anchors -> log info -> missing records
    var store: DongleLogStore
    var syncing = false
    var syncAgain = false
    var anchorTotal = 0
    var anchorIndex = 0
    var fetchIndices: [UInt16] = []
    /// Syncs the dongle refused in a row (its log not ready, for one).
    var syncRefusals = 0
    /// The retries after refused syncs ran out; Activity says so until a
    /// sync completes.
    var syncGaveUp = false
    /// Tells the step watchdog which request it belongs to.
    var syncStep = 0
    /// Something asked for bursts to be read again while a sync ran.
    var burstsAgain = false
    /// This sync skipped the clock (a push asked for it).
    var lightRound = false

    // The sign-in log's new format on this connection. The dongle keeps the
    // announcement per connection, so it is made again after a reconnect.
    var logFormat: LinkLogFormat = .unknown
    /// A stats reply (0xF2) this phone asked for is due. One that comes
    /// unasked means the dongle's queue of pushes overflowed: read everything.
    var statsAsked = false
    /// This round of the new format's sync.
    var round: LogV2Round?
    /// The burst slots still to read in this round, and the one being read.
    var burstQueue: [UInt8] = []
    var burstRead: BurstRead?
    /// Every burst slot read this round went as planned.
    var burstsClean = true
    /// Slots a push (0xFB) named since they were last read.
    var burstDirty: Set<UInt8> = []
    /// Records to read again in the next round: one a push showed differing
    /// from the copy held, or one a read brought back with a lower update
    /// counter. Each leaves the set only once a round has read it.
    var recheckSeqs: Set<UInt32> = []
    /// Copies pushed (0xFA) that differ where a record may never change. Kept
    /// until the next round's restart check, then stored: beside the copy
    /// held if the log did not restart, or as the new log's own.
    var pushedConflicts: [UInt32: [StoredRecord]] = [:]
    /// Records a sync read brought back with a lower update counter once; a
    /// second time, that copy is kept beside the one held.
    var lowerOnce: Set<UInt32> = []
    /// The reply the sync step in flight waits for. Any other sync reply, a
    /// late one or a second one, is not taken.
    var expecting: UInt8?
    /// Where the records being fetched lie: the first sequence number of the
    /// window the fetch was planned from, and its length. A record read back
    /// from far outside it is not taken.
    var fetchFirst: UInt32 = 0
    var fetchCount: UInt32 = 0
    /// Read everything again: an unasked stats reply.
    var fullRescan = false

    // The phone's PIN set or change waits for a press on the dongle (status
    // 0x08 for 0xDA): the prompt is shown from that frame, never on a timer.
    var ctapPressWaiting = false
    /// The PIN operation in flight, and whether its request is one the
    /// dongle holds for a press (a set or change). Only such a request may
    /// raise the prompt.
    var ctapExchange: PinExchange?
    var ctapWaitsForPress = false

    /// The user tapped Disconnect: stay off until they connect it again.
    var paused = false

    /// The typing job in progress, if any.
    var typeJob: TypeJob?

    /// Face ID answer waiting for the PIN session to come back. It expires
    /// with the ask (the dongle waits 30 s), so it can never be sent for a
    /// later ask that happens to reuse the id.
    var pendingUVResult: (id: UInt8, approved: Bool, at: Date)?
    /// The last answer sent, kept until the dongle accepts it.
    var sentUVResult: (id: UInt8, approved: Bool, at: Date)?

    // One CTAP PIN-management exchange at a time; `ctapToken` tells a timer
    // or a late reply which exchange it belongs to.
    var ctapWaiter: ((Result<Data, Error>) -> Void)?
    var ctapRx = Data()
    var ctapToken = 0
    /// Tells a timer which arming of the timeout it is (0x08 re-arms it).
    var ctapTimer = 0
    /// After a timeout, a late reply may still arrive; ignore replies and
    /// refuse new exchanges until then, so it can't answer the next one.
    var ctapQuietUntil = Date.distantPast
    /// No PIN request goes to this key until it ends (see `PinHold`).
    var pinHold = PinHold()

    /// Seqs the current sync expects, index-aligned with `fetchIndices`.
    var fetchSeqs: [UInt32] = []
    /// Anchors learned during the current sync (kept if the store is reset).
    var syncAnchors: [TimeAnchor] = []
    /// Restored by iOS before Bluetooth was on: discover once powered on.
    var needsAdopt = false
    /// Security-key service characteristics, for attaching when made active.
    var securityChars: [CBCharacteristic]?

    // Secure element: what this connection learned, and the one request in
    // flight. `seToken` tells a timer which request it belongs to.
    var seProbe: SecureElementProbe = .unknown
    var seWaiter: (request: UInt8, reply: UInt8, frame: (Data) -> Void, fail: (SecureElementLinkError) -> Void)?
    var seToken = 0
    /// After a timeout a late reply may still arrive; take no new request
    /// until then, so it cannot be read as the answer to a newer challenge.
    var seQuietUntil = Date.distantPast

    // Status light settings: what this connection learned, and the one
    // request in flight. `lightToken` tells a timer which request it
    // belongs to.
    var lightProbe: StatusLightProbe = .unknown
    var lightWaiter: (request: UInt8, frame: (Data) -> Void, fail: (StatusLightLinkError) -> Void)?
    var lightToken = 0
    /// After a timeout a late reply may still arrive; take no new request
    /// until then, so it cannot be read as the answer to a newer change.
    var lightQuietUntil = Date.distantPast

    init(peripheral: CBPeripheral, name: String?) {
        self.id = peripheral.identifier
        self.peripheral = peripheral
        self.store = DongleLogStore.load(peripheral.identifier)
        self.name = name ?? store.name ?? peripheral.name ?? "HID-HOP"
    }

    var ready: Bool { state == .connected && cmd != nil && resp?.isNotifying == true }
}

// MARK: - BLE Manager

class BLEManager: NSObject, ObservableObject {
    /// One instance per process. iOS can relaunch the app in the background for
    /// a Bluetooth event before any view exists; the app delegate creates this
    /// at launch so the restored central is there to receive it.
    static let shared = BLEManager()

    let securityKeys = SecurityKeyManager()

    // Published state (mirrors the active dongle)
    @Published var connectionState: ConnectionState = .disconnected
    @Published var isScanning = false
    @Published var discoveredDevices: [DiscoveredDevice] = []
    @Published var connectedDeviceName: String?
    @Published var lastStatusMessage: String?
    @Published var gpioState: GPIOState = GPIOState()
    @Published var isAuthenticated: Bool = false
    @Published var needsPinVerification: Bool = false
    @Published var pinAttemptsRemaining: Int = 3
    @Published var showPinPrompt: Bool = false

    // Every known dongle, and which one the remote controls
    @Published var dongles: [DongleSummary] = []
    @Published var activeDongleID: UUID?

    /// The secure element each connected dongle reported, by dongle. A dongle
    /// is here only while connected and only if it answered the question
    /// itself: this, not the model, is what makes the app offer the feature.
    @Published var secureElements: [UUID: SecureElementInfo] = [:]

    /// The status light settings each connected, unlocked dongle reported,
    /// by dongle. A dongle is here only if it answered the question itself,
    /// which is what makes the app show the controls; the values are always
    /// the dongle's last report, never what the app asked for.
    @Published var statusLights: [UUID: StatusLightSettings] = [:]

    // Merged audit log from every dongle, newest first
    @Published var fidoLog: [FIDORecord] = []
    /// The Activity list: every record, burst, note and restart marker, newest first.
    @Published var activity: [ActivityEntry] = []
    /// One line per known dongle for the top of Activity.
    @Published var logHeaders: [DongleLogHeader] = []
    /// Per key, when its PIN hold ends (see `PinHold`), for the screens.
    @Published private(set) var pinHolds: [UUID: Date] = [:]
    @Published var fidoLogSyncing = false
    /// Set while the dongle holds the phone's PIN set or change waiting for
    /// a press, from the dongle's own word that it waits; cleared when the
    /// exchange ends.
    @Published var pressPrompt: PressPrompt?

    /// Whether the Bluetooth permission question has been answered, either
    /// way. Until it has, there is no central manager (see `makeCentral`).
    @Published private(set) var bluetoothAnswered = CBManager.authorization != .notDetermined
    /// Bluetooth was refused, or is restricted, for this app.
    @Published private(set) var bluetoothDenied = BLEManager.refused(CBManager.authorization)
    /// At least one dongle has been added on this phone, in range or not.
    @Published private(set) var remembersADongle = false

    var isConnected: Bool { connectionState == .connected }

    /// The Bluetooth access PIN every dongle ships with (the firmware's
    /// default). Known here only to warn about it; it is never shown.
    static let factoryAccessPin = "123456"

    /// Whether the PIN saved for the active dongle, which is the one that last
    /// unlocked it, is still the factory PIN. Read-only: unlocking is unchanged.
    func activeDongleHasFactoryPin() -> Bool {
        #if targetEnvironment(simulator)
        if Self.accessPinDemo != nil { return true }
        #endif
        guard let id = activeDongleID else { return false }
        return getSavedPin(for: id) == Self.factoryAccessPin
    }

    private static func refused(_ authorization: CBManagerAuthorization) -> Bool {
        authorization == .denied || authorization == .restricted
    }

    private static let pinKeyPrefix = "device_pin_"
    private static let keychainService = "com.brewer.hidhop.device-pin"
    private static let restoreID = "com.brewer.hidhop.central"
    private let knownKey = "knownDongleUUIDs"
    private let activeKey = "activeDongleUUID"
    private let legacyLastKey = "lastDongleUUID"

    /// Nil until Bluetooth may be used: creating a central manager is what
    /// makes iOS ask for Bluetooth permission.
    private var centralManager: CBCentralManager?
    /// A search was asked for before the new central reported its state.
    private var scanWhenReady = false
    private var links: [UUID: DongleLink] = [:]
    private var scanning = false
    /// Background scan for known dongles iOS could not retrieve directly.
    private var scanningForKnown = false

    private let serviceUUID = CBUUID(string: "F8B34000-6E8B-4B5A-9F3E-2C1D4A8E7F00")
    private let cmdCharUUID = CBUUID(string: "F8B34001-6E8B-4B5A-9F3E-2C1D4A8E7F00")
    private let respCharUUID = CBUUID(string: "F8B34002-6E8B-4B5A-9F3E-2C1D4A8E7F00")

    private let protocol_ = HIDProtocol()
    private let bleQueue = DispatchQueue(label: "com.brewer.ble", qos: .userInteractive)

    override init() {
        super.init()
        migrateKnown()
        remembersADongle = !knownIDs.isEmpty
        // Someone who has answered the Bluetooth question before gets the
        // central at launch, as always: a paired dongle reconnects, and a
        // background relaunch for a Bluetooth event finds the restored
        // central. Someone who has never been asked is asked only when they
        // search for a dongle (startScanning), not when the app opens.
        if CBManager.authorization != .notDetermined { makeCentral() }
        NotificationCenter.default.addObserver(
            forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main
        ) { [weak self] _ in self?.attemptAutoConnect() }
        bleQueue.async { self.rebuildLog() }
        #if targetEnvironment(simulator)
        if Self.secureElementDemo { bleQueue.async { self.publish() } }
        if let unlocked = Self.accessPinDemo {
            DispatchQueue.main.async {
                self.activeDongleID = Self.secureElementDemoID
                self.connectedDeviceName = "Demo dongle"
                self.connectionState = .connected
                self.isAuthenticated = unlocked
                self.needsPinVerification = !unlocked
                self.showPinPrompt = !unlocked
            }
        }
        #endif
    }

    /// Create the central manager once. Called from init or on bleQueue.
    private func makeCentral() {
        guard centralManager == nil else { return }
        centralManager = CBCentralManager(delegate: self, queue: bleQueue, options: [
            CBCentralManagerOptionRestoreIdentifierKey: Self.restoreID,
        ])
    }

    // MARK: - Known dongles

    private var knownIDs: [UUID] {
        get { (UserDefaults.standard.stringArray(forKey: knownKey) ?? []).compactMap(UUID.init(uuidString:)) }
        set { UserDefaults.standard.set(newValue.map(\.uuidString), forKey: knownKey) }
    }

    private var activeID: UUID? {
        get { UserDefaults.standard.string(forKey: activeKey).flatMap(UUID.init(uuidString:)) }
        set { UserDefaults.standard.set(newValue?.uuidString, forKey: activeKey) }
    }

    private var active: DongleLink? { activeID.flatMap { links[$0] } }

    /// Carry the single last-used dongle from earlier builds into the list.
    private func migrateKnown() {
        guard let legacy = UserDefaults.standard.string(forKey: legacyLastKey),
              let id = UUID(uuidString: legacy) else { return }
        if !knownIDs.contains(id) { knownIDs.append(id) }
        if activeID == nil { activeID = id }
        UserDefaults.standard.removeObject(forKey: legacyLastKey)
    }

    private func remember(_ id: UUID) {
        if !knownIDs.contains(id) { knownIDs.append(id) }
    }

    private func link(for p: CBPeripheral, name: String? = nil) -> DongleLink {
        if let l = links[p.identifier] {
            l.peripheral = p
            if let name { l.name = name }
            return l
        }
        let l = DongleLink(peripheral: p, name: name)
        links[p.identifier] = l
        p.delegate = self
        return l
    }

    /// Make a dongle the one the remote-control UI drives.
    func setActive(_ id: UUID) {
        bleQueue.async {
            // A PIN operation runs on the active dongle only: one still in
            // flight on the dongle being left ends here, and its prompt goes.
            if let old = self.active, old.id != id { self.endPinExchange(old) }
            self.activeID = id
            if let l = self.links[id] {
                if l.ready, !l.authenticated { self.attemptAutoAuthentication(l) }
                let chars = l.securityChars
                let p = l.peripheral
                DispatchQueue.main.async {
                    self.securityKeys.reset()
                    if let chars { self.securityKeys.attach(p, characteristics: chars) }
                }
            }
            self.publish()
        }
    }

    /// Stop reconnecting to a dongle and drop what this phone kept for it.
    func forget(_ id: UUID) {
        bleQueue.async {
            if let l = self.links[id] {
                // Its PIN operation, if any, ends before the link goes, so
                // no prompt or waiter outlives it.
                self.endPinExchange(l)
                l.paused = true
                self.centralManager?.cancelPeripheralConnection(l.peripheral)
            }
            self.links[id] = nil
            self.knownIDs = self.knownIDs.filter { $0 != id }
            self.clearSavedPin(for: id)
            try? FileManager.default.removeItem(at: DongleLogStore.url(id))
            if self.activeID == id { self.activeID = self.links.keys.first }
            self.rebuildLog()
            self.publish()
        }
    }

    // MARK: - Auto-connect

    /// Keep a connection, or a pending connect, open to every known dongle. A
    /// pending connect never times out: iOS completes it when the dongle next
    /// advertises, even with the app suspended.
    func attemptAutoConnect() {
        bleQueue.async {
            guard let central = self.centralManager, central.state == .poweredOn else { return }
            let ids = self.knownIDs
            guard !ids.isEmpty else { return }
            let retrieved = central.retrievePeripherals(withIdentifiers: ids)
            for p in retrieved {
                let l = self.link(for: p)
                if !l.paused, p.state == .disconnected {
                    l.state = .connecting
                    central.connect(p, options: nil)
                }
            }
            let missing = Set(ids).subtracting(retrieved.map(\.identifier))
            if !missing.isEmpty && !self.scanning && !self.scanningForKnown {
                self.scanningForKnown = true
                central.scanForPeripherals(withServices: [self.serviceUUID], options: nil)
            }
            self.publish()
        }
    }

    // MARK: - Scanning

    /// Search for dongles. The first search on a phone that has never been
    /// asked about Bluetooth creates the central, which makes iOS ask.
    func startScanning() {
        bleQueue.async {
            self.makeCentral()
            guard let central = self.centralManager else { return }
            guard central.state == .poweredOn else {
                // A central made just now has not reported its state yet (iOS
                // may be asking for permission): search once it is on.
                if central.state == .unknown { self.scanWhenReady = true }
                return
            }
            self.beginScan(central)
        }
    }

    private func beginScan(_ central: CBCentralManager) {
        scanning = true
        DispatchQueue.main.async { self.discoveredDevices.removeAll() }
        central.scanForPeripherals(
            withServices: [serviceUUID],
            options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
        publish()
    }

    func stopScanning() {
        bleQueue.async {
            self.scanning = false
            self.scanningForKnown = false
            self.scanWhenReady = false
            self.centralManager?.stopScan()
            self.publish()
        }
    }

    // MARK: - Connection

    func connect(to device: DiscoveredDevice) {
        bleQueue.async {
            self.scanning = false
            self.centralManager?.stopScan()
            let l = self.link(for: device.peripheral, name: device.name)
            l.paused = false
            l.state = .connecting
            self.remember(device.id)
            self.activeID = device.id
            if device.peripheral.state == .connected {
                l.state = .connected
                self.adoptConnected(l)
            } else {
                self.centralManager?.connect(device.peripheral, options: nil)
            }
            self.publish()
        }
    }

    /// Disconnect the active dongle and stop auto-reconnecting it until the
    /// user connects it again. Other dongles stay connected.
    func disconnect() {
        bleQueue.async {
            guard let l = self.active else { return }
            l.paused = true
            l.state = .disconnected
            self.centralManager?.cancelPeripheralConnection(l.peripheral)
            if let other = self.links.values.first(where: { $0.id != l.id && $0.state == .connected }) {
                self.activeID = other.id
            }
            self.publish()
        }
    }

    // MARK: - Publishing

    /// Copy link state to the published properties (call on bleQueue).
    private func publish() {
        // Pick an active dongle only when there is none (first connect, or the
        // active one was forgotten). Never override the user's choice: a PIN
        // typed for one dongle must not go to another.
        if active == nil,
           let other = links.values.first(where: { $0.state == .connected && !$0.paused }) {
            activeID = other.id
        }
        let known = links.values
            .filter { knownIDs.contains($0.id) }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            .map { DongleSummary(id: $0.id, name: $0.name, state: $0.state, authenticated: $0.authenticated,
                                 needsPin: $0.needsPin, lastSync: $0.store.lastSync) }
        var elements: [UUID: SecureElementInfo] = [:]
        for l in links.values where l.state == .connected {
            if case .present(let info) = l.seProbe { elements[l.id] = info }
        }
        var lights: [UUID: StatusLightSettings] = [:]
        for l in links.values where l.state == .connected && l.authenticated {
            if case .present(let settings) = l.lightProbe { lights[l.id] = settings }
        }
        #if targetEnvironment(simulator)
        var summaries = known
        if Self.secureElementDemo, let info = SecureElementInfo.parse(Self.secureElementDemoInfo) {
            summaries.append(DongleSummary(id: Self.secureElementDemoID, name: "Stand-in data (demo)", state: .connected,
                                           authenticated: true, needsPin: false, lastSync: nil))
            elements[Self.secureElementDemoID] = info
        }
        #else
        let summaries = known
        #endif
        let a = active
        let state: ConnectionState = a?.state == .connected ? .connected
            : (scanning ? .scanning : (a?.state ?? .disconnected))
        let name = a?.name
        let auth = a?.authenticated ?? false
        let needsPin = a?.needsPin ?? false
        let attempts = a?.attemptsRemaining ?? 3
        let showPrompt = needsPin && a?.state == .connected
        let syncing = links.values.contains { $0.syncing }
        let scanningNow = scanning
        let activeID = self.activeID
        let remembers = !knownIDs.isEmpty
        DispatchQueue.main.async {
            if self.remembersADongle != remembers { self.remembersADongle = remembers }
            if self.dongles != summaries { self.dongles = summaries }
            if self.secureElements != elements { self.secureElements = elements }
            if self.statusLights != lights { self.statusLights = lights }
            if self.activeDongleID != activeID { self.activeDongleID = activeID }
            if self.connectionState != state { self.connectionState = state }
            if self.isScanning != scanningNow { self.isScanning = scanningNow }
            let shownName = state == .connected ? name : nil
            if self.connectedDeviceName != shownName { self.connectedDeviceName = shownName }
            if self.isAuthenticated != auth { self.isAuthenticated = auth }
            if self.needsPinVerification != needsPin { self.needsPinVerification = needsPin }
            if self.pinAttemptsRemaining != attempts { self.pinAttemptsRemaining = attempts }
            if self.showPinPrompt != showPrompt { self.showPinPrompt = showPrompt }
            if self.fidoLogSyncing != syncing { self.fidoLogSyncing = syncing }
        }
    }

    // MARK: - Command Sending

    private func send(_ data: Data, to l: DongleLink) {
        guard let c = l.cmd, l.state == .connected else { return }
        l.peripheral.writeValue(data, for: c, type: .withoutResponse)
    }

    /// Send to the active dongle (remote-control commands).
    private func sendCommand(_ data: Data) {
        bleQueue.async {
            guard let l = self.active else { return }
            self.send(data, to: l)
        }
    }

    // MARK: - FIDO2 audit log sync

    /// Sync every connected dongle (manual refresh).
    func fetchFidoLog() {
        bleQueue.async {
            for l in self.links.values where l.ready { self.startSync(l) }
        }
    }

    /// Time sync, then clock anchors, then the log's stats, then any records
    /// not already held. A dongle that speaks the new format also lists the
    /// records it rewrote in place since the last round, and its bursts.
    /// `light` skips the clock: a push asked only for something to be read
    /// again.
    private func startSync(_ l: DongleLink, light: Bool = false) {
        guard l.ready else { return }
        if l.syncing {
            if light { l.burstsAgain = true } else { l.syncAgain = true }
            return
        }
        guard l.authenticated else {
            l.syncAgain = true
            attemptAutoAuthentication(l)
            return
        }
        if l.store.heldBack {
            // The saved copy could not be read before: read it now, so the
            // sync adds to it instead of starting a copy that cannot be saved.
            let saved = DongleLogStore.load(l.id)
            if !saved.heldBack { l.store = saved }
        }
        l.syncing = true
        l.lightRound = light && l.logFormat == .v2
        if !l.lightRound { l.burstsAgain = false }
        l.statsAsked = false
        l.round = nil
        l.fetchIndices = []
        l.fetchSeqs = []
        l.burstQueue = []
        l.burstRead = nil
        l.burstsClean = true
        publish()
        if l.lightRound {
            askLogStats(l)
            return
        }
        let now = Date().timeIntervalSince1970
        sendSyncStep(protocol_.buildTimeSync(unixSeconds: UInt32(now), millis: UInt16(Int(now * 1000) % 1000)), to: l)
    }

    /// One request of a sync. A reply that never comes ends the sync as a
    /// refusal does, so a lost frame cannot leave it waiting for good.
    private func sendSyncStep(_ frame: Data, to l: DongleLink) {
        l.expecting = frame.first.flatMap { Self.syncReplies[$0] }
        l.syncStep &+= 1
        let step = l.syncStep
        send(frame, to: l)
        bleQueue.asyncAfter(deadline: .now() + 6) { [weak self, weak l] in
            guard let self, let l, l.syncing, l.syncStep == step else { return }
            self.syncRefused(l)
        }
    }

    /// The reply each sync request is answered with.
    private static let syncReplies: [UInt8: UInt8] = [
        CommandType.timeSync.rawValue: CommandType.timeState.rawValue,
        CommandType.timeAnchorGet.rawValue: CommandType.timeAnchor.rawValue,
        CommandType.fidoLogInfo.rawValue: CommandType.fidoLogInfoResp.rawValue,
        CommandType.fidoLogGet.rawValue: CommandType.fidoLogRecord.rawValue,
        CommandType.logFormat.rawValue: CommandType.logStats.rawValue,
        CommandType.logStatsGet.rawValue: CommandType.logStats.rawValue,
        CommandType.logUpdatedGet.rawValue: CommandType.logUpdated.rawValue,
        CommandType.logBurstGet.rawValue: CommandType.logBurst.rawValue,
        CommandType.logSitesGet.rawValue: CommandType.logSite.rawValue,
    ]

    /// Take a sync reply only as the answer to the step in flight, once.
    private func takeSyncReply(_ l: DongleLink, _ reply: CommandType) -> Bool {
        guard l.syncing, l.expecting == reply.rawValue else { return false }
        l.expecting = nil
        return true
    }

    /// After the clock: the log's stats, in the format this connection
    /// speaks. The new format is announced only here, once the PIN session
    /// is up (startSync waits for it).
    private func askLogStats(_ l: DongleLink) {
        switch l.logFormat {
        case .v1:
            sendSyncStep(protocol_.buildFidoLogInfo(), to: l)
        case .v2:
            l.statsAsked = true
            sendSyncStep(protocol_.buildLogStatsGet(), to: l)
        case .unknown:
            l.statsAsked = true
            sendSyncStep(protocol_.buildLogFormat(), to: l)
        }
    }

    /// Forget the steps of a sync that ended early. Bursts it had still to
    /// read are read in the next one.
    private func dropSyncSteps(_ l: DongleLink) {
        if let r = l.burstRead { l.burstDirty.insert(r.slot) }
        l.burstDirty.formUnion(l.burstQueue)
        l.syncing = false
        l.expecting = nil
        l.statsAsked = false
        l.round = nil
        l.fetchIndices = []
        l.fetchSeqs = []
        l.burstQueue = []
        l.burstRead = nil
        // What was merged before the stop is kept.
        l.store.save(l.id)
    }

    /// The connection ended: a sync in progress stops, keeping what it
    /// merged, and the new format is announced again on the next one.
    private func endLogConnection(_ l: DongleLink) {
        if l.syncing { dropSyncSteps(l) }
        l.syncing = false
        l.logFormat = .unknown
    }

    /// The dongle could not answer a step (its log not ready, for one), or
    /// did not answer at all. Nothing held is touched: the sync ends here and
    /// is tried again a little later, a few times.
    private func syncRefused(_ l: DongleLink) {
        dropSyncSteps(l)
        l.syncAgain = false
        l.burstsAgain = false
        l.syncRefusals += 1
        l.syncGaveUp = l.syncRefusals > 3
        if l.syncRefusals <= 3 {
            bleQueue.asyncAfter(deadline: .now() + 5) { [weak self, weak l] in
                guard let self, let l, self.links[l.id] === l else { return }
                self.startSync(l)
            }
        }
        rebuildLog()
        publish()
    }

    private func finishSync(_ l: DongleLink) {
        if let round = l.round {
            // The bookkeeping moves on only as far as this round read: the
            // `since` only after every record was read as planned, the totals
            // only after every burst slot was.
            let s = round.stats
            let old = l.store.seen
            let bursts = l.burstsClean
            let since: UInt32 = round.nextSince ?? old?.since ?? 0
            let update: UInt32 = max(old?.update ?? 0, s.update)
            let requests: UInt32 = bursts ? s.requestsTotal : old?.requestsTotal ?? 0
            let silent: UInt32 = bursts ? s.silentTotal : old?.silentTotal ?? 0
            let burstsTotal: UInt32 = bursts ? s.burstsTotal : old?.burstsTotal ?? 0
            let openBurst: UInt8? = bursts ? s.openBurst : old?.openBurst
            let latest = LogTotals(requests: s.requestsTotal, silent: s.silentTotal, bursts: s.burstsTotal)
            // The id of the log this round read: a change was judged a
            // restart before it.
            l.store.seen = LogV2Seen(since: since, update: update, requestsTotal: requests, silentTotal: silent,
                                     burstsTotal: burstsTotal, openBurst: openBurst, epochs: s.epochs,
                                     countsLost: old?.countsLost, logId: s.logId, latest: latest)
            if round.clean && bursts { l.fullRescan = false }
        }
        l.round = nil
        l.syncing = false
        l.syncRefusals = 0
        l.syncGaveUp = false
        l.store.lastSync = Date()
        l.store.name = l.name
        l.store.save(l.id)
        notifyNewSignins(l)
        rebuildLog()
        publish()
        if l.syncAgain {
            l.syncAgain = false
            l.burstsAgain = false
            startSync(l)
        } else if l.burstsAgain {
            l.burstsAgain = false
            startSync(l, light: true)
        }
    }

    /// A step was refused (PIN session ended): resume after re-unlocking.
    private func abortSync(_ l: DongleLink) {
        guard l.syncing else { return }
        dropSyncSteps(l)
        // The announcement is made again with the next round.
        l.logFormat = .unknown
        l.syncAgain = true
        publish()
    }

    /// The stats this round asked for (0xF2): restart check, then the list of
    /// records rewritten since the last round.
    private func logStatsArrived(_ l: DongleLink, _ stats: LogStats) {
        l.statsAsked = false
        guard stats.format == 2 else {
            // A format this app did not ask for: today's ops on this
            // connection, and Activity says this app does not read its format.
            l.logFormat = .v1
            if l.store.logFormat != stats.format {
                l.store.logFormat = stats.format
                l.store.save(l.id)
            }
            sendSyncStep(protocol_.buildFidoLogInfo(), to: l)
            return
        }
        l.logFormat = .v2
        l.store.logFormat = 2
        if l.store.restarted(nextSeq: stats.nextSeq, stats: stats), l.lightRound {
            // A restart is judged with the clock read in the same sync, so
            // the anchors of the new numbering go with the new log: a full
            // sync instead.
            dropSyncSteps(l)
            startSync(l)
            return
        }
        if let reason = l.store.restartReason(nextSeq: stats.nextSeq, stats: stats) {
            // Another log (its id changed or went), or its numbering no
            // longer matches ours (sequence, update counter or a total kept
            // on flash went down): what this phone holds is kept as an
            // earlier log, never dropped, with why.
            l.store.beginAfterRestart(seen: Date(), fresh: l.syncAnchors, reason: reason)
            l.store.name = l.name
        } else {
            l.store.noteCountsLost(stats, at: Date())
        }
        // The id this log's stats carried (or that they carried none), kept
        // at once so a sync that ends early still knows it.
        l.store.logIdentity = LogIdentity(id: stats.logId)
        // Copies a push showed differing, now that a restart is ruled out or
        // handled: kept beside the copy held, or as the new log's own.
        for (_, copies) in l.pushedConflicts.sorted(by: { $0.key < $1.key }) {
            for copy in copies { l.store.mergeRecord(copy) }
        }
        l.pushedConflicts = [:]
        // Other firmware ran on the key since this phone last looked: its
        // sequence carried on, so this is no restart and every record stays
        // where it is. Activity notes it once.
        l.store.noteOtherFirmware(epochs: stats.epochs, at: Date())
        let since = l.fullRescan ? 0 : (l.store.seen?.since ?? 0)
        l.round = LogV2Round(stats: stats, since: since)
        sendSyncStep(protocol_.buildLogUpdatedGet(since: since, fromSeq: 0), to: l)
    }

    /// One page of the records rewritten since the round's `since` (0xF5).
    private func logUpdatedArrived(_ l: DongleLink, nextFrom: UInt32, seqs: [UInt32]) {
        guard l.syncing, var round = l.round, l.fetchIndices.isEmpty else { return }
        let next = round.take(nextFrom: nextFrom, seqs: seqs)
        l.round = round
        if let next {
            sendSyncStep(protocol_.buildLogUpdatedGet(since: round.since, fromSeq: next), to: l)
            return
        }
        // Each by its index in this round's stats. A record to read again
        // that has left the ring can no longer be read.
        l.recheckSeqs = l.recheckSeqs.filter { round.stats.index(of: $0) != nil }
        let reads = round.reads(held: { l.store.records[$0] != nil }, recheck: l.recheckSeqs)
        l.fetchIndices = reads.map(\.index)
        l.fetchSeqs = reads.map(\.seq)
        l.fetchFirst = round.stats.firstSeq
        l.fetchCount = UInt32(round.stats.count)
        if let first = l.fetchIndices.first {
            sendSyncStep(protocol_.buildFidoLogGet(index: first), to: l)
        } else {
            startBursts(l)
        }
    }

    /// The bursts: every slot when anything about them may have moved, or
    /// the phone has never read them; else the slots a push named and those
    /// whose list the dongle could not read before.
    private func startBursts(_ l: DongleLink) {
        guard let round = l.round else { finishSync(l); return }
        let everything = l.fullRescan || (l.store.seen.map { $0.burstsMoved(round.stats) } ?? true)
        l.burstQueue = everything ? Array(0..<16) : l.burstDirty.union(l.store.slotsMissingSites).sorted()
        l.burstDirty = []
        nextBurstSlot(l)
    }

    private func nextBurstSlot(_ l: DongleLink) {
        l.burstRead = nil
        guard !l.burstQueue.isEmpty else {
            if l.burstsClean, let stats = l.round?.stats, stats.openBurst == nil {
                l.store.settleOpenBurst(identity: nil)
            }
            finishSync(l)
            return
        }
        let slot = l.burstQueue.removeFirst()
        guard let frame = protocol_.buildLogBurstGet(index: slot, part: 0) else { nextBurstSlot(l); return }
        l.burstRead = BurstRead(slot: slot)
        sendSyncStep(frame, to: l)
    }

    /// Half of a burst (0xF7): the first half, the second, or the first again
    /// to check the slot still holds the same burst.
    private func burstHalfArrived(_ l: DongleLink, slot: UInt8, part: UInt8, body: Data) {
        guard l.syncing, var r = l.burstRead, r.slot == slot else { return }
        let open = l.round?.stats.openBurst == slot
        if r.verifying {
            guard part == 0 else { return }
            if let first = r.firstHalf, let second = r.secondHalf, !body.isEmpty,
               StoredBurst.identity(body) == StoredBurst.identity(first),
               let burst = StoredBurst.parse(first + second, sites: r.sites, slot: slot, open: open, seen: Date(),
                                             sitesUnavailable: r.sitesUnavailable) {
                l.store.mergeBurst(burst)
                if open, let stats = l.round?.stats {
                    l.store.settleOpenBurst(identity: burst.identity)
                    l.store.countOpenBurst(identity: burst.identity, silentTotal: stats.silentTotal)
                }
            } else {
                // The slot took a new burst while it was read, or the halves
                // do not parse: nothing read from it is kept this round, so
                // no burst can be shown with another one's sites.
                l.burstsClean = false
                l.burstDirty.insert(slot)
            }
            nextBurstSlot(l)
            return
        }
        if part == 0, r.firstHalf == nil {
            // No burst in this slot (never used, or folded into a sign-in).
            guard !body.isEmpty else { nextBurstSlot(l); return }
            if !l.fullRescan,
               let held = (l.store.bursts ?? []).first(where: {
                   $0.slot == slot && $0.raw.prefix(StoredBurst.half) == body && $0.sitesUnavailable != true
               }) {
                // Nothing moved since it was read.
                if open, let stats = l.round?.stats {
                    l.store.settleOpenBurst(identity: held.identity)
                    l.store.countOpenBurst(identity: held.identity, silentTotal: stats.silentTotal)
                }
                nextBurstSlot(l)
                return
            }
            r.firstHalf = body
            l.burstRead = r
            if let frame = protocol_.buildLogBurstGet(index: slot, part: 1) { sendSyncStep(frame, to: l) }
            return
        }
        if part == 1, let first = r.firstHalf, r.secondHalf == nil {
            guard !body.isEmpty else {
                l.burstsClean = false
                l.burstDirty.insert(slot)
                nextBurstSlot(l)
                return
            }
            r.secondHalf = body
            r.entries = StoredBurst.siteEntries(first + body)
            l.burstRead = r
            askSiteOrVerify(l)
        }
    }

    /// One entry of a burst's silent-site list (0xF9).
    private func siteArrived(_ l: DongleLink, slot: UInt8, entries: UInt8, entry: UInt8, body: Data) {
        guard l.syncing, var r = l.burstRead, r.slot == slot, !r.verifying, r.secondHalf != nil,
              Int(entry) == r.sites.count else { return }
        if body.isEmpty, entry < entries {
            // The dongle could not read its list (a flash error, or a list
            // lost to a power cut as the burst began). It is never another
            // burst's list: the burst is kept, marked, with the entries read
            // so far, and its slot is read again in later syncs.
            r.sitesUnavailable = true
            l.burstRead = r
            l.burstDirty.insert(slot)
            askSiteOrVerify(l)
            return
        }
        // The answer says how long the list is now; an open burst's list
        // may have grown since its halves were read.
        r.entries = Int(entries)
        if !body.isEmpty { r.sites.append(body) }
        l.burstRead = r
        askSiteOrVerify(l)
    }

    private func askSiteOrVerify(_ l: DongleLink) {
        guard var r = l.burstRead else { return }
        if !r.sitesUnavailable, r.sites.count < min(r.entries, 8),
           let frame = protocol_.buildLogSitesGet(index: r.slot, entry: UInt8(r.sites.count)) {
            sendSyncStep(frame, to: l)
            return
        }
        r.verifying = true
        l.burstRead = r
        if let frame = protocol_.buildLogBurstGet(index: r.slot, part: 0) { sendSyncStep(frame, to: l) }
    }

    /// Merge a record read in a sync; true if it was new.
    @discardableResult
    private func merge(_ rec: StoredRecord, into l: DongleLink) -> Bool {
        l.store.mergeRecord(rec) == .added
    }

    private func rebuildLog() {
        var lists: [[ActivityBuilder.Row]] = []
        var headers: [DongleLogHeader] = []
        for id in Set(links.keys).union(knownIDs) {
            let store = links[id]?.store ?? DongleLogStore.load(id)
            let name = links[id]?.name ?? store.name ?? "HID-HOP"
            lists.append(ActivityBuilder.rows(id: id, name: name, store: store))
            headers.append(DongleLogHeader(id: id, name: name, logFormat: store.logFormat, seen: store.seen,
                                           syncGaveUp: links[id]?.syncGaveUp ?? false))
        }
        headers.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        let merged = ActivityBuilder.merge(lists)
        let records = merged.compactMap { entry -> FIDORecord? in
            if case .record(let r) = entry { return r }
            return nil
        }
        DispatchQueue.main.async {
            self.fidoLog = records
            self.activity = merged
            if self.logHeaders != headers { self.logHeaders = headers }
        }
    }

    private func notifyNewSignins(_ l: DongleLink) {
        guard let maxSeq = l.store.maxSeq else { return }
        defer { l.store.lastNotifiedSeq = maxSeq; l.store.save(l.id) }
        // The first sync of a dongle sets the baseline; old history is not news.
        guard let last = l.store.lastNotifiedSeq,
              UserDefaults.standard.bool(forKey: "notifyOnSignin") else { return }
        let fresh = l.store.records.values.filter { $0.seq > last }.sorted { $0.seq < $1.seq }
        guard !fresh.isEmpty else { return }
        let content = UNMutableNotificationContent()
        content.title = l.name
        if fresh.count == 1, let r = fresh.first {
            content.body = RecordWording.notification(r)
        } else {
            content.body = "\(fresh.count) new entries in the sign-in log"
        }
        content.sound = .default
        content.threadIdentifier = l.id.uuidString
        UNUserNotificationCenter.current().add(
            UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }

    // MARK: - Face ID instead of the PIN (phone verification)

    private var phoneVerificationOn: Bool { UserDefaults.standard.bool(forKey: "approveWithFaceID") }

    /// Offer (or withdraw) phone verification on every unlocked dongle.
    func setPhoneVerification(_ on: Bool) {
        bleQueue.async {
            for l in self.links.values where l.ready && l.authenticated {
                self.send(self.protocol_.buildUVSet(enabled: on), to: l)
            }
        }
    }

    /// The user's answer to a dongle's verification ask.
    func answerVerification(dongle: UUID, id: UInt8, approved: Bool) {
        bleQueue.async {
            guard let l = self.links[dongle], l.ready else { return }
            if l.authenticated {
                l.sentUVResult = (id, approved, Date())
                self.send(self.protocol_.buildUVResult(id: id, approved: approved), to: l)
            } else {
                // The PIN session idled out: unlock first, then answer.
                l.pendingUVResult = (id, approved, Date())
                l.lastSilentAuthAttempt = nil
                self.attemptAutoAuthentication(l)
            }
        }
    }

    // MARK: - Status light

    /// Ask a newly unlocked dongle, once per connection, for its status
    /// light settings. A dongle that has them answers with the settings in
    /// force. Firmware without the feature answers "unknown command"; that,
    /// silence, or a reply this app cannot read means "none", and the app
    /// then shows no controls. There is deliberately no check of the model
    /// or name: the dongle's own answer cannot get out of step with the truth.
    ///
    /// "Authentication required" says nothing about the feature (every
    /// firmware gives it outside a session), so it leaves the question open
    /// and the next unlock asks again.
    private func probeStatusLight(_ l: DongleLink) {
        guard case .unknown = l.lightProbe, l.ready, l.authenticated else { return }
        l.lightProbe = .asking
        statusLightExchange(l, request: .lightGet, frame: protocol_.buildStatusLightGet(), timeout: 3) {
            [weak self, weak l] result in
            guard let self, let l, case .asking = l.lightProbe else { return }
            switch result {
            case .success(let reply):
                l.lightProbe = .present(reply.settings)
            case .failure(.refused(0x03)), .failure(.notConnected), .failure(.busy):
                l.lightProbe = .unknown
            case .failure(.timeout) where !l.authenticated:
                // The session ended before the answer; nothing was learned.
                l.lightProbe = .unknown
            case .failure:
                l.lightProbe = .absent
            }
            self.publish()
        }
    }

    /// One request, one answer, one at a time per dongle (call on bleQueue;
    /// `completion` runs on bleQueue). Both requests are answered by the
    /// same frame, which carries the settings in force.
    private func statusLightExchange(_ l: DongleLink, request: CommandType, frame: Data, timeout: TimeInterval,
                                     completion: @escaping (Result<StatusLightReply, StatusLightLinkError>) -> Void) {
        guard l.ready, l.authenticated else { completion(.failure(.notConnected)); return }
        guard l.lightWaiter == nil, Date() >= l.lightQuietUntil else { completion(.failure(.busy)); return }
        l.lightToken &+= 1
        let token = l.lightToken
        l.lightWaiter = (request.rawValue, { [weak l] payload in
            guard let l else { return }
            l.lightWaiter = nil
            if let reply = StatusLightReply.parse(payload) {
                completion(.success(reply))
            } else {
                completion(.failure(.malformed))
            }
        }, { [weak l] error in
            l?.lightWaiter = nil
            completion(.failure(error))
        })
        send(frame, to: l)
        bleQueue.asyncAfter(deadline: .now() + timeout) { [weak l] in
            guard let l, l.lightToken == token, let waiter = l.lightWaiter else { return }
            l.lightQuietUntil = Date().addingTimeInterval(3)
            waiter.fail(.timeout)
        }
    }

    /// Forget what a connection learned about its light (call on bleQueue).
    private func resetStatusLight(_ l: DongleLink) {
        l.lightWaiter?.fail(.notConnected)
        l.lightProbe = .unknown
        l.lightQuietUntil = .distantPast
    }

    /// Ask a dongle to change its status light settings. The published
    /// settings change only to what the dongle reports back; `completion`
    /// runs on the main queue and says whether that is what was asked for.
    func setStatusLight(dongle: UUID, to wanted: StatusLightSettings,
                        completion: @escaping (Result<StatusLightChangeOutcome, StatusLightLinkError>) -> Void) {
        let finish: (Result<StatusLightChangeOutcome, StatusLightLinkError>) -> Void = { result in
            DispatchQueue.main.async { completion(result) }
        }
        bleQueue.async {
            // Only a dongle that answered the question is ever sent a change.
            guard let l = self.links[dongle], case .present = l.lightProbe,
                  let frame = self.protocol_.buildStatusLightSet(mode: wanted.mode.rawValue, motion: wanted.motionByte)
            else { finish(.failure(.notConnected)); return }
            self.statusLightExchange(l, request: .lightSet, frame: frame, timeout: 5) { [weak l] result in
                if let l, case .success(let reply) = result {
                    l.lightProbe = .present(reply.settings)
                    self.publish()
                }
                finish(result.map { StatusLightChangeOutcome(wanted: wanted, reply: $0) })
            }
        }
    }

    // MARK: - Secure element

    /// What one reply frame did for the request that is waiting on it.
    private enum SecureElementStep<Reply> {
        case finished(Reply)
        /// The first half of a two-frame answer: the second must follow soon.
        case needMore
        /// Not part of this answer; keep waiting.
        case ignored
        case failed
    }

    /// Ask a newly unlocked dongle, once per connection, whether it has a
    /// secure element. Only an OK reply that says one is present counts.
    /// Firmware without the feature answers "unknown command"; that, silence,
    /// or any other status means "none", and the app then shows nothing for
    /// it. There is deliberately no check of the model or name: the dongle's
    /// own answer cannot get out of step with the truth.
    ///
    /// "Authentication required" is the one answer that says nothing about
    /// the element (every firmware gives it outside a session), so it leaves
    /// the question open and the next unlock asks again.
    private func probeSecureElement(_ l: DongleLink, retryIfBusy: Bool = true) {
        guard case .unknown = l.seProbe, l.ready, l.authenticated else { return }
        l.seProbe = .asking
        secureElementExchange(l, request: .seInfo, reply: .seInfoResp, frame: protocol_.buildSecureElementInfo(),
                              timeout: 3, collect: { SecureElementInfo.parse($0).map { .finished($0) } ?? .failed }
        ) { [weak self, weak l] (result: Result<SecureElementInfo, SecureElementLinkError>) in
            guard let self, let l, case .asking = l.seProbe else { return }
            switch result {
            case .success(let info) where info.elementPresent:
                l.seProbe = .present(info)
            case .success(let info) where info.status == .busy && retryIfBusy:
                // Another request was being answered: ask once more, then give up.
                l.seProbe = .unknown
                self.bleQueue.asyncAfter(deadline: .now() + 1) { [weak self, weak l] in
                    if let self, let l { self.probeSecureElement(l, retryIfBusy: false) }
                }
            case .success:
                l.seProbe = .absent
            case .failure(.refused(0x03)), .failure(.notConnected), .failure(.busy):
                l.seProbe = .unknown
            case .failure(.timeout) where !l.authenticated:
                // The session ended while the dongle was reading the element,
                // and it sends no answer then. Nothing was learned.
                l.seProbe = .unknown
            case .failure:
                l.seProbe = .absent
            }
            self.publish()
        }
    }

    /// One request, one answer, one at a time per dongle (call on bleQueue;
    /// `completion` runs on bleQueue). `collect` is given each reply frame's
    /// payload. The dongle answers from a thread of its own, so other frames
    /// may arrive first; only frames of the awaited type reach `collect`.
    private func secureElementExchange<Reply>(_ l: DongleLink, request: CommandType, reply: CommandType, frame: Data,
                                              timeout: TimeInterval,
                                              collect: @escaping (Data) -> SecureElementStep<Reply>,
                                              completion: @escaping (Result<Reply, SecureElementLinkError>) -> Void) {
        guard l.ready, l.authenticated else { completion(.failure(.notConnected)); return }
        guard l.seWaiter == nil, Date() >= l.seQuietUntil else { completion(.failure(.busy)); return }
        guard l.peripheral.maximumWriteValueLength(for: .withoutResponse) >= frame.count else {
            completion(.failure(.tooLong)); return
        }
        l.seToken &+= 1
        let token = l.seToken
        // A late frame may still arrive after a timeout or a broken answer;
        // take no new request for a moment so it cannot be read as part of
        // the next one's answer.
        let expire: (TimeInterval) -> Void = { [weak self, weak l] delay in
            self?.bleQueue.asyncAfter(deadline: .now() + delay) {
                guard let l, l.seToken == token, let waiter = l.seWaiter else { return }
                l.seQuietUntil = Date().addingTimeInterval(3)
                waiter.fail(.timeout)
            }
        }
        l.seWaiter = (request.rawValue, reply.rawValue, { [weak l] payload in
            guard let l else { return }
            switch collect(payload) {
            case .finished(let value):
                l.seWaiter = nil
                completion(.success(value))
            case .needMore:
                // The dongle sends the second half straight after the first.
                expire(3)
            case .ignored:
                break
            case .failed:
                l.seWaiter = nil
                l.seQuietUntil = Date().addingTimeInterval(3)
                completion(.failure(.malformed))
            }
        }, { [weak l] error in
            l?.seWaiter = nil
            completion(.failure(error))
        })
        send(frame, to: l)
        expire(timeout)
    }

    /// Forget what a connection learned about its element (call on bleQueue).
    private func resetSecureElement(_ l: DongleLink) {
        l.seWaiter?.fail(.notConnected)
        l.seProbe = .unknown
        l.seQuietUntil = .distantPast
    }

    /// Send a 32-byte challenge for the element to sign. `completion` runs on
    /// the main queue. The wait is long because the firmware may hold the
    /// request until the dongle's button is pressed.
    func secureElementChallenge(dongle: UUID, slot: UInt8, challenge: Data,
                                completion: @escaping (Result<SecureElementChallengeResponse, SecureElementLinkError>) -> Void) {
        secureElementSlotRequest(dongle: dongle, slot: slot, request: .seChallenge, reply: .seChallengeResp,
                                 frame: protocol_.buildSecureElementChallenge(slot: slot, challenge: challenge),
                                 timeout: 35) { completion($0.map(SecureElementChallengeResponse.init)) }
    }

    /// Fetch the public key the element holds in `slot` (main-queue completion).
    func secureElementPublicKey(dongle: UUID, slot: UInt8,
                                completion: @escaping (Result<SecureElementPublicKeyResponse, SecureElementLinkError>) -> Void) {
        secureElementSlotRequest(dongle: dongle, slot: slot, request: .sePubkey, reply: .sePubkeyResp,
                                 frame: protocol_.buildSecureElementPublicKey(slot: slot),
                                 timeout: 5) { completion($0.map(SecureElementPublicKeyResponse.init)) }
    }

    /// A challenge or public-key request: a refusal comes back as one frame,
    /// a successful answer as two that are joined here.
    private func secureElementSlotRequest(dongle: UUID, slot: UInt8, request: CommandType, reply: CommandType,
                                          frame: Data?, timeout: TimeInterval,
                                          completion: @escaping (Result<SecureElementSlotReply, SecureElementLinkError>) -> Void) {
        let finish: (Result<SecureElementSlotReply, SecureElementLinkError>) -> Void = { result in
            DispatchQueue.main.async { completion(result) }
        }
        var assembler = SecureElementSlotReplyAssembler()
        let collect: (Data) -> SecureElementStep<SecureElementSlotReply> = { payload in
            switch assembler.accept(payload) {
            case .finished(let answer): return .finished(answer)
            case .needMore: return .needMore
            case .ignored: return .ignored
            case .failed: return .failed
            }
        }
        bleQueue.async {
            guard let frame else { finish(.failure(.badSlot)); return }
            #if targetEnvironment(simulator)
            if Self.secureElementDemo, dongle == Self.secureElementDemoID {
                // The one frame today's firmware answers with: no key in the
                // element. It takes the same path as a frame from a dongle.
                self.bleQueue.asyncAfter(deadline: .now() + 0.12) {
                    if case .finished(let answer) = collect(Data([0x02, slot])) { finish(.success(answer)) }
                    else { finish(.failure(.malformed)) }
                }
                return
            }
            #endif
            // Only a dongle that itself reported an element is ever asked.
            guard let l = self.links[dongle], case .present = l.seProbe else { finish(.failure(.notConnected)); return }
            self.secureElementExchange(l, request: request, reply: reply, frame: frame, timeout: timeout,
                                       collect: collect, completion: finish)
        }
    }

    #if targetEnvironment(simulator)
    // Stand-in data for looking at the secure-element screen without a dongle
    // (simulator builds only, `-secureElementDemo`). The bytes go through the
    // same parsers as a real reply, and the screen labels them as stand-in.
    static let secureElementDemo = ProcessInfo.processInfo.arguments.contains("-secureElementDemo")
    static let secureElementDemoID = UUID(uuidString: "5E000000-0000-4000-8000-00000000608B")!
    /// Simulator builds only: pose as one connected dongle still on the factory
    /// Bluetooth access PIN, so the PIN screens can be looked at without
    /// hardware. `-accessPinDemo` is unlocked (the change reminder and the
    /// remove confirmation); `-accessPinPromptDemo` waits at the PIN prompt.
    /// Only the published state is set: there is no Bluetooth in the simulator.
    static let accessPinDemo: Bool? = {
        let arguments = ProcessInfo.processInfo.arguments
        if arguments.contains("-accessPinDemo") { return true }
        if arguments.contains("-accessPinPromptDemo") { return false }
        return nil
    }()
    /// An unused ATECC608B as the firmware would report it: present, matches
    /// blank, random output in its test pattern, nothing locked, no key.
    private static let secureElementDemoInfo: Data = {
        var payload = Data([0x00, 0b10_1001, 0x00, 0x00, 0x60, 0x03])
        payload.append(contentsOf: [0x01, 0x23, 0x5D, 0x0E, 0x40, 0x00, 0x00, 0x00, 0xEE])
        payload.append(contentsOf: (0..<32).map { UInt8(truncatingIfNeeded: 0x3B &+ $0 &* 0x1D) })
        payload.append(0xFF)
        return payload
    }()
    #endif

    // MARK: - Security-key PIN (CTAP over the command link)

    /// Every CTAP exchange gets this long for its answer.
    static let ctapTimeout: TimeInterval = 8
    /// A PIN set or change may wait up to 30 s on the dongle for a press
    /// (firmware docs/AUDIT-LOG-TOUCHLESS.md, section 3.5), so it gets 35 s,
    /// and 35 s again from the dongle's word that the wait began. An app that
    /// gave up sooner would call the change failed while a late press could
    /// still make it.
    static let ctapPressTimeout: TimeInterval = 35

    /// Send one CTAP request to the active dongle and await its response.
    /// The dongle only accepts PIN management here (see FidoPinClient).
    /// `waitsForPress` is for a PIN set or change, which the dongle holds
    /// until its button is pressed. `exchange` names the dongle the
    /// operation was started for: if another one is active now, nothing is
    /// sent.
    func fidoPinExchange(_ request: Data, waitsForPress: Bool, for exchange: PinExchange) async throws -> Data {
        try await withCheckedThrowingContinuation { cont in
            bleQueue.async {
                guard let l = self.active, l.id == exchange.dongleID, l.ready, l.authenticated else {
                    cont.resume(throwing: FidoPinError.notConnected); return
                }
                // One exchange at a time: a second request while one waits
                // for a press would only be refused by the dongle.
                guard l.ctapWaiter == nil, Date() >= l.ctapQuietUntil else {
                    cont.resume(throwing: FidoPinError.busy); return
                }
                // The key may still hold an earlier set or change for a press.
                guard !l.pinHold.blocks(at: Date()) else {
                    cont.resume(throwing: FidoPinError.held); return
                }
                var finished = false
                l.ctapRx = Data()
                l.ctapPressWaiting = false
                l.ctapExchange = exchange
                l.ctapWaitsForPress = waitsForPress
                l.ctapToken &+= 1
                l.ctapWaiter = { result in
                    guard !finished else { return }
                    finished = true
                    let waited = l.ctapPressWaiting
                    l.ctapWaiter = nil
                    l.ctapRx = Data()
                    l.ctapPressWaiting = false
                    l.ctapExchange = nil
                    l.ctapWaitsForPress = false
                    // The exchange is over: its prompt goes with it.
                    DispatchQueue.main.async {
                        if self.pressPrompt?.exchange == exchange { self.pressPrompt = nil }
                    }
                    // A set or change, once sent, may be held by the dongle
                    // for a press for up to 30 s whatever happens to the link
                    // or to its 0x08 (which can be lost too): losing the link
                    // or the answer leaves the outcome open. Never reported
                    // as a plain failure, and never with a press suggested,
                    // since the phone no longer knows which request the
                    // dongle holds. Only the dongle's own refusal (busy, or a
                    // CTAP status) says the request was not taken.
                    if waitsForPress || waited, case .failure(let error) = result {
                        switch error as? FidoPinError {
                        case .busy?, .ctap?, .policy?:
                            break
                        default:
                            // Nothing more goes to this key until it can no
                            // longer be holding it, from any screen.
                            l.pinHold.begin(at: Date())
                            let id = l.id, until = l.pinHold.until
                            DispatchQueue.main.async { self.pinHolds[id] = until }
                            cont.resume(throwing: FidoPinError.outcomeUnknown)
                            return
                        }
                    }
                    cont.resume(with: result)
                }
                // 56 bytes of CTAP per fragment fits the dongle's 62-byte limit.
                let chunk = min(56, max(1, l.peripheral.maximumWriteValueLength(for: .withoutResponse) - 6))
                var off = 0
                while off < request.count {
                    let end = min(off + chunk, request.count)
                    self.send(self.protocol_.buildCtapFrag(offset: off, total: request.count,
                                                           chunk: request.subdata(in: off..<end)), to: l)
                    off = end
                }
                // Key agreement on the dongle can take a moment; allow plenty.
                self.armCtapTimeout(l, seconds: waitsForPress ? Self.ctapPressTimeout : Self.ctapTimeout)
            }
        }
    }

    /// End the PIN operation in flight on `l` as if the link went (forget,
    /// disconnect, another dongle made active), and take down any prompt
    /// for that dongle (call on bleQueue).
    private func endPinExchange(_ l: DongleLink) {
        l.ctapWaiter?(.failure(FidoPinError.notConnected))
        let id = l.id
        DispatchQueue.main.async {
            if self.pressPrompt?.dongleID == id { self.pressPrompt = nil }
        }
    }

    /// Time out the exchange in flight after `seconds`, replacing any timer
    /// armed before for it (call on bleQueue).
    private func armCtapTimeout(_ l: DongleLink, seconds: TimeInterval) {
        l.ctapTimer &+= 1
        let exchange = l.ctapToken, timer = l.ctapTimer
        bleQueue.asyncAfter(deadline: .now() + seconds) {
            // Only this exchange, and only the latest arming.
            guard l.ctapToken == exchange, l.ctapTimer == timer, let waiter = l.ctapWaiter else { return }
            l.ctapQuietUntil = Date().addingTimeInterval(3)
            waiter(.failure(FidoPinError.timeout))
        }
    }

    /// A status frame for the CTAP exchange in flight (call on bleQueue).
    private func ctapStatus(_ l: DongleLink, _ status: UInt8) {
        guard l.ctapWaiter != nil, Date() >= l.ctapQuietUntil else { return }
        switch status {
        case StatusCode.pressNeeded.rawValue:
            // The dongle now holds the request for a press, up to 30 s, and
            // its answer follows. This frame, and nothing else, is what asks
            // for the press: no timer guesses it, since on firmware without
            // the wait a press could go to a computer's request instead.
            // Only a set or change is held for a press; the frame means
            // nothing for any other request.
            guard l.ctapWaitsForPress, let exchange = l.ctapExchange, !l.ctapPressWaiting else { return }
            l.ctapPressWaiting = true
            armCtapTimeout(l, seconds: Self.ctapPressTimeout)
            var dark = false
            if case .present(let settings) = l.lightProbe { dark = settings.mode == .dark }
            let prompt = PressPrompt(exchange: exchange, dongleName: l.name, lightDark: dark)
            DispatchQueue.main.async { self.pressPrompt = prompt }
        case StatusCode.usbBusy.rawValue where l.ctapPressWaiting:
            // A second request was refused while the first waits. This app
            // sends none, and the first is untouched: keep waiting for it.
            break
        case StatusCode.usbBusy.rawValue:
            l.ctapWaiter?(.failure(FidoPinError.busy))
        case StatusCode.authRequired.rawValue:
            l.ctapWaiter?(.failure(FidoPinError.notConnected))
        default:
            l.ctapWaiter?(.failure(FidoPinError.transport))
        }
    }

    // MARK: - Mouse Commands

    func sendMouseMove(dx: Int16, dy: Int16) { sendCommand(protocol_.buildMouseMove(dx: dx, dy: dy)) }
    func sendMouseClick(button: MouseButton) { sendCommand(protocol_.buildMouseClick(button: button, action: .click)) }
    func sendMouseScroll(vertical: Int8, horizontal: Int8) {
        sendCommand(protocol_.buildMouseScroll(vertical: vertical, horizontal: horizontal))
    }
    func sendDragStart() { sendCommand(protocol_.buildDragStart()) }
    func sendDragEnd() { sendCommand(protocol_.buildDragEnd()) }

    // MARK: - Keyboard Commands

    func sendText(_ text: String) { sendCommand(protocol_.buildKeyboardType(text: text, modifiers: [])) }
    func sendSpecialKey(_ key: SpecialKey) {
        sendCommand(protocol_.buildKeyboardKey(keycode: key.hidCode, modifiers: [], action: .tap))
    }
    func sendKeyCombo(modifiers: KeyModifier, key: KeyCode) { sendKeyCombo(modifiers: [modifiers], key: key) }
    func sendKeyCombo(modifiers: [KeyModifier], key: KeyCode) {
        sendCommand(protocol_.buildKeyboardCombo(modifiers: modifiers, keycodes: [key.hidCode]))
    }
    func sendMediaKey(_ key: MediaKey) { sendCommand(protocol_.buildMediaKey(key: key, action: .tap)) }

    // MARK: - Typing with acknowledgement

    /// Types `steps`, one at a time, sending each only after the dongle has
    /// confirmed the one before. The dongle answers a text command once the
    /// keys have gone out, so `.done` means typed, and a job can stop cleanly
    /// between steps. `completion` runs on the main queue.
    ///
    /// `dongle` names the dongle to type on. A fill that answers a browser
    /// must go to the dongle that browser's computer has, which need not be
    /// the one the remote control is pointed at. Without it, the active one.
    func type(_ steps: [TypeStep], on dongle: UUID? = nil, abort: TypeAbort? = nil,
              completion: @escaping (TypeOutcome) -> Void) {
        bleQueue.async {
            let fail: (String) -> Void = { message in DispatchQueue.main.async { completion(.failed(message)) } }
            let target = dongle.map { self.links[$0] } ?? self.active
            guard let l = target, l.ready else { fail("That dongle is not connected."); return }
            guard l.authenticated else { fail("The dongle is still unlocking. Try again in a moment."); return }
            guard l.typeJob == nil else { fail("The dongle is still typing."); return }
            l.typeJob = TypeJob(steps: steps, abort: abort, completion: completion)
            self.sendNextTypeStep(l)
        }
    }

    private func sendNextTypeStep(_ l: DongleLink) {
        guard let job = l.typeJob else { return }
        if job.index >= job.steps.count { finishType(l, .done); return }
        if job.abort?.aborted == true { finishType(l, .stopped(at: job.index)); return }
        job.token += 1
        let token = job.token
        switch job.steps[job.index] {
        case .text(let text): send(protocol_.buildKeyboardType(text: text, modifiers: []), to: l)
        case .key(let key): send(protocol_.buildKeyboardKey(keycode: key.hidCode, modifiers: [], action: .tap), to: l)
        }
        bleQueue.asyncAfter(deadline: .now() + 4) { [weak self, weak l] in
            guard let self, let l, let current = l.typeJob, current === job, current.token == token else { return }
            self.finishType(l, .failed("The dongle did not answer."))
        }
    }

    /// The dongle's answer to a typing command.
    private func typeStatus(_ l: DongleLink, status: UInt8) {
        guard let job = l.typeJob else { return }
        if status == 0x00 {
            job.index += 1
            job.retried = false
            sendNextTypeStep(l)
        } else if status == 0x03, !job.retried {
            // The PIN session lapsed, so nothing was typed for this step. The
            // status handler is already unlocking again; send the step once
            // more when it has.
            job.retried = true
            job.token += 1
            waitForUnlock(l, job: job, triesLeft: 12)
        } else {
            finishType(l, .failed(StatusCode(rawValue: status).map { "The dongle refused: \($0.description)." }
                                  ?? "The dongle refused to type."))
        }
    }

    private func waitForUnlock(_ l: DongleLink, job: TypeJob, triesLeft: Int) {
        bleQueue.asyncAfter(deadline: .now() + 0.3) { [weak self, weak l] in
            guard let self, let l, let current = l.typeJob, current === job else { return }
            if l.authenticated { self.sendNextTypeStep(l) }
            else if triesLeft > 0 { self.waitForUnlock(l, job: job, triesLeft: triesLeft - 1) }
            else { self.finishType(l, .failed("The dongle needs its Bluetooth access PIN.")) }
        }
    }

    private func finishType(_ l: DongleLink, _ outcome: TypeOutcome) {
        guard let job = l.typeJob else { return }
        l.typeJob = nil
        DispatchQueue.main.async { job.completion(outcome) }
    }

    // MARK: - Control Commands

    func sendPing() { sendCommand(protocol_.buildPing()) }
    func requestDeviceInfo() { sendCommand(protocol_.buildGetInfo()) }

    // MARK: - Configuration Commands

    func setDeviceName(_ name: String) {
        guard !name.isEmpty, name.count <= 20 else { return }
        bleQueue.async {
            guard let l = self.active else { return }
            l.pendingDeviceName = name
            self.send(self.protocol_.buildSetName(name: name), to: l)
        }
    }

    func setPin(_ pin: String) {
        guard pin.count >= 4, pin.count <= 8, pin.allSatisfy({ $0.isNumber }) else { return }
        sendCommand(protocol_.buildSetPin(pin: pin))
    }

    func clearPin() { sendCommand(protocol_.buildClearPin()) }

    /// PIN typed at the prompt, for the active dongle.
    func verifyPin(_ pin: String) {
        bleQueue.async {
            guard let l = self.active else { return }
            self.verifyPin(pin, fromStore: false, on: l)
        }
    }

    private func verifyPin(_ pin: String, fromStore: Bool, on l: DongleLink) {
        l.pendingPin = pin
        l.pendingPinFromStore = fromStore
        send(protocol_.buildVerifyPin(pin: pin), to: l)
    }

    // MARK: - PIN Storage (Keychain, this device only, after first unlock)

    private func keychainQuery(_ deviceUUID: UUID) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: Self.keychainService,
         kSecAttrAccount as String: deviceUUID.uuidString]
    }

    func savePin(_ pin: String, for deviceUUID: UUID) {
        let query = keychainQuery(deviceUUID)
        SecItemDelete(query as CFDictionary)
        var item = query
        item[kSecValueData as String] = Data(pin.utf8)
        // Readable in the background (BLE reconnects) but never synced or backed up.
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(item as CFDictionary, nil)
    }

    func getSavedPin(for deviceUUID: UUID) -> String? {
        var query = keychainQuery(deviceUUID)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        if SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
           let data = result as? Data, let pin = String(data: data, encoding: .utf8) {
            return pin
        }
        let legacyKey = Self.pinKeyPrefix + deviceUUID.uuidString
        guard let legacy = UserDefaults.standard.string(forKey: legacyKey) else { return nil }
        savePin(legacy, for: deviceUUID)
        UserDefaults.standard.removeObject(forKey: legacyKey)
        return legacy
    }

    func clearSavedPin(for deviceUUID: UUID) {
        SecItemDelete(keychainQuery(deviceUUID) as CFDictionary)
        UserDefaults.standard.removeObject(forKey: Self.pinKeyPrefix + deviceUUID.uuidString)
    }

    func savePinForCurrentDevice(_ pin: String) {
        guard let uuid = activeID else { return }
        savePin(pin, for: uuid)
    }

    func clearSavedPinForCurrentDevice() {
        guard let uuid = activeID else { return }
        clearSavedPin(for: uuid)
    }

    /// Unlock with the saved PIN. With none saved, mark the dongle as needing
    /// one; the prompt opens when it is the active dongle.
    private func attemptAutoAuthentication(_ l: DongleLink) {
        guard let pin = getSavedPin(for: l.id) else {
            l.needsPin = true
            publish()
            return
        }
        // One silent try per 10 s, so a refused PIN can't loop.
        if let t = l.lastSilentAuthAttempt, Date().timeIntervalSince(t) < 10 { return }
        l.lastSilentAuthAttempt = Date()
        verifyPin(pin, fromStore: true, on: l)
    }

    func requestDeviceName() { sendCommand(protocol_.buildGetName()) }

    // MARK: - GPIO Commands

    func setLed(_ index: Int, on: Bool) {
        guard index >= 0 && index < 3 else { return }
        sendCommand(protocol_.buildSetLed(index: UInt8(index), state: on ? 1 : 0))
    }
    func setAllLeds(_ bitmask: UInt8) { sendCommand(protocol_.buildSetLed(index: 0xFF, state: bitmask)) }
    func setRelay(_ index: Int, on: Bool) {
        guard index >= 0 && index < 7 else { return }
        sendCommand(protocol_.buildSetRelay(index: UInt8(index), state: on ? 1 : 0))
    }
    func setAllRelays(_ bitmask: UInt8) { sendCommand(protocol_.buildSetRelay(index: 0xFF, state: bitmask)) }
    func requestGpioState() { sendCommand(protocol_.buildGetGpioState()) }
}

// MARK: - CBCentralManagerDelegate

extension BLEManager: CBCentralManagerDelegate {
    func centralManager(_ central: CBCentralManager, willRestoreState dict: [String: Any]) {
        // Relaunched by iOS for a Bluetooth event: re-adopt the dongles it kept.
        let peripherals = dict[CBCentralManagerRestoredStatePeripheralsKey] as? [CBPeripheral] ?? []
        for p in peripherals {
            let l = link(for: p)
            p.delegate = self
            switch p.state {
            case .connected:
                // Discovery has to wait for .poweredOn (CoreBluetooth refuses
                // calls before then).
                l.state = .connected
                l.needsAdopt = true
            case .connecting:
                l.state = .connecting
            default:
                break
            }
        }
        publish()
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        let authorization = CBManager.authorization
        DispatchQueue.main.async {
            self.bluetoothAnswered = authorization != .notDetermined
            self.bluetoothDenied = Self.refused(authorization)
        }
        switch central.state {
        case .poweredOn:
            for l in links.values where l.needsAdopt {
                l.needsAdopt = false
                if l.peripheral.state == .connected { adoptConnected(l) } else { l.state = .disconnected }
            }
            attemptAutoConnect()
            if scanWhenReady {
                scanWhenReady = false
                beginScan(central)
            }
        case .poweredOff, .resetting, .unauthorized:
            scanWhenReady = false
            for l in links.values {
                l.state = .disconnected
                l.authenticated = false
                l.cmd = nil
                l.resp = nil
                endLogConnection(l)
                resetSecureElement(l)
                resetStatusLight(l)
            }
            scanningForKnown = false
            DispatchQueue.main.async { self.securityKeys.reset() }
            publish()
        default:
            break
        }
    }

    func centralManager(_ central: CBCentralManager,
                        didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any],
                        rssi RSSI: NSNumber) {
        let name = advertisementData[CBAdvertisementDataLocalNameKey] as? String ?? peripheral.name ?? "Unknown"

        // A known dongle iOS couldn't retrieve directly: connect it now.
        if knownIDs.contains(peripheral.identifier) {
            let l = link(for: peripheral, name: name)
            if !l.paused, peripheral.state == .disconnected {
                l.state = .connecting
                central.connect(peripheral, options: nil)
                publish()
            }
            let stillMissing = knownIDs.contains { links[$0] == nil }
            if scanningForKnown && !stillMissing {
                scanningForKnown = false
                if !scanning { central.stopScan() }
            }
        }
        guard scanning else { return }

        let device = DiscoveredDevice(id: peripheral.identifier, peripheral: peripheral, name: name, rssi: RSSI.intValue)
        DispatchQueue.main.async {
            if let index = self.discoveredDevices.firstIndex(where: { $0.id == device.id }) {
                self.discoveredDevices[index] = device
            } else {
                self.discoveredDevices.append(device)
            }
        }
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        let l = link(for: peripheral)
        l.state = .connected
        remember(l.id)
        if activeID == nil { activeID = l.id }
        adoptConnected(l)
        publish()
    }

    private func adoptConnected(_ l: DongleLink) {
        l.peripheral.delegate = self
        l.lastSilentAuthAttempt = nil
        l.peripheral.discoverServices([serviceUUID, SecurityKeyManager.service])
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        guard let l = links[peripheral.identifier] else { return }
        l.state = .disconnected
        publish()
        if !l.paused {
            bleQueue.asyncAfter(deadline: .now() + 2) { [weak self] in self?.attemptAutoConnect() }
        }
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        guard let l = links[peripheral.identifier] else { return }
        let wasActive = l.id == activeID
        l.state = .disconnected
        l.cmd = nil
        l.resp = nil
        l.authenticated = false
        l.needsPin = false
        l.attemptsRemaining = 3
        endLogConnection(l)
        l.pendingPin = nil
        l.lastSilentAuthAttempt = nil
        l.pendingUVResult = nil
        l.sentUVResult = nil
        l.securityChars = nil
        resetSecureElement(l)
        resetStatusLight(l)
        endPinExchange(l)
        finishType(l, .failed("The dongle disconnected."))
        if wasActive { DispatchQueue.main.async { self.securityKeys.reset() } }
        // Unexpected drop: queue a pending connect so it comes back on its own.
        if !l.paused {
            l.state = .connecting
            central.connect(peripheral, options: nil)
        }
        publish()
    }
}

// MARK: - CBPeripheralDelegate

extension BLEManager: CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard error == nil, let services = peripheral.services else { return }
        for service in services {
            if service.uuid == SecurityKeyManager.service {
                peripheral.discoverCharacteristics([SecurityKeyManager.command, SecurityKeyManager.info], for: service)
            }
            if service.uuid == serviceUUID {
                peripheral.discoverCharacteristics([cmdCharUUID, respCharUUID], for: service)
            }
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        guard error == nil, let characteristics = service.characteristics,
              let l = links[peripheral.identifier] else { return }

        if service.uuid == SecurityKeyManager.service {
            l.securityChars = characteristics
            if l.id == activeID {
                DispatchQueue.main.async { self.securityKeys.attach(peripheral, characteristics: characteristics) }
            }
            return
        }
        for c in characteristics {
            switch c.uuid {
            case cmdCharUUID:
                l.cmd = c
            case respCharUUID:
                l.resp = c
                // Subscribe: replies, and each new sign-in the dongle pushes.
                peripheral.setNotifyValue(true, for: c)
            default:
                break
            }
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        guard error == nil, characteristic.uuid == respCharUUID, characteristic.isNotifying,
              let l = links[peripheral.identifier] else { return }
        send(protocol_.buildGetName(), to: l)
        bleQueue.asyncAfter(deadline: .now() + 0.2) { [weak self] in
            guard let self, l.ready else { return }
            // Unlock with the saved PIN; a successful unlock syncs time and log.
            l.syncAgain = true
            self.attemptAutoAuthentication(l)
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        if characteristic.uuid == SecurityKeyManager.info {
            let value = characteristic.value
            DispatchQueue.main.async { self.securityKeys.didRead(peripheral, value: value, error: error) }
            return
        }
        // A line the dongle relays from the computer it is plugged into. It is
        // JSON, where every protocol frame starts with a command byte.
        if error == nil, characteristic.uuid == respCharUUID, let data = characteristic.value, data.first == 0x7B,
           let l = links[peripheral.identifier] {
            let id = l.id
            DispatchQueue.main.async { BrowserRelay.lineHandler?(data, id) }
            return
        }
        guard error == nil, let data = characteristic.value,
              let l = links[peripheral.identifier],
              let decoded = RustProtocol.decode(data) else { return }
        let isActive = l.id == activeID

        switch decoded.command {
        case CommandType.nameResponse.rawValue:
            if let name = String(data: decoded.text, encoding: .utf8), !name.isEmpty {
                l.name = name
                publish()
            }
            return

        case CommandType.timeState.rawValue:
            // The dongle's clock right now: an anchor this phone witnessed.
            guard takeSyncReply(l, .timeState) else { return }
            let witnessed = TimeAnchor(boot: UInt16(decoded.values[0]), uptimeMs: decoded.values[1],
                                       unixMs: Int64(Date().timeIntervalSince1970 * 1000))
            l.syncAnchors = [witnessed]
            l.store.addAnchor(witnessed)
            l.anchorTotal = Int(decoded.values[2])
            l.anchorIndex = 0
            if l.anchorTotal > 0 { sendSyncStep(protocol_.buildTimeAnchorGet(index: 0), to: l) }
            else { askLogStats(l) }
            return

        case CommandType.timeAnchor.rawValue:
            // Anchors other phones (or earlier syncs) left on the dongle.
            guard takeSyncReply(l, .timeAnchor) else { return }
            if let a = TimeAnchor.parse(decoded.text) {
                l.syncAnchors.append(a)
                l.store.addAnchor(a)
            }
            l.anchorIndex += 1
            if l.anchorIndex < l.anchorTotal, !decoded.text.isEmpty {
                sendSyncStep(protocol_.buildTimeAnchorGet(index: UInt8(l.anchorIndex)), to: l)
            } else {
                askLogStats(l)
            }
            return

        case CommandType.fidoLogInfoResp.rawValue:
            // Today's ops: a dongle that does not speak the new format.
            guard takeSyncReply(l, .fidoLogInfoResp), l.round == nil else { return }
            let count = Int(decoded.values[0])
            let nextSeq = decoded.values[1]
            // The ring holds 64 records: a larger count is not read.
            guard count <= Int(LogStats.ringSlots) else { syncRefused(l); return }
            // Records are contiguous by seq: index i holds seq nextSeq-count+i.
            // Fetch only what this phone doesn't hold yet.
            // A log that carried an id, now read the older way: the key runs
            // firmware that gives none, so it counts as the id gone.
            let idGone: RestartReason? = l.store.currentIdentity?.id != nil ? .idGone : nil
            if let reason = l.store.restartReason(nextSeq: nextSeq) ?? idGone {
                // The dongle's log starts below what this phone holds: it was
                // erased, downgraded, or answered before its log was ready.
                // Its sequence and boot numbers no longer match ours. What
                // this phone holds is kept as an earlier log, never dropped;
                // the anchors this sync just read go with the new one.
                l.store.beginAfterRestart(seen: Date(), fresh: l.syncAnchors, reason: reason)
                l.store.name = l.name
            }
            // Fetch every seq the dongle has that this phone doesn't, gaps
            // included, not just those above the newest one held.
            let first = nextSeq &- UInt32(count)
            var indices: [UInt16] = [], seqs: [UInt32] = []
            for i in 0..<count {
                let seq = first &+ UInt32(i)
                if l.store.records[seq] == nil { indices.append(UInt16(i)); seqs.append(seq) }
            }
            l.fetchIndices = indices
            l.fetchSeqs = seqs
            l.fetchFirst = first
            l.fetchCount = UInt32(count)
            if let first = l.fetchIndices.first { sendSyncStep(protocol_.buildFidoLogGet(index: first), to: l) }
            else { finishSync(l) }
            return

        case CommandType.fidoLogRecord.rawValue:
            guard takeSyncReply(l, .fidoLogRecord), !l.fetchSeqs.isEmpty else { return }
            let expected = l.fetchSeqs.first
            // A record from the window this fetch was planned from (or from
            // the ring's next turn, if it moved on during the fetch), whole
            // for the version it carries. Anything else is not taken.
            if StoredRecord.isWhole(decoded.text), let rec = StoredRecord.parse(decoded.text, seen: Date()),
               rec.seq &- l.fetchFirst < l.fetchCount &+ UInt32(LogStats.ringSlots) {
                // New, or the dongle's rewrite of one held; a version that
                // differs where a record may never change is kept beside. A
                // copy older than the one held is read again once (a push
                // may have overtaken this read); lower again, it is kept
                // beside too.
                let again = l.lowerOnce.contains(rec.seq)
                if l.store.mergeRecord(rec, olderIsConflict: again) == .older {
                    l.lowerOnce.insert(rec.seq)
                    l.recheckSeqs.insert(rec.seq)
                    l.syncAgain = true
                } else {
                    l.lowerOnce.remove(rec.seq)
                    l.recheckSeqs.remove(rec.seq)
                }
                // A full ring that took a new record mid-fetch shifts every
                // index by one: go round again so nothing is skipped, and
                // keep this round's `since` from moving on past it.
                if let expected, rec.seq != expected {
                    l.syncAgain = true
                    l.round?.clean = false
                }
            } else {
                // Nothing came back for that index: not read.
                l.round?.clean = false
            }
            if !l.fetchIndices.isEmpty { l.fetchIndices.removeFirst() }
            if !l.fetchSeqs.isEmpty { l.fetchSeqs.removeFirst() }
            if let next = l.fetchIndices.first { sendSyncStep(protocol_.buildFidoLogGet(index: next), to: l) }
            else if l.round != nil { startBursts(l) }
            else { finishSync(l) }
            return

        case CommandType.fidoLogEvent.rawValue:
            // Pushed by the dongle the moment it stored a record. On a
            // connection that announced the new format the whole record comes
            // as 0xFA too; a copy already held is left to that one, since
            // these 47 bytes cannot show which copy is newer.
            let nextSeq = decoded.values[1]
            if let rec = StoredRecord.parse(decoded.text, seen: Date()) {
                if l.logFormat == .v2, l.store.records[rec.seq] != nil { return }
                if let held = l.store.maxSeq, rec.seq == held &+ 1, nextSeq == rec.seq &+ 1,
                   l.store.mergeRecord(rec) == .added {
                    l.store.save(l.id)
                    notifyNewSignins(l)
                    rebuildLog()
                    publish()
                    return
                }
            }
            // No record (PIN session timed out) or a gap: unlock and catch up.
            startSync(l)
            return

        case CommandType.logStats.rawValue:
            guard let stats = LogStats.parse(decoded.text) else { return }
            if l.statsAsked, takeSyncReply(l, .logStats) {
                logStatsArrived(l, stats)
            } else {
                // Unasked: the dongle's queue of pushes overflowed and some
                // were lost. Read everything again.
                l.fullRescan = true
                startSync(l)
            }
            return

        case CommandType.logUpdated.rawValue:
            guard takeSyncReply(l, .logUpdated) else { return }
            let body = [UInt8](decoded.text)
            let seqs = stride(from: 0, to: body.count - 3, by: 4).map {
                UInt32(body[$0]) | UInt32(body[$0 + 1]) << 8 | UInt32(body[$0 + 2]) << 16 | UInt32(body[$0 + 3]) << 24
            }
            logUpdatedArrived(l, nextFrom: decoded.values[0], seqs: seqs)
            return

        case CommandType.logBurst.rawValue:
            guard takeSyncReply(l, .logBurst) else { return }
            burstHalfArrived(l, slot: UInt8(decoded.values[0]), part: UInt8(decoded.values[1]), body: decoded.text)
            return

        case CommandType.logSite.rawValue:
            guard takeSyncReply(l, .logSite) else { return }
            siteArrived(l, slot: UInt8(decoded.values[0]), entries: UInt8(decoded.values[1]),
                        entry: UInt8(decoded.values[2]), body: decoded.text)
            return

        case CommandType.logRecordPush.rawValue:
            // The whole record, on every write, new or in place; only while
            // this connection holds the session.
            guard StoredRecord.isWhole(decoded.text), let rec = StoredRecord.parse(decoded.text, seen: Date()) else { return }
            if l.store.records[rec.seq] != nil {
                switch l.store.mergeRecord(rec, keepConflict: false) {
                case .updated:
                    l.store.save(l.id)
                    rebuildLog()
                case .conflict:
                    // Stored only after a sync has ruled out a restart (an
                    // erased key reuses numbers), then whatever the re-read
                    // shows; read again then too.
                    l.pushedConflicts[rec.seq, default: []].append(rec)
                    l.recheckSeqs.insert(rec.seq)
                    startSync(l)
                default:
                    break
                }
            } else if let held = l.store.maxSeq, rec.seq == held &+ 1 {
                l.store.mergeRecord(rec)
                l.store.save(l.id)
                notifyNewSignins(l)
                rebuildLog()
                publish()
            } else {
                // A gap, or a number this phone cannot place: catch up.
                startSync(l)
            }
            return

        case CommandType.logBurstPush.rawValue:
            // A burst began or was written, or its site list was: read that
            // slot again. It can come after the session lapsed; the sync
            // unlocks first.
            let what = decoded.values[0], slot = decoded.values[1]
            guard (2...4).contains(what), slot < 16 else { return }
            l.burstDirty.insert(UInt8(slot))
            startSync(l, light: true)
            return

        case CommandType.ctapResp.rawValue:
            let off = Int(decoded.values[0]), total = Int(decoded.values[1])
            guard l.ctapWaiter != nil, Date() >= l.ctapQuietUntil else { return }
            if off == 0 { l.ctapRx = Data() }
            guard off == l.ctapRx.count else { l.ctapWaiter?(.failure(FidoPinError.transport)); return }
            l.ctapRx.append(decoded.text)
            if l.ctapRx.count >= total { l.ctapWaiter?(.success(l.ctapRx.prefix(total))) }
            return

        case CommandType.seInfoResp.rawValue, CommandType.seChallengeResp.rawValue, CommandType.sePubkeyResp.rawValue:
            // The frame's header and length are already checked; the payload
            // is parsed by whoever asked (a successful challenge or key
            // answer is two frames). A reply nobody is waiting for, or of the
            // wrong kind, is dropped.
            if let waiter = l.seWaiter, waiter.reply == decoded.command, Date() >= l.seQuietUntil {
                waiter.frame(Data(data.dropFirst(2)))
            }
            return

        case CommandType.lightState.rawValue:
            // The frame's header and exact length are already checked; the
            // values are read by whoever asked. A reply nobody is waiting
            // for is dropped: the settings shown come only from an answer to
            // this app's own request.
            if let waiter = l.lightWaiter, Date() >= l.lightQuietUntil {
                waiter.frame(Data(data.dropFirst(2)))
            }
            return

        case CommandType.uvRequest.rawValue:
            // The dongle wants Face ID for a sign-in at this site.
            let rp = String(decoding: decoded.text, as: UTF8.self)
            PhoneVerifier.shared.ask(dongle: l.id, dongleName: l.name, id: UInt8(decoded.values[0]), rp: rp)
            return

        case CommandType.pinResult.rawValue:
            let success = decoded.values[0] != 0
            let sentPin = l.pendingPin
            let fromStore = l.pendingPinFromStore
            l.pendingPin = nil
            l.pendingPinFromStore = false
            l.attemptsRemaining = Int(decoded.values[1])
            if success {
                l.authenticated = true
                l.needsPin = false
                if let pin = sentPin { savePin(pin, for: l.id) }
                if isActive {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { self.requestGpioState() }
                }
                publish()
                send(protocol_.buildUVSet(enabled: phoneVerificationOn), to: l)
                if let pending = l.pendingUVResult {
                    l.pendingUVResult = nil
                    if Date().timeIntervalSince(pending.at) < 25 {
                        l.sentUVResult = pending
                        send(protocol_.buildUVResult(id: pending.id, approved: pending.approved), to: l)
                    }
                }
                l.syncAgain = false
                startSync(l)
                probeSecureElement(l)
                probeStatusLight(l)
            } else {
                l.authenticated = false
                if fromStore { clearSavedPin(for: l.id) } // it was changed elsewhere
                l.needsPin = true
                publish()
            }
            return

        default:
            break
        }

        if decoded.command == CommandType.status.rawValue {
            let statusCode = UInt8(decoded.values[0])
            let originalCmd = UInt8(decoded.values[1])

            if originalCmd == CommandType.keyboardType.rawValue || originalCmd == CommandType.keyboardKey.rawValue {
                typeStatus(l, status: statusCode)
            }

            if originalCmd == CommandType.uvResult.rawValue {
                // A Face ID answer refused because the session lapsed: hold it
                // and send it again after the unlock below.
                if statusCode == 0x03, let sent = l.sentUVResult { l.pendingUVResult = sent }
                l.sentUVResult = nil
            }

            if originalCmd == CommandType.logFormat.rawValue, statusCode == StatusCode.unknownCmd.rawValue,
               l.statsAsked, takeSyncReply(l, .logStats) {
                // Firmware without the new format: today's ops on this
                // connection, and Activity says, once for this dongle, what
                // that firmware cannot show. Never an empty list of bursts.
                l.statsAsked = false
                l.logFormat = .v1
                if l.store.logFormat != 1 {
                    l.store.logFormat = 1
                    l.store.save(l.id)
                    rebuildLog()
                }
                sendSyncStep(protocol_.buildFidoLogInfo(), to: l)
                return
            }

            let syncSteps: Set<UInt8> = [CommandType.timeSync.rawValue, CommandType.timeAnchorGet.rawValue,
                                         CommandType.fidoLogInfo.rawValue, CommandType.fidoLogGet.rawValue,
                                         CommandType.logFormat.rawValue, CommandType.logStatsGet.rawValue,
                                         CommandType.logUpdatedGet.rawValue, CommandType.logBurstGet.rawValue,
                                         CommandType.logSitesGet.rawValue]
            // Only a refusal of the step in flight: a late one for a step
            // already given up does not end the sync that followed.
            if statusCode != 0x00, statusCode != 0x03, syncSteps.contains(originalCmd), l.syncing,
               l.expecting == Self.syncReplies[originalCmd] {
                // The dongle could not answer a step (its log not ready, 0x07,
                // for one). Nothing held is touched: the sync ends here and is
                // tried again a little later, a few times.
                if originalCmd == CommandType.logStatsGet.rawValue { l.logFormat = .unknown }
                syncRefused(l)
            }

            if statusCode == 0x03 {
                // Session idled out (or never started): quietly re-unlock.
                l.lastSilentAuthAttempt = originalCmd == CommandType.uvResult.rawValue ? nil : l.lastSilentAuthAttempt
                l.authenticated = false
                abortSync(l)
                attemptAutoAuthentication(l)
                publish()
            }

            // The ordinary error reply to a secure-element command: firmware
            // without the feature answers "unknown command" (E0 02 01 E8), and
            // any firmware answers "authentication required" outside a session.
            if let waiter = l.seWaiter, waiter.request == originalCmd, statusCode != 0x00 {
                waiter.fail(.refused(statusCode))
            }

            // The same for a status light command (E0 02 01 EE from firmware
            // without the feature).
            if let waiter = l.lightWaiter, waiter.request == originalCmd, statusCode != 0x00 {
                waiter.fail(.refused(statusCode))
            }

            if originalCmd == CommandType.ctapFrag.rawValue, statusCode != 0x00 {
                ctapStatus(l, statusCode)
            }

            if originalCmd == CommandType.setName.rawValue {
                if statusCode == 0x00, let newName = l.pendingDeviceName { l.name = newName; publish() }
                l.pendingDeviceName = nil
            }

            if isActive, statusCode == 0x00,
               originalCmd == CommandType.gpioSetLed.rawValue || originalCmd == CommandType.gpioSetRelay.rawValue {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { self.requestGpioState() }
            }
        }

        guard isActive else { return }
        if decoded.command == CommandType.gpioState.rawValue, let state = protocol_.gpioState(decoded) {
            DispatchQueue.main.async { self.gpioState = state }
        }
        let response = protocol_.describe(decoded)
        DispatchQueue.main.async { self.lastStatusMessage = response }
    }

    func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        if characteristic.uuid == SecurityKeyManager.command {
            DispatchQueue.main.async { self.securityKeys.didWrite(peripheral, error: error) }
        }
    }
}

// MARK: - Face ID approval of a dongle's verification ask

/// Shows the dongle's "is it really you?" ask to the user. With the app open,
/// Face ID runs at once; otherwise a notification opens the app to run it
/// (iOS only runs Face ID in the foreground). The dongle waits 30 seconds.
final class PhoneVerifier: NSObject, UNUserNotificationCenterDelegate {
    static let shared = PhoneVerifier()
    static let category = "HIDHOP_VERIFY"
    private static let approveAction = "approve"
    private static let denyAction = "deny"
    private static let lifetime: TimeInterval = 28

    private struct Ask { let dongle: UUID; let dongleName: String; let id: UInt8; let rp: String; let at: Date }
    private var pending: Ask?

    /// Call at launch so notification taps reach us.
    func register() {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        let approve = UNNotificationAction(identifier: Self.approveAction, title: "Approve with Face ID",
                                           options: [.foreground])
        let deny = UNNotificationAction(identifier: Self.denyAction, title: "Deny", options: [.destructive])
        center.setNotificationCategories([
            UNNotificationCategory(identifier: Self.category, actions: [approve, deny], intentIdentifiers: [])
        ])
    }

    func ask(dongle: UUID, dongleName: String, id: UInt8, rp: String) {
        DispatchQueue.main.async {
            let ask = Ask(dongle: dongle, dongleName: dongleName, id: id, rp: rp, at: Date())
            self.pending = ask
            if UIApplication.shared.applicationState == .active {
                self.runFaceID(ask)
            } else {
                let content = UNMutableNotificationContent()
                content.title = "Is this you?"
                content.body = "Sign in to \(rp.isEmpty ? "a site" : rp) with \(dongleName). Tap to approve with Face ID."
                content.sound = .default
                content.categoryIdentifier = Self.category
                UNUserNotificationCenter.current().add(
                    UNNotificationRequest(identifier: "verify-\(dongle.uuidString)-\(id)", content: content, trigger: nil))
            }
        }
    }

    private func runFaceID(_ ask: Ask) {
        guard Date().timeIntervalSince(ask.at) < Self.lifetime else { pending = nil; return }
        let ctx = LAContext()
        ctx.localizedFallbackTitle = "" // no device-passcode fallback: Face ID or nothing
        let site = ask.rp.isEmpty ? "this sign-in" : ask.rp
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                           localizedReason: "Sign in to \(site) with \(ask.dongleName)") { ok, _ in
            self.finish(ask, approved: ok)
        }
    }

    private func finish(_ ask: Ask, approved: Bool) {
        DispatchQueue.main.async {
            guard self.pending?.id == ask.id, self.pending?.dongle == ask.dongle else { return }
            self.pending = nil
            UNUserNotificationCenter.current().removeDeliveredNotifications(
                withIdentifiers: ["verify-\(ask.dongle.uuidString)-\(ask.id)"])
            guard Date().timeIntervalSince(ask.at) < Self.lifetime else { return }
            BLEManager.shared.answerVerification(dongle: ask.dongle, id: ask.id, approved: approved)
        }
    }

    // MARK: UNUserNotificationCenterDelegate

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler done: @escaping () -> Void) {
        defer { done() }
        if response.notification.request.content.categoryIdentifier == BrowserRelay.fillCategory {
            DispatchQueue.main.async { BrowserRelay.notificationTapped?() }
            return
        }
        guard response.notification.request.content.categoryIdentifier == Self.category,
              let ask = pending,
              // Only the ask this notification was posted for; an old one
              // (expired, or another dongle's) does nothing.
              response.notification.request.identifier == "verify-\(ask.dongle.uuidString)-\(ask.id)"
        else { return }
        if response.actionIdentifier == Self.denyAction {
            finish(ask, approved: false)
        } else {
            // Tapped, or "Approve": Face ID needs the app in front; give it a beat.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { self.runFaceID(ask) }
        }
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) {
        done([.banner, .sound, .list])
    }
}
