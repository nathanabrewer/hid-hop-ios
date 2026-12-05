/*
 * HID-HOP - Security-key PIN from the phone
 *
 * Changes (or sets) the dongle's FIDO2 PIN, the one browsers ask for, over the
 * paired Bluetooth link. The phone acts as a CTAP client exactly as Chrome
 * does: it runs PIN/UV auth protocol 2 (ECDH P-256, HKDF-SHA-256, AES-256-CBC,
 * HMAC-SHA-256), so PINs cross the link only encrypted to a key agreed with
 * the dongle. The dongle only accepts PIN management on this path, and wrong
 * PINs count against the same retry limit browsers use.
 */

import Foundation
import CryptoKit
import CommonCrypto
import SwiftUI

// MARK: - Minimal CBOR (just what clientPIN needs)

indirect enum CBOR: Equatable {
    case uint(UInt64)
    case nint(Int64)   // the negative value itself, e.g. -25
    case bytes(Data)
    case text(String)
    case bool(Bool)
    case map([(CBOR, CBOR)])
    case array([CBOR])
    case null

    static func == (a: CBOR, b: CBOR) -> Bool {
        switch (a, b) {
        case let (.uint(x), .uint(y)): return x == y
        case let (.nint(x), .nint(y)): return x == y
        case let (.bytes(x), .bytes(y)): return x == y
        case let (.text(x), .text(y)): return x == y
        case let (.bool(x), .bool(y)): return x == y
        case (.null, .null): return true
        default: return false
        }
    }

    static func int(_ v: Int64) -> CBOR { v >= 0 ? .uint(UInt64(v)) : .nint(v) }

    subscript(_ key: Int64) -> CBOR? {
        guard case .map(let entries) = self else { return nil }
        return entries.first { $0.0 == .int(key) }?.1
    }

    var data: Data? { if case .bytes(let d) = self { return d }; return nil }
    var uintValue: UInt64? { if case .uint(let v) = self { return v }; return nil }
    var boolValue: Bool? { if case .bool(let v) = self { return v }; return nil }

    func encoded() -> Data {
        var out = Data()
        func head(_ major: UInt8, _ v: UInt64) {
            let m = major << 5
            switch v {
            case 0..<24: out.append(m | UInt8(v))
            case 24...0xff: out.append(m | 24); out.append(UInt8(v))
            case 0x100...0xffff: out.append(m | 25); out.append(UInt8(v >> 8)); out.append(UInt8(v & 0xff))
            default:
                out.append(m | 26)
                for s in stride(from: 24, through: 0, by: -8) { out.append(UInt8((v >> UInt64(s)) & 0xff)) }
            }
        }
        func enc(_ c: CBOR) {
            switch c {
            case .uint(let v): head(0, v)
            case .nint(let v): head(1, UInt64(-1 - v))
            case .bytes(let d): head(2, UInt64(d.count)); out.append(d)
            case .text(let s): let d = Data(s.utf8); head(3, UInt64(d.count)); out.append(d)
            case .array(let a): head(4, UInt64(a.count)); a.forEach(enc)
            case .map(let m): head(5, UInt64(m.count)); m.forEach { enc($0.0); enc($0.1) }
            case .bool(let b): out.append(b ? 0xf5 : 0xf4)
            case .null: out.append(0xf6)
            }
        }
        enc(self)
        return out
    }

    static func decode(_ data: Data) -> CBOR? {
        let b = [UInt8](data)
        var i = 0
        func arg(_ info: UInt8) -> UInt64? {
            switch info {
            case 0..<24: return UInt64(info)
            case 24...27:
                let n = 1 << Int(info - 24)
                guard i + n <= b.count else { return nil }
                var v: UInt64 = 0
                for _ in 0..<n { v = (v << 8) | UInt64(b[i]); i += 1 }
                return v
            default: return nil
            }
        }
        func item(_ depth: Int) -> CBOR? {
            guard depth < 8, i < b.count else { return nil }
            let first = b[i]; i += 1
            let major = first >> 5, info = first & 0x1f
            switch major {
            case 0: return arg(info).map { .uint($0) }
            case 1: return arg(info).flatMap { $0 < UInt64(Int64.max) ? .nint(-1 - Int64($0)) : nil }
            case 2, 3:
                // Bound the length by what's left before converting, so a
                // hostile length can't trap on Int conversion or overflow.
                guard let len = arg(info), len <= UInt64(b.count - i) else { return nil }
                let n = Int(len)
                let d = Data(b[i..<(i + n)]); i += n
                return major == 2 ? .bytes(d) : String(data: d, encoding: .utf8).map { .text($0) }
            case 4:
                guard let n = arg(info), n < 256 else { return nil }
                var a: [CBOR] = []
                for _ in 0..<n { guard let x = item(depth + 1) else { return nil }; a.append(x) }
                return .array(a)
            case 5:
                guard let n = arg(info), n < 256 else { return nil }
                var m: [(CBOR, CBOR)] = []
                for _ in 0..<n {
                    guard let k = item(depth + 1), let v = item(depth + 1) else { return nil }
                    m.append((k, v))
                }
                return .map(m)
            case 7:
                switch info {
                case 20: return .bool(false)
                case 21: return .bool(true)
                case 22: return .null
                default: return nil
                }
            default: return nil
            }
        }
        let v = item(0)
        return i == b.count ? v : nil
    }
}

// MARK: - PIN client

enum FidoPinError: LocalizedError {
    case notConnected, timeout, busy, transport, malformed
    /// A set or change was sent, then the link or the answer was lost. The
    /// dongle may still hold it for a press (up to 30 s), so the outcome is
    /// not known yet.
    case outcomeUnknown
    /// Not sent: this phone lost track of a set or change to this key less
    /// than half a minute ago, and the key may still hold it.
    case held
    case ctap(UInt8)
    case policy(String)

    var errorDescription: String? {
        switch self {
        case .notConnected: return "Connect and unlock your dongle first."
        case .timeout: return "The dongle didn't answer. Make sure it's nearby and try again."
        // Neither text may present a press as useful. Here the phone does not
        // know what the key is waiting for: it may hold this request, an
        // earlier one, or a computer's (an unseen 0x23 means it never took
        // ours), and its 30 s run from when it parked the request, not from
        // anything the phone saw. A press could approve the wrong request.
        // The only text that asks for a press is the prompt shown on this
        // request's own 0x08.
        case .busy:
            return "The key is busy with another request. Don't press the key's button. Wait half a minute, then check whether the PIN changed."
        case .transport, .malformed: return "Something garbled the message. Try again."
        case .held:
            return "This phone lost track of a PIN request to this key less than half a minute ago, so it sends nothing yet. Don't press the key's button. Wait until the half minute is over, then check whether the PIN changed."
        // Never a failure and never a test of the PIN: a wrong one costs a try.
        case .outcomeUnknown:
            return "This phone lost touch with the key during the PIN request, so the outcome isn't known yet. Don't press the key's button. Wait half a minute, then check whether the PIN changed."
        case .policy(let why): return why
        case .ctap(let code):
            switch code {
            case 0x31: return "That isn't the current security key PIN."
            case 0x32: return "The security key PIN is locked after too many wrong tries. Only a reset (which erases your passkeys) can clear it."
            case 0x34: return "Three wrong tries in a row. Unplug the dongle and plug it back in, then try again."
            case 0x35: return "This dongle has no security key PIN yet. Set one instead."
            case 0x37: return "The new security key PIN doesn't fit the rules (at least 4 characters)."
            case 0x27: return "The dongle refused this request."
            // Another program on the computer is waiting for a press. A press
            // now would approve that program's request, so this never asks
            // for a press or a retry.
            case 0x23: return "Another program on your computer is asking the key for a press, so the key says it changed nothing. Don't press it: close that request on the computer first."
            case 0x30: return "The security key PIN can't be changed right now."
            // The dongle waited for its button and no press came.
            case 0x2f: return "The key says no press came in time and nothing was changed."
            default: return String(format: "The dongle said no (code 0x%02x).", code)
            }
        }
    }
}

/// CTAP clientPIN, PIN/UV auth protocol 2 (CTAP 2.1 §6.5.7).
struct FidoPinClient {
    /// Sends one complete CTAP request to the dongle and returns its response
    /// (status byte + CBOR). The flag is set for a request the dongle holds
    /// until its button is pressed (PIN set and change), which is given
    /// longer to answer.
    let exchange: (Data, Bool) async throws -> Data

    struct Retries { let remaining: Int; let needsPowerCycle: Bool }

    func retries() async throws -> Retries {
        let r = try await call(.map([(.uint(2), .uint(1))]))
        guard let n = r?[3]?.uintValue else { throw FidoPinError.malformed }
        return Retries(remaining: Int(n), needsPowerCycle: r?[4]?.boolValue ?? false)
    }

    /// Change the PIN. `current` nil sets a first PIN on a dongle with none.
    func changePin(current: String?, new: String) async throws {
        try Self.checkPolicy(new)
        let s = try await session()
        let newEnc = try s.encrypt(Self.padded(new))
        var body: [(CBOR, CBOR)] = [(.uint(1), .uint(2))]
        if let current {
            let hash = Data(SHA256.hash(data: Data(current.utf8))).prefix(16)
            let hashEnc = try s.encrypt(Data(hash))
            body += [(.uint(2), .uint(4)), (.uint(3), s.platformKey),
                     (.uint(4), .bytes(s.authenticate(newEnc + hashEnc))),
                     (.uint(5), .bytes(newEnc)), (.uint(6), .bytes(hashEnc))]
        } else {
            body += [(.uint(2), .uint(3)), (.uint(3), s.platformKey),
                     (.uint(4), .bytes(s.authenticate(newEnc))), (.uint(5), .bytes(newEnc))]
        }
        // The dongle asks for a press on its button before it changes the
        // PIN (firmware with the press wait; older firmware answers at once).
        _ = try await call(.map(body), waitsForPress: true)
    }

    // MARK: Internals

    private func call(_ body: CBOR, waitsForPress: Bool = false) async throws -> CBOR? {
        let resp = try await exchange(Data([0x06]) + body.encoded(), waitsForPress)
        guard let status = resp.first else {
            // An empty answer to a set or change says nothing about it.
            throw waitsForPress ? FidoPinError.outcomeUnknown : FidoPinError.malformed
        }
        guard status == 0 else { throw FidoPinError.ctap(status) }
        // A set or change answers with its status alone: success is success.
        if resp.count == 1 || waitsForPress { return nil }
        guard let v = CBOR.decode(resp.dropFirst()) else { throw FidoPinError.malformed }
        return v
    }

    /// Fresh key agreement for every operation: the dongle replaces its key
    /// after a wrong PIN, and a new ephemeral key per change costs nothing.
    private func session() async throws -> PinSession {
        guard let ka = try await call(.map([(.uint(1), .uint(2)), (.uint(2), .uint(2))]))?[1],
              let x = ka[-2]?.data, let y = ka[-3]?.data, x.count == 32, y.count == 32 else {
            throw FidoPinError.malformed
        }
        return try PinSession(peerX: x, peerY: y)
    }

    static func checkPolicy(_ pin: String) throws {
        if pin.count < 4 { throw FidoPinError.policy("Use at least 4 characters.") }
        if Data(pin.utf8).count > 63 { throw FidoPinError.policy("That security key PIN is too long (63 bytes at most).") }
    }

    static func padded(_ pin: String) -> Data {
        var d = Data(pin.utf8)
        d.append(Data(count: 64 - d.count))
        return d
    }
}

/// Shared secret for one operation (protocol 2: HKDF into HMAC + AES keys).
struct PinSession {
    let platformKey: CBOR
    private let hmacKey: SymmetricKey
    private let aesKey: Data

    init(peerX: Data, peerY: Data) throws {
        let mine = P256.KeyAgreement.PrivateKey()
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: Data([0x04]) + peerX + peerY)
        let z = try mine.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
        func derive(_ info: String) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: z), salt: Data(count: 32),
                                   info: Data(info.utf8), outputByteCount: 32)
        }
        hmacKey = derive("CTAP2 HMAC key")
        aesKey = derive("CTAP2 AES key").withUnsafeBytes { Data($0) }
        let pub = mine.publicKey.x963Representation // 0x04 || x || y
        platformKey = .map([
            (.uint(1), .uint(2)),            // kty: EC2
            (.uint(3), .nint(-25)),          // alg: ECDH-ES+HKDF-256
            (.nint(-1), .uint(1)),           // crv: P-256
            (.nint(-2), .bytes(pub.subdata(in: 1..<33))),
            (.nint(-3), .bytes(pub.subdata(in: 33..<65))),
        ])
    }

    func authenticate(_ message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: hmacKey))
    }

    /// AES-256-CBC, no padding (inputs are block multiples), random IV prepended.
    func encrypt(_ plain: Data) throws -> Data {
        guard plain.count % 16 == 0 else { throw FidoPinError.malformed }
        var iv = Data(count: 16)
        let ok = iv.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        guard ok == errSecSuccess else { throw FidoPinError.malformed }
        var out = Data(count: plain.count)
        var moved = 0
        let status = out.withUnsafeMutableBytes { o in
            plain.withUnsafeBytes { p in
                aesKey.withUnsafeBytes { k in
                    iv.withUnsafeBytes { v in
                        CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(0),
                                k.baseAddress, 32, v.baseAddress, p.baseAddress, plain.count,
                                o.baseAddress, plain.count, &moved)
                    }
                }
            }
        }
        guard status == kCCSuccess, moved == plain.count else { throw FidoPinError.malformed }
        return iv + out
    }
}

// MARK: - Screen

struct FidoPinView: View {
    @EnvironmentObject var bleManager: BLEManager
    @State private var current = ""
    @State private var newPin = ""
    @State private var confirm = ""
    @State private var noPinYet = false
    @State private var retries: FidoPinClient.Retries?
    @State private var working = false
    @State private var message: String?
    @State private var success = false
    /// The set or change this screen started, for the dongle active then.
    /// The press prompt is shown only for it.
    @State private var exchange: PinExchange?
    /// A set or change whose outcome this phone could not see: the dongle is
    /// read again once its hold ends (`BLEManager.pinHolds`), whether this
    /// screen sent it or found the hold running when it opened.
    @State private var pendingCheck: PendingCheck?
    /// What that later read showed, and what it can't.
    @State private var followUp: String?

    struct PendingCheck: Equatable {
        let exchange: PinExchange
        /// Nil when this screen didn't send it (it found the hold running).
        let firstPin: Bool?
        /// When the key's hold ends.
        let after: Date
    }

    /// When the active key's PIN hold ends, if one is running.
    private var activeHold: Date? {
        guard let id = bleManager.activeDongleID, let until = bleManager.pinHolds[id], until > Date() else { return nil }
        return until
    }

    /// A hold this screen didn't start (another visit, another screen): say
    /// why nothing can be sent, wait it out, and read the key once it ends.
    private func adoptHold(_ until: Date?) {
        guard pendingCheck == nil, let until, let id = bleManager.activeDongleID else { return }
        pendingCheck = PendingCheck(exchange: PinExchange(dongleID: id), firstPin: nil, after: until)
        if message == nil && !working {
            success = false
            message = FidoPinError.held.localizedDescription
        }
    }

    /// A client whose requests go only to the dongle `exchange` names.
    private func client(for exchange: PinExchange) -> FidoPinClient {
        let ble = bleManager
        return FidoPinClient(exchange: { request, waitsForPress in
            try await ble.fidoPinExchange(request, waitsForPress: waitsForPress, for: exchange)
        })
    }
    private var ready: Bool { bleManager.isConnected && bleManager.isAuthenticated }

    var body: some View {
        Form {
            Section {
                Text("The security key PIN is the one your browser asks for when a site wants to be sure it's you. It lives on the dongle, and every site uses the same one. Changing it here works just like changing it in Chrome — your passkeys stay. This phone does not keep it.")
                    .font(.caption).foregroundStyle(.secondary)
                if let r = retries {
                    Label("\(r.remaining) wrong tr\(r.remaining == 1 ? "y" : "ies") left before it locks",
                          systemImage: r.remaining > 3 ? "checkmark.shield" : "exclamationmark.shield")
                        .foregroundStyle(r.remaining > 3 ? Color.secondary : Color.orange)
                    if r.needsPowerCycle {
                        Text("Unplug the dongle and plug it back in before trying again.")
                            .font(.caption).foregroundStyle(.orange)
                    }
                }
            }

            Section {
                Toggle("This dongle has no security key PIN yet", isOn: $noPinYet)
                if !noPinYet {
                    SecureField("Current security key PIN", text: $current).textContentType(.password)
                }
                SecureField("New security key PIN", text: $newPin).textContentType(.newPassword)
                SecureField("The same new PIN again", text: $confirm).textContentType(.newPassword)
            } footer: {
                Text("At least 4 characters. Wrong current PINs count toward the lock, the same as in a browser. This is not the Bluetooth access PIN this phone uses to unlock the dongle.")
            }

            Section {
                Button {
                    Task { await submit() }
                } label: {
                    HStack {
                        Text(noPinYet ? "Set security key PIN" : "Change security key PIN").fontWeight(.semibold)
                        if working { Spacer(); ProgressView() }
                    }
                }
                // Nothing new is sent while the dongle may still hold a set
                // or change for a press (the key's hold also refuses it).
                .disabled(!ready || working || pendingCheck != nil || activeHold != nil || newPin.isEmpty
                          || newPin != confirm
                          || (!noPinYet && current.isEmpty))
                if !ready {
                    Text("Connect and unlock your dongle to change its security key PIN.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                // Shown only once the dongle itself says it waits for a press,
                // for the request this screen sent, while that dongle is the
                // one this screen is for.
                if working, let exchange, let prompt = bleManager.pressPrompt, prompt.exchange == exchange,
                   bleManager.activeDongleID == exchange.dongleID {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("Press your key's button now.", systemImage: "hand.tap.fill")
                            .font(.headline)
                            .foregroundStyle(Color.hopPurple)
                        Text(prompt.dongleName).font(.caption).foregroundStyle(.secondary)
                        if prompt.lightDark {
                            Text("Its light is set to dark, so it won't light up while it waits.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                if let message {
                    Label(message, systemImage: success ? "checkmark.circle.fill"
                                               : outcomeOpen ? "questionmark.circle.fill" : "xmark.octagon.fill")
                        .foregroundStyle(success ? Color.green : outcomeOpen ? Color.orange : Color.red)
                        .font(.callout)
                }
                if pendingCheck != nil {
                    Text("This phone will read the key's PIN state again once the half minute is over.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if let followUp {
                    Text(followUp).font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("Security key PIN")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: ready) { await refreshRetries() }
        .task(id: pendingCheck) { await checkAfterWait() }
        .onChange(of: activeHold, initial: true) { _, until in adoptHold(until) }
    }

    /// The last set or change ended with its outcome unknown, not failed.
    private var outcomeOpen: Bool { pendingCheck != nil || followUp != nil }

    /// Once the dongle can no longer be waiting, read its PIN state through
    /// the same request as the retries line, and say plainly what that shows.
    /// The phone's PIN path answers this request whether or not a PIN is set,
    /// and the dongle offers no other way to learn the outcome without asking
    /// for a press or spending a try.
    private func checkAfterWait() async {
        guard let check = pendingCheck else { return }
        let wait = check.after.timeIntervalSinceNow
        if wait > 0 { try? await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000)) }
        while !Task.isCancelled, !(ready && bleManager.activeDongleID == check.exchange.dongleID) {
            try? await Task.sleep(nanoseconds: 1_000_000_000)
        }
        guard !Task.isCancelled, pendingCheck == check else { return }
        let what = check.firstPin.map { $0 ? "set" : "changed" } ?? "set or changed"
        let hint = Self.howToCheck(logFormat: bleManager.logHeaders.first { $0.id == check.exchange.dongleID }?.logFormat)
        do {
            let r = try await client(for: PinExchange(dongleID: check.exchange.dongleID)).retries()
            retries = r
            followUp = "The key is answering again. It reports \(r.remaining) tr\(r.remaining == 1 ? "y" : "ies") left, which it would say whether or not the PIN was \(what), so that doesn't show the outcome. " + hint
        } catch {
            followUp = "This phone couldn't read the key's PIN state, so the outcome is still not known. " + hint
        }
        pendingCheck = nil
    }

    /// How to learn the outcome without spending a try. Activity is named
    /// only for a key whose log is the new format: every firmware that
    /// serves it records a PIN set (op 8) or change (op 9) once its button
    /// approves it, before acting, and marks the record if the act fails.
    static func howToCheck(logFormat: UInt8?) -> String {
        let never = "Don't type a PIN anywhere to find out: a wrong one uses up a try."
        switch logFormat {
        case 2?:
            return "The key records a PIN set or change in its own log, so if it went ahead, its entry shows in Activity after the next sync. " + never
        case 1?:
            return "This key's firmware doesn't record PIN changes, so this phone can't tell. " + never
        default:
            return "This phone can't tell from what it has read of this key. " + never
        }
    }

    private func refreshRetries() async {
        // Not while the dongle may still hold a set or change for a press:
        // checkAfterWait reads it once that is over.
        guard ready, pendingCheck == nil, activeHold == nil, let id = bleManager.activeDongleID else { return }
        retries = try? await client(for: PinExchange(dongleID: id)).retries()
    }

    private func submit() async {
        guard let id = bleManager.activeDongleID else {
            success = false
            message = FidoPinError.notConnected.localizedDescription
            return
        }
        let started = PinExchange(dongleID: id)
        let firstPin = noPinYet
        exchange = started
        working = true
        defer { working = false; exchange = nil }
        message = nil
        followUp = nil
        do {
            try await client(for: started).changePin(current: noPinYet ? nil : current, new: newPin)
            success = true
            message = noPinYet ? "Security key PIN set. Your browser will ask for it from now on."
                               : "Security key PIN changed. Use the new one in every browser from now on."
            current = ""; newPin = ""; confirm = ""; noPinYet = false
        } catch let e as FidoPinError {
            success = false
            if case .ctap(0x35) = e { noPinYet = true }
            if case .outcomeUnknown = e {
                // Read the dongle again once its hold ends (the manager
                // started it as the outcome was lost).
                pendingCheck = PendingCheck(exchange: started, firstPin: firstPin,
                                            after: max(bleManager.pinHolds[id] ?? .distantPast,
                                                       Date().addingTimeInterval(PinHold.seconds)))
            }
            message = e.localizedDescription
        } catch {
            success = false
            message = error.localizedDescription
        }
        await refreshRetries()
    }
}
