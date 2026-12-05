//
// SecureElementView.swift
// HID-HOP — what a dongle's secure element reports about itself, and a
// challenge the element can be asked to sign.
//
// The screen exists only for a connected dongle that answered the
// secure-element question itself (BLEManager.secureElements). It reports what
// the dongle said and what this phone checked, and nothing beyond that: an
// element with no key in it protects nothing, and the wording says so.
//

import SwiftUI
import Security
import UIKit
import HIDHopSecureElement

// MARK: - Rows for the Security key tab

/// One row per connected dongle that reported a secure element; nothing at
/// all when there is none.
struct SecureElementSection: View {
    @EnvironmentObject var bleManager: BLEManager

    private var dongles: [DongleSummary] {
        bleManager.dongles.filter { $0.state == .connected && bleManager.secureElements[$0.id] != nil }
    }

    var body: some View {
        if !dongles.isEmpty {
            Section("Secure element") {
                ForEach(dongles) { dongle in
                    NavigationLink {
                        SecureElementView(dongleID: dongle.id)
                    } label: {
                        VStack(alignment: .leading) {
                            Text(dongle.name)
                            Text(bleManager.secureElements[dongle.id].map(Self.caption) ?? "")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    private static func caption(_ info: SecureElementInfo) -> String {
        info.challengeSlot != nil ? "\(info.partName) \u{00b7} has a key for challenges"
            : "\(info.partName) \u{00b7} holds no keys yet"
    }
}

// MARK: - Challenge playground

/// Runs one challenge at a time and keeps the last result for the screen.
final class SecureElementPlayground: ObservableObject {
    struct ChallengeResult: Equatable {
        var challenge: Data
        var signature: Data?
        var title: String
        var detail: String
        var icon: String
        var tint: Color
        /// Time from sending the challenge to the dongle's reply.
        var milliseconds: Int?
    }

    @Published private(set) var running = false
    @Published private(set) var result: ChallengeResult?

    /// Public keys fetched while this screen is open, by element and slot.
    /// Fetched after the first signature arrives, since only one request can
    /// be in flight and today's firmware has no key to give.
    private var publicKeys: [Data: Data] = [:]
    /// Tells a late completion that its run is no longer the current one.
    private var run = 0

    /// Drop everything tied to an element that is gone or has changed.
    func reset() {
        run += 1
        running = false
        result = nil
        publicKeys.removeAll()
    }

    func sendChallenge(to dongle: UUID, info: SecureElementInfo, using ble: BLEManager) {
        guard !running else { return }
        var bytes = [UInt8](repeating: 0, count: SecureElementChallenge.challengeLength)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            result = Self.problem(challenge: Data(), title: "No challenge was sent",
                                  detail: "This phone could not produce random bytes for one.")
            return
        }
        let challenge = Data(bytes)
        let slot = info.slotForChallenge
        run += 1
        let current = run
        running = true
        result = nil
        let started = DispatchTime.now()

        ble.secureElementChallenge(dongle: dongle, slot: slot, challenge: challenge) { [weak self] reply in
            guard let self, self.run == current else { return }
            let elapsed = Int((DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1_000_000)
            switch reply {
            case .failure(let error):
                self.finish(Self.problem(challenge: challenge, title: "No answer to check", detail: error.message))
            case .success(let response):
                guard response.status == .ok else {
                    self.finish(Self.shown(.refused(response.status), challenge: challenge, signature: nil,
                                           milliseconds: elapsed))
                    return
                }
                let judge: (Data) -> Void = { key in
                    let outcome = SecureElementChallenge.outcome(of: response, publicKey: key, serial: info.serial,
                                                                 slot: slot, challenge: challenge)
                    self.finish(Self.shown(outcome, challenge: challenge, signature: response.signature,
                                           milliseconds: elapsed))
                }
                let cacheKey = info.serial + Data([slot])
                if let key = self.publicKeys[cacheKey] { judge(key); return }
                // First signature from this slot: fetch the key to check it against.
                ble.secureElementPublicKey(dongle: dongle, slot: slot) { [weak self] keyReply in
                    guard let self, self.run == current else { return }
                    if case .success(let fetched) = keyReply, fetched.status == .ok, fetched.slot == slot,
                       let key = fetched.publicKey {
                        self.publicKeys[cacheKey] = key
                        judge(key)
                        return
                    }
                    let reason: String
                    switch keyReply {
                    case .failure(let error): reason = error.message
                    case .success(let fetched) where fetched.status != .ok:
                        reason = SecureElementChallenge.Outcome.refused(fetched.status).title + "."
                    case .success: reason = "It answered for a different slot."
                    }
                    var unchecked = Self.problem(
                        challenge: challenge, title: "Signature received, but not checked",
                        detail: "The dongle did not give its public key for this slot, so this phone had nothing "
                            + "to check the signature against. \(reason)")
                    unchecked.signature = response.signature
                    unchecked.milliseconds = elapsed
                    self.finish(unchecked)
                }
            }
        }
    }

    private func finish(_ result: ChallengeResult) {
        running = false
        self.result = result
    }

    private static func shown(_ outcome: SecureElementChallenge.Outcome, challenge: Data, signature: Data?,
                              milliseconds: Int) -> ChallengeResult {
        let icon: String, tint: Color
        switch outcome {
        case .verified: (icon, tint) = ("checkmark.seal.fill", .hopCyan)
        case .refused(.notProvisioned): (icon, tint) = ("key.slash", .secondary)
        case .refused(.declined): (icon, tint) = ("hand.tap.fill", .hopGold)
        case .refused(.busy): (icon, tint) = ("clock", .secondary)
        case .notVerified: (icon, tint) = ("xmark.seal.fill", .red)
        default: (icon, tint) = ("exclamationmark.triangle.fill", .orange)
        }
        return ChallengeResult(challenge: challenge, signature: signature, title: outcome.title, detail: outcome.detail,
                               icon: icon, tint: tint, milliseconds: milliseconds)
    }

    private static func problem(challenge: Data, title: String, detail: String) -> ChallengeResult {
        ChallengeResult(challenge: challenge, signature: nil, title: title, detail: detail,
                        icon: "exclamationmark.triangle.fill", tint: .orange, milliseconds: nil)
    }
}

// MARK: - The screen

struct SecureElementView: View {
    let dongleID: UUID
    @EnvironmentObject var bleManager: BLEManager
    @StateObject private var playground = SecureElementPlayground()
    @State private var copied = false

    private static let resultID = "challenge-result"

    private var info: SecureElementInfo? { bleManager.secureElements[dongleID] }
    private var dongleName: String { bleManager.dongles.first { $0.id == dongleID }?.name ?? "HID-HOP" }

    var body: some View {
        ScrollViewReader { proxy in
            Form {
                if let info {
                    about(info)
                    Section("What it does today") {
                        Text(info.statusSummary)
                    }
                    challenge(info)
                } else {
                    Section {
                        Text("This dongle is not connected, or it no longer reports a secure element. Connect it again to see its details.")
                    }
                }
            }
            .onChange(of: playground.result) { _, result in
                if result != nil { withAnimation { proxy.scrollTo(Self.resultID, anchor: .center) } }
            }
        }
        .navigationTitle("Secure element")
        .navigationBarTitleDisplayMode(.inline)
        // A reconnect may be to a changed element: keep no result or key from before.
        .onChange(of: info) { _, _ in playground.reset() }
        .onDisappear { playground.reset() }
        #if targetEnvironment(simulator)
        .onAppear {
            if ProcessInfo.processInfo.arguments.contains("-secureElementDemoChallenge"), let info {
                playground.sendChallenge(to: dongleID, info: info, using: bleManager)
            }
        }
        #endif
    }

    @ViewBuilder private func about(_ info: SecureElementInfo) -> some View {
        Section {
            LabeledContent("Part", value: info.partName)
            LabeledContent("Serial number") {
                Text(info.serialText).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
            }
            LabeledContent("Configuration", value: info.configurationLocked ? "Locked" : "Not locked")
            LabeledContent("Data zone", value: info.dataZoneLocked ? "Locked" : "Not locked")
            Button {
                UIPasteboard.general.string = info.configurationFingerprint
                copied = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 2) { copied = false }
            } label: {
                LabeledContent("Configuration fingerprint") {
                    Text(copied ? "Copied" : info.configurationFingerprintShort)
                        .font(.system(.footnote, design: .monospaced))
                }
            }
            .foregroundStyle(.primary)
            .accessibilityHint("Copies the full fingerprint")
        } header: {
            Text(dongleName)
        } footer: {
            Text("Read from the chip by the dongle. All of this is public, and it does not prove the chip is genuine. Tap the fingerprint to copy all of it.")
        }
    }

    @ViewBuilder private func challenge(_ info: SecureElementInfo) -> some View {
        Section {
            Text("This phone makes 32 random bytes and asks the element to sign them. If a signature comes back, the phone checks it against the element's public key.")
                .font(.caption).foregroundStyle(.secondary)
            Button("Send a challenge") {
                playground.sendChallenge(to: dongleID, info: info, using: bleManager)
            }
            .disabled(playground.running)
            if playground.running {
                ProgressView("Waiting for the dongle")
            }
            if let result = playground.result {
                VStack(alignment: .leading, spacing: 6) {
                    Label(result.title, systemImage: result.icon)
                        .font(.system(.headline, design: .rounded))
                        .foregroundStyle(result.tint)
                    Text(result.detail).font(.callout).foregroundStyle(.secondary)
                }
                .id(Self.resultID)
                if !result.challenge.isEmpty {
                    hexRow("Challenge", result.challenge)
                }
                if let signature = result.signature {
                    hexRow("Signature", signature)
                }
                if let milliseconds = result.milliseconds {
                    LabeledContent("Answered in", value: "\(milliseconds) ms")
                }
            }
        } header: {
            Text("Challenge")
        }
    }

    private func hexRow(_ title: String, _ data: Data) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(data.secureElementHex)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
        }
    }
}
