/*
 * HID-HOP - Try a FIDO2 card on this phone
 *
 * Hold a FIDO2 card to the phone and it is put through what a website asks
 * of a security key: make a key, sign a fresh challenge, and have the
 * signature checked. Everything happens between the card and this phone.
 */

import CoreNFC
import HIDHopCard
import SwiftUI

/// One command to the card over NFC. A FIDO2 card can show up to iOS as a
/// plain ISO 7816 card or, when it also carries a transit-style application,
/// as a MIFARE card that takes ISO 7816 commands; both are handled.
private struct NFCTransport: CardTransport {
    let send: (NFCISO7816APDU) async throws -> (Data, UInt8, UInt8)

    func transmit(_ apdu: Data) async throws -> Data {
        guard let command = NFCISO7816APDU(data: apdu) else { throw CardError.malformed("command") }
        let (data, sw1, sw2) = try await send(command)
        return data + Data([sw1, sw2])
    }
}

@MainActor
final class CardReader: NSObject, ObservableObject, NFCTagReaderSessionDelegate {
    struct Line: Identifiable {
        let id = UUID()
        var title: String
        var detail: String
    }

    @Published private(set) var lines: [Line] = []
    @Published private(set) var running = false
    @Published private(set) var passed = false
    @Published private(set) var seconds: Double?
    @Published private(set) var problem: String?
    private var session: NFCTagReaderSession?

    var available: Bool { NFCTagReaderSession.readingAvailable }

    func start() {
        lines = []
        problem = nil
        passed = false
        seconds = nil
        guard NFCTagReaderSession.readingAvailable,
              let session = NFCTagReaderSession(pollingOption: .iso14443, delegate: self, queue: .main) else {
            problem = "This device cannot read NFC cards."
            return
        }
        session.alertMessage = "Hold the card flat against the top of the back of the phone and keep it still."
        self.session = session
        running = true
        session.begin()
    }

    nonisolated func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {}

    nonisolated func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        let code = (error as? NFCReaderError)?.code
        Task { @MainActor in
            self.running = false
            self.session = nil
            guard !self.passed, self.problem == nil else { return }
            switch code {
            case .readerSessionInvalidationErrorUserCanceled: break
            case .readerSessionInvalidationErrorSessionTimeout: self.problem = "No card was read. Hold it against the top of the back of the phone."
            default: self.problem = "The card moved away before it finished. Hold it still and try again."
            }
        }
    }

    nonisolated func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        guard let tag = tags.first else { return }
        Task { @MainActor in await self.check(tag, in: session) }
    }

    private func check(_ tag: NFCTag, in session: NFCTagReaderSession) async {
        let transport: NFCTransport
        switch tag {
        case .iso7816(let card): transport = NFCTransport { try await card.sendCommand(apdu: $0) }
        case .miFare(let card): transport = NFCTransport { try await card.sendMiFareISO7816Command($0) }
        default:
            fail("That is not a FIDO2 card.", in: session)
            return
        }
        do {
            try await session.connect(to: tag)
            let started = Date()
            try await CardCheck.run(transport) { step in
                await MainActor.run {
                    self.show(step)
                    session.alertMessage = "Reading the card. Keep it still."
                }
            }
            seconds = Date().timeIntervalSince(started)
            passed = true
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            session.alertMessage = "The card works."
            session.invalidate()
        } catch let error as CardError {
            fail(error.message, in: session)
        } catch {
            fail("The card moved away before it finished. Hold it still and try again.", in: session)
        }
    }

    private func fail(_ message: String, in session: NFCTagReaderSession) {
        problem = message
        session.invalidate(errorMessage: message)
    }

    private func show(_ step: CardCheck.Step) {
        switch step {
        case .found:
            lines.append(Line(title: "Found a FIDO2 card", detail: "Its FIDO application answered."))
        case .described(let info):
            var facts = [info.versions.joined(separator: ", ")]
            if let pin = info.pinIsSet { facts.append(pin ? "PIN set" : "no PIN set") }
            if let free = info.freePasskeySlots { facts.append("\(free) passkey slots free") }
            lines.append(Line(title: "It says what it is", detail: facts.joined(separator: " · ") + "\nModel \(info.aaguidText)"))
        case .madeKey:
            lines.append(Line(title: "It made a key", detail: "For a made-up site. Nothing is stored on the card for it."))
        case .signed(let count, _):
            lines.append(Line(title: "It signed a fresh challenge", detail: "With the key it had just made. Its counter reads \(count)."))
        case .verified:
            lines.append(Line(title: "The signature checks out", detail: "Verified on this phone against the key's public half. The private half never left the card."))
        }
    }
}

struct CardDemoView: View {
    @StateObject private var reader = CardReader()

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 10) {
                    Image(systemName: "creditcard.and.123")
                        .font(.system(size: 40))
                        .foregroundStyle(LinearGradient(colors: [.hopPurple, .hopPink], startPoint: .topLeading, endPoint: .bottomTrailing))
                    Text("Hold a FIDO2 card to this phone").font(.system(.title3, design: .rounded).weight(.bold))
                    Text("The phone asks the card to do what a website asks of a security key: make a key, sign a challenge it has never seen, and have the signature checked. It takes a second or two.")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                .padding(.vertical, 6)
            }

            Section {
                Button { reader.start() } label: {
                    Label(reader.running ? "Waiting for the card" : (reader.lines.isEmpty ? "Read a card" : "Read a card again"),
                          systemImage: "wave.3.right.circle.fill")
                        .font(.headline)
                }
                .disabled(reader.running || !reader.available)
            } footer: {
                Text(reader.available ? "The reader is at the top of the back of the phone. A case is usually fine; a metal plate or a card wallet is not."
                     : "This device has no NFC reader.")
            }

            if reader.passed {
                Section {
                    Label(reader.seconds.map { String(format: "The card works as a security key (%.1f s)", $0) } ?? "The card works as a security key",
                          systemImage: "checkmark.seal.fill")
                        .font(.headline).foregroundStyle(.green)
                }
            }
            if let problem = reader.problem {
                Section { Label(problem, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red) }
            }
            if !reader.lines.isEmpty {
                Section("What happened") {
                    ForEach(reader.lines) { line in
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "checkmark.circle.fill").foregroundStyle(Color.hopCyan)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(line.title).font(.subheadline.weight(.semibold))
                                Text(line.detail).font(.footnote).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }

            Section("On websites") {
                Text("Safari uses the same reader. On a site that offers security keys, choose the security key option and hold the card to the phone when asked. A site that insists on a PIN needs one set on the card first.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .navigationTitle("FIDO2 card")
        .navigationBarTitleDisplayMode(.inline)
    }
}
