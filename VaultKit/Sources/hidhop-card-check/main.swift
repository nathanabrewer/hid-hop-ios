// Runs the FIDO2 card check on a card in a USB reader attached to this Mac.
// The same check the iPhone app runs over NFC, so the card code can be tried
// against a real card without a phone:
//
//     swift run hidhop-card-check
#if os(macOS)
import CPCSC
import Foundation
import HIDHopCard

/// One command to a card through the Mac's smart card service (PC/SC).
struct ReaderTransport: CardTransport {
    let card: SCARDHANDLE
    let cardProtocol: UInt32

    func transmit(_ apdu: Data) async throws -> Data {
        var request = SCARD_IO_REQUEST(dwProtocol: cardProtocol, cbPciLength: UInt32(MemoryLayout<SCARD_IO_REQUEST>.size))
        var reply = [UInt8](repeating: 0, count: 4096)
        var length = UInt32(reply.count)
        let bytes = [UInt8](apdu)
        let result = SCardTransmit(card, &request, bytes, UInt32(bytes.count), nil, &reply, &length)
        guard result == 0 else {
            throw CardError.malformed(String(format: "reader error %08X", UInt32(truncatingIfNeeded: result)))
        }
        return Data(reply.prefix(Int(length)))
    }
}

let systemScope: UInt32 = 2, shared: UInt32 = 2, anyProtocol: UInt32 = 1 | 2, leaveCard: UInt32 = 0

var context = SCARDCONTEXT()
guard SCardEstablishContext(systemScope, nil, nil, &context) == 0 else {
    print("This Mac's smart card service is not running.")
    exit(2)
}
var size: UInt32 = 0
guard SCardListReaders(context, nil, nil, &size) == 0, size > 1 else {
    print("No card reader is connected.")
    exit(1)
}
var names = [CChar](repeating: 0, count: Int(size))
guard SCardListReaders(context, nil, &names, &size) == 0 else {
    print("The card readers could not be listed.")
    exit(2)
}
let readers = names.split(separator: 0).map { String(decoding: $0.map { UInt8(bitPattern: $0) }, as: UTF8.self) }

var passed = 0, tried = 0
for reader in readers {
    var card = SCARDHANDLE()
    var cardProtocol: UInt32 = 0
    guard SCardConnect(context, reader, shared, anyProtocol, &card, &cardProtocol) == 0 else {
        print("\(reader): no card")
        continue
    }
    defer { SCardDisconnect(card, leaveCard) }
    tried += 1
    print("\(reader): card present")
    do {
        let started = Date()
        try await CardCheck.run(ReaderTransport(card: card, cardProtocol: cardProtocol)) { step in
            switch step {
            case .found(let name): print("  FIDO application answered: \(name)")
            case .described(let info):
                print("  speaks: \(info.versions.joined(separator: ", "))")
                print("  model (AAGUID): \(info.aaguidText)")
                print("  PIN: \(info.pinIsSet.map { $0 ? "set" : "not set" } ?? "no PIN feature")"
                      + (info.freePasskeySlots.map { ", passkey slots free: \($0)" } ?? ""))
            case .madeKey(let length, let attestation): print("  made a key (handle \(length) bytes, attestation \"\(attestation)\")")
            case .signed(let count, let verified): print("  signed a fresh challenge (counter \(count), user verified: \(verified))")
            case .verified: print("  signature verified against the new key")
            }
        }
        print(String(format: "  PASS in %.2f s", Date().timeIntervalSince(started)))
        passed += 1
    } catch let error as CardError {
        print("  FAIL: \(error.message)")
    } catch {
        print("  FAIL: \(error.localizedDescription)")
    }
}
if tried == 0 { print("No card on any reader.") }
exit(passed > 0 ? 0 : 1)
#else
print("This tool runs on macOS.")
#endif
