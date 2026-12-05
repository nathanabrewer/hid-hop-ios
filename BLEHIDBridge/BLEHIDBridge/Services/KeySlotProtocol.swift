import Foundation

/// Deliberately has no read-key, export-key or remote-sign command.
enum KeySlotProtocol {
    enum Operation: UInt8 {
        case load = 0x10, generate = 0x13, erase = 0x20, select = 0x30
        var wireVersion: UInt8 { self == .generate ? 2 : 1 }
    }
    enum AdditionalInput {
        case none, iphoneRandom, provided(String)
    }
    struct Metadata: Equatable {
        let version: UInt8
        let occupied: UInt8
        let active: UInt8
        let backend: UInt8
        let state: UInt8
        let pendingSlot: UInt8
        let storageError: Bool
        var supportsGeneration: Bool { version >= 2 }
        func contains(_ slot: Int) -> Bool { (0..<8).contains(slot) && occupied & (1 << slot) != 0 }
    }
    static func metadata(_ data: Data) -> Metadata? {
        let b = Array(data)
        guard b.count == 8, b[0] == 1 || b[0] == 2, b[1] == 8, b[4] == 1,
            b[5] <= 4, b[6] < 8 || b[6] == 255, b[7] <= 1
        else { return nil }
        guard (b[2] == 0 && b[3] == 255) || (b[3] < 8 && b[2] & (1 << b[3]) != 0) else {
            return nil
        }
        return Metadata(
            version: b[0], occupied: b[2], active: b[3], backend: b[4], state: b[5],
            pendingSlot: b[6],
            storageError: b[7] != 0)
    }
    static func decodeMasterKey(_ hex: String) -> [UInt8]? {
        guard let bytes = decodeContribution(hex), bytes.contains(where: { $0 != 0 }) else {
            return nil
        }
        return bytes
    }
    // Extra input may be all zero; it can never replace the dongle's randomness.
    static func decodeContribution(_ hex: String) -> [UInt8]? {
        let bytes = Array(hex.utf8)
        guard bytes.count == 64 else { return nil }
        func nibble(_ b: UInt8) -> UInt8? {
            switch b {
            case 48...57: return b - 48
            case 65...70: return b - 55
            case 97...102: return b - 87
            default: return nil
            }
        }
        var result = [UInt8]()
        for i in stride(from: 0, to: 64, by: 2) {
            guard let high = nibble(bytes[i]), let low = nibble(bytes[i + 1]) else { return nil }
            result.append(high << 4 | low)
        }
        return result
    }
    static func contribution(_ source: AdditionalInput, randomBytes: () -> [UInt8]?) -> [UInt8]? {
        switch source {
        case .none: return []
        case .provided(let hex): return decodeContribution(hex)
        case .iphoneRandom:
            guard let bytes = randomBytes(), bytes.count == 32 else { return nil }
            return bytes
        }
    }
    static func begin(_ operation: Operation, slot: Int, withContribution: Bool = false) -> Data? {
        guard (0..<8).contains(slot) else { return nil }
        if operation == .generate {
            return Data([2, operation.rawValue, UInt8(slot), withContribution ? 1 : 0])
        }
        guard !withContribution else { return nil }
        return Data([operation.wireVersion, operation.rawValue, UInt8(slot)])
    }
    static func chunk(slot: Int, index: Int, seed: [UInt8], version: UInt8 = 1) -> Data? {
        guard (0..<8).contains(slot), (0..<2).contains(index), seed.count == 32,
            version == 1 || version == 2
        else { return nil }
        return Data(
            [version, 0x11, UInt8(slot), UInt8(index)] + seed[(index * 16)..<(index * 16 + 16)])
    }
    static func commit(slot: Int, version: UInt8 = 1) -> Data {
        Data([version, 0x12, UInt8(slot)])
    }
    static func cancel(slot: Int, version: UInt8 = 1) -> Data {
        Data([version, 0x7f, UInt8(slot)])
    }
}
