import Foundation

@main struct KeySlotProtocolTests {
    static func main() {
        let valid = Data([1, 8, 3, 1, 1, 0, 255, 0])
        let info = KeySlotProtocol.metadata(valid)!
        precondition(
            info.contains(0) && info.contains(1) && !info.contains(8) && !info.contains(-1))
        precondition(KeySlotProtocol.metadata(valid + Data([0])) == nil)
        precondition(KeySlotProtocol.metadata(Data([1, 8, 0, 0, 1, 0, 255, 0])) == nil)
        precondition(KeySlotProtocol.metadata(Data([1, 8, 1, 0, 2, 0, 255, 0])) == nil)
        precondition(KeySlotProtocol.decodeMasterKey(String(repeating: "00", count: 32)) == nil)
        precondition(KeySlotProtocol.decodeMasterKey(String(repeating: "gg", count: 32)) == nil)
        precondition(KeySlotProtocol.decodeMasterKey(String(repeating: "AB", count: 31)) == nil)
        let seed = KeySlotProtocol.decodeMasterKey(String(repeating: "AB", count: 32))!
        precondition(
            KeySlotProtocol.chunk(slot: 7, index: 1, seed: seed)
                == Data([1, 0x11, 7, 1] + [UInt8](repeating: 0xab, count: 16)))
        precondition(KeySlotProtocol.chunk(slot: 8, index: 0, seed: seed) == nil)
        precondition(KeySlotProtocol.chunk(slot: 0, index: 2, seed: seed) == nil)
        precondition(KeySlotProtocol.begin(.load, slot: -1) == nil)
        precondition(!info.supportsGeneration)
        let updated = KeySlotProtocol.metadata(Data([2, 8, 0, 255, 1, 0, 255, 0]))!
        precondition(updated.supportsGeneration)
        precondition(KeySlotProtocol.metadata(Data([3, 8, 0, 255, 1, 0, 255, 0])) == nil)
        precondition(KeySlotProtocol.begin(.generate, slot: 7) == Data([2, 0x13, 7, 0]))
        precondition(
            KeySlotProtocol.begin(.generate, slot: 7, withContribution: true)
                == Data([2, 0x13, 7, 1]))
        precondition(KeySlotProtocol.begin(.generate, slot: 8) == nil)
        precondition(KeySlotProtocol.begin(.load, slot: 0, withContribution: true) == nil)
        precondition(
            KeySlotProtocol.chunk(slot: 7, index: 0, seed: seed, version: 2)
                == Data([2, 0x11, 7, 0] + [UInt8](repeating: 0xab, count: 16)))
        precondition(KeySlotProtocol.chunk(slot: 7, index: 0, seed: seed, version: 3) == nil)
        precondition(KeySlotProtocol.commit(slot: 7, version: 2) == Data([2, 0x12, 7]))
        precondition(KeySlotProtocol.cancel(slot: 7, version: 2) == Data([2, 0x7f, 7]))
        precondition(
            KeySlotProtocol.decodeContribution(String(repeating: "00", count: 32))
                == [UInt8](repeating: 0, count: 32))
        precondition(
            KeySlotProtocol.contribution(
                .none, randomBytes: { fatalError("Must not request phone randomness") }) == [])
        precondition(
            KeySlotProtocol.contribution(
                .provided(String(repeating: "AB", count: 32)),
                randomBytes: { fatalError("Must use exact contribution bytes") }) == seed)
        precondition(KeySlotProtocol.contribution(.iphoneRandom, randomBytes: { seed }) == seed)
        precondition(KeySlotProtocol.contribution(.iphoneRandom, randomBytes: { nil }) == nil)
        precondition(KeySlotProtocol.contribution(.iphoneRandom, randomBytes: { [] }) == nil)
        precondition(
            KeySlotProtocol.contribution(.provided("not hex"), randomBytes: { seed }) == nil)
        print("Swift key slot framing and metadata tests passed")
    }
}
