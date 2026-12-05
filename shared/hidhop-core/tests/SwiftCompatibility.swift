import Foundation

@main
struct Compatibility {
    static func hex(_ s: String) -> Data {
        if s == "-" { return Data() }
        let chars = Array(s)
        return Data(stride(from: 0, to: chars.count, by: 2).map {
            UInt8(String(chars[$0...$0+1]), radix: 16)!
        })
    }
    static func lines(_ file: String) throws -> [String] {
        try String(contentsOfFile: CommandLine.arguments[1] + "/" + file, encoding: .utf8)
            .split(separator: "\n").map(String.init).filter { !$0.hasPrefix("#") }
    }
    static func main() throws {
        precondition(hh_abi_version() == 1)
        for line in try lines("commands.tsv") {
            let f = line.components(separatedBy: "|")
            let command = CommandType(rawValue: UInt8(f[1], radix: 16)!)!
            let encoded = RustProtocol.encode(command, Int64(f[2])!, Int64(f[3])!, Int64(f[4])!, data: hex(f[5]))
            precondition(encoded == hex(f[6]), f[0])
        }
        for line in try lines("responses.tsv") {
            let f = line.components(separatedBy: "|")
            let response = RustProtocol.decode(hex(f[1]))!
            precondition(response.command == UInt8(f[2], radix: 16)!, f[0])
            precondition(response.values == f[3].split(separator: ",").map { UInt32($0)! }, f[0])
            precondition(response.text == hex(f[4]), f[0])
        }
        let p = HIDProtocol()
        for line in try lines("invalid-responses.txt") {
            precondition(RustProtocol.decode(hex(line)) == nil, line)
            precondition(p.parseResponse(hex(line)) == nil, line)
        }
        precondition(p.buildMouseMove(dx: -32768, dy: 32767) == hex("01040080ff7f"))
        precondition(p.buildMouseClick(button: .left, action: .click) == hex("02020102"))
        precondition(p.buildMouseScroll(vertical: -128, horizontal: 127) == hex("0302807f"))
        precondition(p.buildDragStart() == hex("0400"))
        precondition(p.buildDragEnd() == hex("0500"))
        precondition(p.buildKeyboardType(text: "A9b!", modifiers: [.ctrl, .shift]) == hex("2006030441396221"))
        precondition(p.buildKeyboardKey(keycode: 4, modifiers: [.ctrl, .cmd], action: .tap) == hex("2103090402"))
        precondition(p.buildKeyboardCombo(modifiers: [.ctrl, .shift], keycodes: [4, 5, 7]) == hex("22050303040507"))
        precondition(p.buildMediaKey(key: .volumeUp) == hex("2403e90002"))
        precondition(p.buildGetInfo() == hex("4200"))
        precondition(p.buildGetName() == hex("4a00"))
        precondition(p.buildSetName(name: "Desk") == hex("4605044465736b"))
        precondition(p.buildSetPin(pin: "1234") == hex("47050431323334"))
        precondition(p.buildClearPin() == hex("470100"))
        precondition(p.buildVerifyPin(pin: "1234") == hex("48050431323334"))
        precondition(p.buildSetLed(index: 255, state: 5) == hex("8002ff05"))
        precondition(p.buildSetRelay(index: 6, state: 1) == hex("82020601"))
        precondition(p.buildGetLedState() == hex("8100"))
        precondition(p.buildGetRelayState() == hex("8300"))
        precondition(p.buildReadDigitalInputs() == hex("8400"))
        precondition(p.buildReadAnalogInputs() == hex("8500"))
        precondition(p.buildGetGpioState() == hex("8600"))
        precondition(p.buildSecureElementInfo() == hex("e800"))
        precondition(p.buildSecureElementPublicKey(slot: 15) == hex("ec010f"))
        precondition(p.buildSecureElementPublicKey(slot: 16) == nil)
        let challenge = Data(0..<32)
        precondition(p.buildSecureElementChallenge(slot: 0, challenge: challenge) == hex("ea2100") + challenge)
        precondition(p.buildSecureElementChallenge(slot: 0, challenge: Data(count: 31)) == nil)
        precondition(p.buildSecureElementChallenge(slot: 16, challenge: challenge) == nil)
        precondition(p.buildStatusLightGet() == hex("ee00"))
        precondition(p.buildStatusLightSet(mode: 2, motion: 1) == hex("ef020201"))
        precondition(p.buildStatusLightSet(mode: 4, motion: 0) == nil)
        precondition(p.buildStatusLightSet(mode: 0, motion: 2) == nil)
        precondition(RustProtocol.decode(hex("f003000301"))?.values == [0, 3, 1, 0, 0])
        precondition(p.parseGpioState(hex("870705400334120008"))?.ain0Value == 4660)
        precondition(p.parseResponse(hex("430801000100ffffffff"))!.contains("4294967295s"))
        // A nonzero Data start index must never be used as a wire offset.
        let prefixed = Data([0]) + hex("49020103")
        precondition(RustProtocol.decode(prefixed.dropFirst())?.values[0] == 1)
        print("Swift: shared wire fixtures, malformed responses, and native builders passed")
    }
}
