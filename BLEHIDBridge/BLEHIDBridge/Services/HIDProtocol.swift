/*
 * HID-HOP - HID Protocol
 *
 * Binary protocol implementation matching the firmware protocol.h
 */

import Foundation

// MARK: - Command Types

enum CommandType: UInt8 {
    // Mouse commands
    case mouseMove = 0x01
    case mouseClick = 0x02
    case mouseScroll = 0x03
    case mouseDragStart = 0x04
    case mouseDragEnd = 0x05

    // Keyboard commands
    case keyboardType = 0x20
    case keyboardKey = 0x21
    case keyboardCombo = 0x22
    case keyboardSpecial = 0x23
    case mediaKey = 0x24

    // Control commands
    case ping = 0x40
    case pong = 0x41
    case getInfo = 0x42
    case infoResponse = 0x43
    case setConfig = 0x44
    case reset = 0x45
    case setName = 0x46
    case getName = 0x4A
    case nameResponse = 0x4B
    case setPin = 0x47
    case verifyPin = 0x48
    case pinResult = 0x49

    // Security commands
    case authChallenge = 0x60
    case authResponse = 0x61
    case sessionStart = 0x62
    case sessionEnd = 0x63

    // GPIO commands
    case gpioSetLed = 0x80
    case gpioGetLed = 0x81
    case gpioSetRelay = 0x82
    case gpioGetRelay = 0x83
    case gpioReadDin = 0x84
    case gpioReadAin = 0x85
    case gpioGetAll = 0x86
    case gpioState = 0x87

    // Status
    // FIDO2 audit log
    case fidoLogInfo = 0xD0
    case fidoLogGet = 0xD1
    case fidoLogInfoResp = 0xD2
    case fidoLogRecord = 0xD3
    case timeSync = 0xD4
    case timeState = 0xD5
    case timeAnchorGet = 0xD6
    case timeAnchor = 0xD7
    case fidoLogEvent = 0xD8
    case ctapFrag = 0xDA
    case ctapResp = 0xDB
    case uvSet = 0xDC
    case uvRequest = 0xDD
    case uvResult = 0xDE

    case status = 0xE0

    // Secure element (docs/SECURE-ELEMENT-BLE.md in the firmware repository)
    case seInfo = 0xE8
    case seInfoResp = 0xE9
    case seChallenge = 0xEA
    case seChallengeResp = 0xEB
    case sePubkey = 0xEC
    case sePubkeyResp = 0xED

    // Status light settings (docs/STATUS-LIGHT.md in the firmware repository)
    case lightGet = 0xEE
    case lightSet = 0xEF
    case lightState = 0xF0

    // The sign-in log's new format (docs/AUDIT-LOG-TOUCHLESS.md, section 4,
    // in the firmware repository). Requests only on a connection holding the
    // PIN session; the pushes come only to the connection that announced it.
    case logFormat = 0xF1
    case logStats = 0xF2
    case logStatsGet = 0xF3
    case logUpdatedGet = 0xF4
    case logUpdated = 0xF5
    case logBurstGet = 0xF6
    case logBurst = 0xF7
    case logSitesGet = 0xF8
    case logSite = 0xF9
    case logRecordPush = 0xFA
    case logBurstPush = 0xFB

    case error = 0xFF
}

// MARK: - Mouse Types

enum MouseButton: UInt8 {
    case left = 0x01
    case right = 0x02
    case middle = 0x04
}

enum MouseAction: UInt8 {
    case release = 0
    case press = 1
    case click = 2
}

// MARK: - Keyboard Types

enum KeyModifier: UInt8 {
    case none = 0x00
    case leftCtrl = 0x01
    case leftShift = 0x02
    case leftAlt = 0x04
    case gui = 0x08  // Command on Mac
    case rightCtrl = 0x10
    case rightShift = 0x20
    case rightAlt = 0x40
    case rightGui = 0x80

    // Convenience aliases
    static let ctrl = leftCtrl
    static let shift = leftShift
    static let alt = leftAlt
    static let cmd = gui
}

enum KeyAction: UInt8 {
    case release = 0
    case press = 1
    case tap = 2
}

// MARK: - Special Keys

enum SpecialKey {
    case escape
    case backspace
    case tab
    case enter
    case delete
    case home
    case end
    case pageUp
    case pageDown
    case arrowUp
    case arrowDown
    case arrowLeft
    case arrowRight

    var hidCode: UInt8 {
        switch self {
        case .escape: return 0x29
        case .backspace: return 0x2A
        case .tab: return 0x2B
        case .enter: return 0x28
        case .delete: return 0x4C
        case .home: return 0x4A
        case .end: return 0x4D
        case .pageUp: return 0x4B
        case .pageDown: return 0x4E
        case .arrowUp: return 0x52
        case .arrowDown: return 0x51
        case .arrowLeft: return 0x50
        case .arrowRight: return 0x4F
        }
    }
}

// MARK: - Key Codes

enum KeyCode {
    case a, b, c, d, e, f, g, h, i, j, k, l, m
    case n, o, p, q, r, s, t, u, v, w, x, y, z
    case one, two, three, four, five, six, seven, eight, nine, zero
    case space, tab, enter
    case leftBracket, rightBracket
    case arrowUp, arrowDown, arrowLeft, arrowRight

    var hidCode: UInt8 {
        switch self {
        case .a: return 0x04
        case .b: return 0x05
        case .c: return 0x06
        case .d: return 0x07
        case .e: return 0x08
        case .f: return 0x09
        case .g: return 0x0A
        case .h: return 0x0B
        case .i: return 0x0C
        case .j: return 0x0D
        case .k: return 0x0E
        case .l: return 0x0F
        case .m: return 0x10
        case .n: return 0x11
        case .o: return 0x12
        case .p: return 0x13
        case .q: return 0x14
        case .r: return 0x15
        case .s: return 0x16
        case .t: return 0x17
        case .u: return 0x18
        case .v: return 0x19
        case .w: return 0x1A
        case .x: return 0x1B
        case .y: return 0x1C
        case .z: return 0x1D
        case .one: return 0x1E
        case .two: return 0x1F
        case .three: return 0x20
        case .four: return 0x21
        case .five: return 0x22
        case .six: return 0x23
        case .seven: return 0x24
        case .eight: return 0x25
        case .nine: return 0x26
        case .zero: return 0x27
        case .space: return 0x2C
        case .tab: return 0x2B
        case .enter: return 0x28
        case .leftBracket: return 0x2F
        case .rightBracket: return 0x30
        case .arrowUp: return 0x52
        case .arrowDown: return 0x51
        case .arrowLeft: return 0x50
        case .arrowRight: return 0x4F
        }
    }
}

// MARK: - Media Keys (Consumer Control Usage IDs)

enum MediaKey: UInt16 {
    case playPause     = 0x00CD
    case nextTrack     = 0x00B5
    case previousTrack = 0x00B6
    case stop          = 0x00B7
    case volumeUp      = 0x00E9
    case volumeDown    = 0x00EA
    case mute          = 0x00E2
    case brightnessUp  = 0x006F
    case brightnessDown = 0x0070
    case eject         = 0x00B8
}

enum MediaKeyAction: UInt8 {
    case release = 0
    case press = 1
    case tap = 2
}

// MARK: - Status Codes

enum StatusCode: UInt8 {
    case ok = 0x00
    case unknownCmd = 0x01
    case invalidLen = 0x02
    case authRequired = 0x03
    case usbBusy = 0x04
    case usbFailed = 0x05
    case invalidData = 0x06
    /// The sign-in log is not readable yet: ask again a little later.
    case notReady = 0x07
    /// Not an error: the phone's CTAP request now waits for a press.
    case pressNeeded = 0x08

    var description: String {
        switch self {
        case .ok: return "OK"
        case .unknownCmd: return "Unknown command"
        case .invalidLen: return "Invalid length"
        case .authRequired: return "Authentication required"
        case .usbBusy: return "USB busy"
        case .usbFailed: return "USB failed"
        case .invalidData: return "Invalid data"
        case .notReady: return "Not ready"
        case .pressNeeded: return "Waiting for a press"
        }
    }
}

// MARK: - GPIO State

struct GPIOState {
    var ledState: UInt8 = 0       // Bitmask: LED0=bit0, LED1=bit1, LED2=bit2
    var relayState: UInt8 = 0     // Bitmask: Relay0-6 = bits 0-6
    var dinState: UInt8 = 0       // Bitmask: DIN0=bit0, DIN1=bit1
    var ain0Value: UInt16 = 0     // 12-bit ADC value (0-4095)
    var ain1Value: UInt16 = 0     // 12-bit ADC value (0-4095)

    // LED accessors
    func ledOn(_ index: Int) -> Bool {
        return (ledState & (1 << index)) != 0
    }

    // Relay accessors
    func relayOn(_ index: Int) -> Bool {
        return (relayState & (1 << index)) != 0
    }

    // Digital input accessors
    func dinActive(_ index: Int) -> Bool {
        return (dinState & (1 << index)) != 0
    }

    // Analog input voltage (assuming 3.3V reference, 1/6 gain)
    func ainVoltage(_ index: Int) -> Double {
        let value = index == 0 ? ain0Value : ain1Value
        // With 1/6 gain and internal reference (0.6V), full scale is 3.6V
        return (Double(value) / 4095.0) * 3.6
    }
}

// MARK: - Protocol Implementation

class HIDProtocol {
    private func modifiers(_ values: [KeyModifier]) -> Int64 {
        Int64(values.reduce(UInt8(0)) { $0 | $1.rawValue })
    }

    func buildMouseMove(dx: Int16, dy: Int16) -> Data {
        RustProtocol.encode(.mouseMove, Int64(dx), Int64(dy))
    }
    func buildMouseClick(button: MouseButton, action: MouseAction) -> Data {
        RustProtocol.encode(.mouseClick, Int64(button.rawValue), Int64(action.rawValue))
    }
    func buildMouseScroll(vertical: Int8, horizontal: Int8) -> Data {
        RustProtocol.encode(.mouseScroll, Int64(vertical), Int64(horizontal))
    }
    func buildDragStart() -> Data { RustProtocol.encode(.mouseDragStart) }
    func buildDragEnd() -> Data { RustProtocol.encode(.mouseDragEnd) }
    func buildKeyboardType(text: String, modifiers: [KeyModifier]) -> Data {
        RustProtocol.encode(.keyboardType, self.modifiers(modifiers), data: Data(text.utf8))
    }
    func buildKeyboardKey(keycode: UInt8, modifiers: [KeyModifier], action: KeyAction) -> Data {
        RustProtocol.encode(.keyboardKey, self.modifiers(modifiers), Int64(keycode), Int64(action.rawValue))
    }
    func buildKeyboardCombo(modifiers: [KeyModifier], keycodes: [UInt8]) -> Data {
        RustProtocol.encode(.keyboardCombo, self.modifiers(modifiers), data: Data(keycodes))
    }
    func buildMediaKey(key: MediaKey, action: MediaKeyAction = .tap) -> Data {
        RustProtocol.encode(.mediaKey, Int64(key.rawValue), Int64(action.rawValue))
    }
    func buildFidoLogInfo() -> Data { RustProtocol.encode(.fidoLogInfo) }
    func buildFidoLogGet(index: UInt16) -> Data { RustProtocol.encode(.fidoLogGet, Int64(index)) }
    func buildTimeSync(unixSeconds: UInt32, millis: UInt16) -> Data {
        RustProtocol.encode(.timeSync, Int64(unixSeconds), Int64(min(millis, 999)))
    }
    func buildTimeAnchorGet(index: UInt8) -> Data { RustProtocol.encode(.timeAnchorGet, Int64(index)) }
    func buildUVSet(enabled: Bool) -> Data { RustProtocol.encode(.uvSet, enabled ? 1 : 0) }
    func buildUVResult(id: UInt8, approved: Bool) -> Data {
        RustProtocol.encode(.uvResult, Int64(id), approved ? 1 : 0)
    }
    func buildCtapFrag(offset: Int, total: Int, chunk: Data) -> Data {
        RustProtocol.encode(.ctapFrag, Int64(offset), Int64(total), data: chunk)
    }

    // Sign-in log, new format. Slots are 0...15, halves 0...1, site entries
    // 0...7; a value outside them is turned away here, never sent.
    func buildLogFormat() -> Data { RustProtocol.encode(.logFormat, 2) }
    func buildLogStatsGet() -> Data { RustProtocol.encode(.logStatsGet) }
    func buildLogUpdatedGet(since: UInt32, fromSeq: UInt32) -> Data {
        RustProtocol.encode(.logUpdatedGet, Int64(since), Int64(fromSeq))
    }
    func buildLogBurstGet(index: UInt8, part: UInt8) -> Data? {
        guard index <= 15, part <= 1 else { return nil }
        return RustProtocol.encode(.logBurstGet, Int64(index), Int64(part))
    }
    func buildLogSitesGet(index: UInt8, entry: UInt8) -> Data? {
        guard index <= 15, entry <= 7 else { return nil }
        return RustProtocol.encode(.logSitesGet, Int64(index), Int64(entry))
    }

    // Secure element. The replies are parsed by HIDHopSecureElement (VaultKit).
    func buildSecureElementInfo() -> Data { RustProtocol.encode(.seInfo) }
    /// Nil unless the slot is 0...15 and the challenge exactly 32 bytes. The
    /// slot can come from a dongle's own report, so a value the element does
    /// not have is turned away here instead of being trusted or sent.
    func buildSecureElementChallenge(slot: UInt8, challenge: Data) -> Data? {
        guard slot <= 15, challenge.count == 32 else { return nil }
        return RustProtocol.encode(.seChallenge, Int64(slot), data: challenge)
    }
    func buildSecureElementPublicKey(slot: UInt8) -> Data? {
        guard slot <= 15 else { return nil }
        return RustProtocol.encode(.sePubkey, Int64(slot))
    }

    // Status light. The reply is parsed by HIDHopStatusLight (VaultKit).
    func buildStatusLightGet() -> Data { RustProtocol.encode(.lightGet) }
    /// Nil unless both values are ones the firmware defines (mode 0...3,
    /// motion 0...1), so an undefined setting is never sent.
    func buildStatusLightSet(mode: UInt8, motion: UInt8) -> Data? {
        guard mode <= 3, motion <= 1 else { return nil }
        return RustProtocol.encode(.lightSet, Int64(mode), Int64(motion))
    }

    func buildPing() -> Data {
        let timestamp = UInt32(truncatingIfNeeded: UInt64(Date().timeIntervalSince1970 * 1000))
        return RustProtocol.encode(.ping, Int64(timestamp), Int64(UInt32.random(in: 0...UInt32.max)))
    }
    func buildGetInfo() -> Data { RustProtocol.encode(.getInfo) }
    func buildSetName(name: String) -> Data { RustProtocol.encode(.setName, data: Data(name.utf8)) }
    func buildGetName() -> Data { RustProtocol.encode(.getName) }
    func buildSetPin(pin: String) -> Data { RustProtocol.encode(.setPin, data: Data(pin.utf8)) }
    func buildClearPin() -> Data { RustProtocol.encode(.setPin) }
    func buildVerifyPin(pin: String) -> Data { RustProtocol.encode(.verifyPin, data: Data(pin.utf8)) }
    func buildSetLed(index: UInt8, state: UInt8) -> Data {
        RustProtocol.encode(.gpioSetLed, Int64(index), Int64(state))
    }
    func buildSetRelay(index: UInt8, state: UInt8) -> Data {
        RustProtocol.encode(.gpioSetRelay, Int64(index), Int64(state))
    }
    func buildGetGpioState() -> Data { RustProtocol.encode(.gpioGetAll) }
    func buildGetLedState() -> Data { RustProtocol.encode(.gpioGetLed) }
    func buildGetRelayState() -> Data { RustProtocol.encode(.gpioGetRelay) }
    func buildReadDigitalInputs() -> Data { RustProtocol.encode(.gpioReadDin) }
    func buildReadAnalogInputs() -> Data { RustProtocol.encode(.gpioReadAin) }

    func parseResponse(_ data: Data) -> String? {
        guard let response = RustProtocol.decode(data) else { return nil }
        return describe(response)
    }

    func describe(_ response: RustResponse) -> String {
        let v = response.values
        switch response.command {
        case CommandType.status.rawValue:
            let statusCode = StatusCode(rawValue: UInt8(v[0])) ?? .unknownCmd
            return "\(commandName(for: UInt8(v[1]))): \(statusCode.description)"
        case CommandType.pong.rawValue:
            return "Pong received"
        case CommandType.infoResponse.rawValue:
            return "Version \(v[0]).\(v[1]), USB: \(v[2] != 0), Session: \(v[3] != 0), Uptime: \(v[4])s"
        case CommandType.pinResult.rawValue:
            return v[0] != 0 ? "PIN verified successfully" : "PIN incorrect, \(v[1]) attempts remaining"
        case CommandType.nameResponse.rawValue:
            return "Device name: \(String(data: response.text, encoding: .utf8) ?? "?")"
        case CommandType.gpioState.rawValue:
            return "GPIO: LEDs=0x\(String(format: "%02X", v[0])), Relays=0x\(String(format: "%02X", v[1])), DIN=0x\(String(format: "%02X", v[2])), AIN0=\(v[3]), AIN1=\(v[4])"
        default:
            return "Unknown response: 0x\(String(format: "%02X", response.command))"
        }
    }

    func parseGpioState(_ data: Data) -> GPIOState? {
        guard let response = RustProtocol.decode(data) else { return nil }
        return gpioState(response)
    }

    func gpioState(_ response: RustResponse) -> GPIOState? {
        guard response.command == CommandType.gpioState.rawValue else { return nil }
        let v = response.values
        return GPIOState(ledState: UInt8(v[0]), relayState: UInt8(v[1]), dinState: UInt8(v[2]),
                         ain0Value: UInt16(v[3]), ain1Value: UInt16(v[4]))
    }

    private func commandName(for cmd: UInt8) -> String {
        switch cmd {
        case CommandType.mouseMove.rawValue: return "Mouse Move"
        case CommandType.mouseClick.rawValue: return "Mouse Click"
        case CommandType.mouseScroll.rawValue: return "Mouse Scroll"
        case CommandType.keyboardType.rawValue: return "Keyboard Type"
        case CommandType.keyboardKey.rawValue: return "Keyboard Key"
        case CommandType.mediaKey.rawValue: return "Media Key"
        case CommandType.setName.rawValue: return "Set Name"
        case CommandType.setPin.rawValue: return "Set PIN"
        case CommandType.verifyPin.rawValue: return "Verify PIN"
        case CommandType.ping.rawValue: return "Ping"
        case CommandType.getInfo.rawValue: return "Get Info"
        case CommandType.gpioSetLed.rawValue: return "Set LED"
        case CommandType.gpioSetRelay.rawValue: return "Set Relay"
        case CommandType.gpioGetAll.rawValue: return "Get GPIO"
        default: return "Command 0x\(String(format: "%02X", cmd))"
        }
    }
}
