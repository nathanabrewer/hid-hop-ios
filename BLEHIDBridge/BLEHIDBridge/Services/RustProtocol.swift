import Foundation

struct RustResponse {
    let command: UInt8
    let values: [UInt32]
    let text: Data
}

/// Swift owns all buffers. The synchronous Rust ABI never retains their pointers.
enum RustProtocol {
    static func encode(_ command: CommandType, _ a: Int64 = 0, _ b: Int64 = 0,
                       _ c: Int64 = 0, data: Data = Data()) -> Data {
        var output = [UInt8](repeating: 0, count: Int(HH_MAX_PACKET))
        let written = data.withUnsafeBytes { input in
            output.withUnsafeMutableBufferPointer { buffer in
                hh_encode(command.rawValue, a, b, c,
                          input.bindMemory(to: UInt8.self).baseAddress, input.count,
                          buffer.baseAddress, buffer.count)
            }
        }
        // All public HIDProtocol builders use bounded native types. A failure is
        // an integration/programmer error, never a packet to send to a device.
        precondition(written >= 0, "Invalid HID-HOP command (error \(written))")
        return Data(output.prefix(Int(written)))
    }

    static func decode(_ data: Data) -> RustResponse? {
        var output = HhResponse()
        let status = data.withUnsafeBytes { input in
            hh_decode(input.bindMemory(to: UInt8.self).baseAddress, input.count, &output)
        }
        guard status == 0 else { return nil }
        let values = output.values
        let count = Int(output.text_len)
        let text = withUnsafeBytes(of: output.text) { Data($0.prefix(count)) }
        return RustResponse(command: UInt8(output.command),
                            values: [values.0, values.1, values.2, values.3, values.4], text: text)
    }
}
