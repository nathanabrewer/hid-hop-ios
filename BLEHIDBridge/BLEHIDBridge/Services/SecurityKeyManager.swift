import Combine
import CoreBluetooth
import Foundation
import Security

/// All methods run on the main queue. BLEManager forwards only this service's
/// callbacks here. Secret bytes never enter its legacy command/logging path.
final class SecurityKeyManager: ObservableObject {
    static let service = CBUUID(string: "F8B34100-6E8B-4B5A-9F3E-2C1D4A8E7F00")
    static let command = CBUUID(string: "F8B34101-6E8B-4B5A-9F3E-2C1D4A8E7F00")
    static let info = CBUUID(string: "F8B34102-6E8B-4B5A-9F3E-2C1D4A8E7F00")
    @Published private(set) var available = false
    @Published private(set) var metadata: KeySlotProtocol.Metadata?
    @Published private(set) var busy = false
    @Published private(set) var message: String?
    private var peripheral: CBPeripheral?
    private var command: CBCharacteristic?
    private var info: CBCharacteristic?
    // Exact imported key OR optional generation contribution. Never a generated key.
    private var inputMaterial: [UInt8] = []
    private var slot = 0
    private var operation: KeySlotProtocol.Operation = .load
    private enum Stage { case idle, begin, touch, chunk0, chunk1, commit }
    private var stage: Stage = .idle
    private var timer: Timer?
    private var deadline = Date.distantPast
    private var reading = false
    private var transaction: UUID?
    private var acknowledgements: [(UUID?, Stage)] = []

    func attach(_ peripheral: CBPeripheral, characteristics: [CBCharacteristic]) {
        reset()
        self.peripheral = peripheral
        command = characteristics.first {
            $0.uuid == Self.command && $0.properties.contains(.write)
                && !$0.properties.contains(.read)
        }
        info = characteristics.first { $0.uuid == Self.info && $0.properties.contains(.read) }
        available = command != nil && info != nil
    }
    func reset() {
        clearSecret()
        timer?.invalidate()
        timer = nil
        stage = .idle
        peripheral = nil
        command = nil
        info = nil
        available = false
        metadata = nil
        busy = false
        reading = false
        message = nil
        transaction = nil
        acknowledgements.removeAll()
    }
    private func clearSecret() {
        _ = inputMaterial.withUnsafeMutableBytes { bytes in
            bytes.initializeMemory(as: UInt8.self, repeating: 0)
        }
        inputMaterial.removeAll(keepingCapacity: false)
    }
    func refresh() {
        guard !reading, let peripheral, let info else { return }
        reading = true
        peripheral.readValue(for: info)  // iOS starts authenticated pairing if needed.
    }
    /// `lightDark`: the key's status light is set to dark, so it shows
    /// nothing while it waits.
    func start(
        _ operation: KeySlotProtocol.Operation, slot: Int, masterKey: String = "",
        additionalInput: KeySlotProtocol.AdditionalInput = .none, lightDark: Bool = false
    ) {
        guard !busy, available, let metadata, !metadata.storageError, (0..<8).contains(slot) else {
            return
        }
        clearSecret()
        if operation == .load {
            guard !metadata.contains(slot), let bytes = KeySlotProtocol.decodeMasterKey(masterKey)
            else {
                message =
                    "Use 64 hexadecimal characters for a nonzero 256-bit master key in an empty slot."
                return
            }
            inputMaterial = bytes
        } else if operation == .generate {
            guard metadata.supportsGeneration else {
                message = "Update the dongle firmware to generate keys on the dongle."
                return
            }
            guard !metadata.contains(slot),
                let bytes = KeySlotProtocol.contribution(
                    additionalInput, randomBytes: Self.randomContribution)
            else {
                message =
                    "Could not prepare extra input. Use 64 hexadecimal characters for custom input, or try iPhone randomness again."
                return
            }
            inputMaterial = bytes
        } else if !metadata.contains(slot) {
            return
        }
        guard
            let begin = KeySlotProtocol.begin(
                operation, slot: slot,
                withContribution: operation == .generate && !inputMaterial.isEmpty)
        else {
            clearSecret()
            return
        }
        self.slot = slot
        self.operation = operation
        stage = .begin
        busy = true
        transaction = UUID()
        // Asks for nothing. The phone doesn't yet know whether the key holds
        // this operation or another request (a computer's could be waiting),
        // so a press is never suggested here: the key's own light says when
        // it wants one.
        message = Self.sentText(lightDark: lightDark)
        deadline = Date().addingTimeInterval(30)
        timer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in
            guard let self else { return }
            if Date() >= self.deadline {
                self.cancel(message: "Operation timed out. Refresh the slots before trying again.")
                return
            }
            if self.stage == .touch { self.refresh() }
        }
        write(begin)
    }
    /// What the screen says once an operation is sent; it never asks for a
    /// press, and promises no light when the light is set to dark.
    static func sentText(lightDark: Bool) -> String {
        lightDark ? "Sent to the key. Its light is set to dark, so it won't show whether it needs a press."
                  : "Sent to the key. It shows on its light if it needs a press."
    }
    private static func randomContribution() -> [UInt8]? {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = bytes.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
        }
        guard status == errSecSuccess else {
            _ = bytes.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
            return nil
        }
        return bytes
    }
    private func write(_ value: Data) {
        guard let peripheral, let command,
            peripheral.maximumWriteValueLength(for: .withResponse) >= value.count
        else {
            cancel(message: "The protected BLE connection is unavailable.")
            return
        }
        acknowledgements.append((transaction, stage))
        peripheral.writeValue(value, for: command, type: .withResponse)
    }
    func cancel(
        message: String =
            "Stopped waiting. Refresh slots to check whether the dongle already completed the operation."
    ) {
        if busy, let peripheral, let command {
            acknowledgements.append((nil, .idle))
            peripheral.writeValue(
                KeySlotProtocol.cancel(slot: slot, version: operation.wireVersion), for: command,
                type: .withResponse)
        }
        clearSecret()
        timer?.invalidate()
        timer = nil
        stage = .idle
        busy = false
        transaction = nil
        metadata = nil
        self.message = message
    }
    func didWrite(_ peripheral: CBPeripheral, error: Error?) {
        guard peripheral === self.peripheral, !acknowledgements.isEmpty else { return }
        let (identifier, sentStage) = acknowledgements.removeFirst()
        if identifier == nil {
            if !busy { refresh() }
            return
        }
        guard busy, let identifier, identifier == transaction else { return }
        guard error == nil else {
            cancel(
                message:
                    "The dongle rejected the operation. No retry was sent. Refresh its slots to check the result."
            )
            return
        }
        switch sentStage {
        case .begin:
            stage = .touch
            refresh()
        case .chunk0:
            stage = .chunk1
            if let data = KeySlotProtocol.chunk(
                slot: slot, index: 1, seed: inputMaterial,
                version: operation.wireVersion)
            {
                write(data)
            }
        case .chunk1:
            stage = .commit
            write(KeySlotProtocol.commit(slot: slot, version: operation.wireVersion))
        case .commit:
            let completed = operation
            clearSecret()
            timer?.invalidate()
            timer = nil
            stage = .idle
            busy = false
            switch completed {
            case .load: message = "Exact master key loaded. HIDHOP cannot read it back."
            case .generate:
                message =
                    "Master key generated on the dongle. It was not sent to this iPhone and cannot be exported."
            case .erase: message = "Slot erased."
            case .select: message = "Active slot changed."
            }
            refresh()
        default: break
        }
    }
    func didRead(_ peripheral: CBPeripheral, value: Data?, error: Error?) {
        guard peripheral === self.peripheral else { return }
        reading = false
        guard error == nil, let value, let parsed = KeySlotProtocol.metadata(value) else {
            metadata = nil
            cancel(message: "Could not read protected slot metadata. Pair securely, then refresh.")
            return
        }
        metadata = parsed
        if parsed.storageError {
            cancel(message: "Dongle key storage is unavailable.")
            return
        }
        guard busy, stage == .touch else { return }
        guard parsed.state != 0 && parsed.state != 4 else {
            cancel(message: "The operation expired or another connection is using the dongle.")
            return
        }
        if parsed.state == 2 && parsed.pendingSlot == UInt8(slot) {
            if !inputMaterial.isEmpty {
                stage = .chunk0
                if let data = KeySlotProtocol.chunk(
                    slot: slot, index: 0, seed: inputMaterial,
                    version: operation.wireVersion)
                {
                    write(data)
                }
            } else {
                stage = .commit
                write(KeySlotProtocol.commit(slot: slot, version: operation.wireVersion))
            }
        }
    }
}
