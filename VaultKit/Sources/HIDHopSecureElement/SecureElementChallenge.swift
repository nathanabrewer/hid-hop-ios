import CryptoKit
import Foundation

/// The challenge the app sends to the element, and the check of what comes
/// back. The element never signs bytes chosen freely by the caller: the
/// dongle hashes a fixed prefix, the element's serial, the slot and the
/// challenge, and the element signs that digest. The app rebuilds the same
/// digest from what it sent and what it was told, so a signature made over
/// anything else does not verify.
public enum SecureElementChallenge {
    /// 23 ASCII bytes, no terminator.
    public static let prefix = "HID-HOP SE challenge v1"
    public static let challengeLength = 32

    /// The exact 65 bytes that are hashed:
    /// `prefix || serial[9] || slot[1] || challenge[32]`.
    /// Nil when the serial or challenge is not the documented length, so a
    /// mis-sized input can never produce a digest that looks valid.
    public static func message(serial: Data, slot: UInt8, challenge: Data) -> Data? {
        guard serial.count == SecureElementInfo.serialLength, challenge.count == challengeLength else { return nil }
        var message = Data(prefix.utf8)
        message.append(serial)
        message.append(slot)
        message.append(challenge)
        return message
    }

    public static func digest(serial: Data, slot: UInt8, challenge: Data) -> SHA256Digest? {
        message(serial: serial, slot: slot, challenge: challenge).map { SHA256.hash(data: $0) }
    }

    /// True only if `signature` (raw `r || s`, 64 bytes) is a valid P-256
    /// signature over the challenge digest by `publicKey` (raw `X || Y`,
    /// 64 bytes). The digest is handed to CryptoKit as a digest: the element
    /// signs the 32 digest bytes directly, so hashing them again here would
    /// reject every genuine signature.
    public static func verify(signature: Data, publicKey: Data, serial: Data, slot: UInt8, challenge: Data) -> Bool {
        guard signature.count == SecureElementChallengeResponse.signatureLength,
              publicKey.count == SecureElementPublicKeyResponse.publicKeyLength,
              let digest = digest(serial: serial, slot: slot, challenge: challenge),
              let key = try? P256.Signing.PublicKey(rawRepresentation: publicKey),
              let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
        return key.isValidSignature(parsed, for: digest)
    }

    /// What a challenge came to, in the terms the screen shows.
    public enum Outcome: Equatable, Sendable {
        case verified
        case notVerified
        /// The dongle answered with a status other than OK.
        case refused(SecureElementStatus)
        /// OK, but for a different slot than the one asked: not an answer to
        /// this challenge.
        case wrongSlot
    }

    /// Judge a challenge reply. `publicKey` is needed only for an OK reply.
    public static func outcome(of response: SecureElementChallengeResponse, publicKey: Data?, serial: Data,
                               slot: UInt8, challenge: Data) -> Outcome {
        guard response.status == .ok else { return .refused(response.status) }
        guard response.slot == slot else { return .wrongSlot }
        guard let signature = response.signature, let publicKey,
              verify(signature: signature, publicKey: publicKey, serial: serial, slot: slot, challenge: challenge)
        else { return .notVerified }
        return .verified
    }
}
