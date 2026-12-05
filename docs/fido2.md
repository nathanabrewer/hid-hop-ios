# HIDHOP FIDO2 development implementation

Status: experimental, not certified, not suitable for valuable credentials yet.

## What is implemented

- Eight 32-byte master-key slots. Generate on the dongle or import an exact key into an empty slot, erase a slot, and select the active slot from iOS **Tune → Security keys**.
- Separate credentials per relying party (website) and registration, generated from a slot root plus a fresh random nonce. Reloading the same root into the **same slot number** restores access to existing non-resident credentials when the website supplies their credential IDs.
- USB CTAPHID framing, INIT, PING, CBOR, CANCEL and keepalives. Rust implements `authenticatorGetInfo`, `authenticatorMakeCredential` and `authenticatorGetAssertion` using ES256. Signatures are verified in tests with Yubico's independent `python-fido2` client and OpenSSL-backed verifier.
- A fourth USB HID interface alongside existing keyboard, mouse and media interfaces. FIDO signing is USB-only: no BLE, mesh or JSONL command forwards CTAP or performs signing.
- Fresh physical presence for registration, login assertions, slot import/generation, erasure and selection. A touch before a pending operation is not accepted. USB and provisioning operations cannot both claim one touch. Standard USB credential preflight (`up=false`) is supported without touch, with the signed UP flag cleared; these responses cannot authorize a normal WebAuthn login or be changed to claim presence.

This is a non-resident **second-factor security-key** subset. It has no discoverable credentials, clientPIN, built-in user verification, U2F, NFC transport, attestation certificate, authenticatorReset command or FIDO conformance certification. Requests requiring `rk` or `uv` fail; the UV flag is never asserted. Signature counters are explicitly unsupported and remain zero. Only the selected slot can create or use credentials.

## The write-only key contract

The existing HID-HOP command path is not used for key material. It currently has debugging-era security weaknesses, including disabled BLE encryption requests and a placeholder challenge-response verifier.

The new GATT module has exactly two characteristics:

| UUID suffix (prefix `F8B3`, suffix `-6E8B-4B5A-9F3E-2C1D4A8E7F00`) | Purpose | Properties |
|---|---|---|
| `4100` | Provisioning service | — |
| `4101` | Key-slot commands | Authenticated **write with response only**, no read handler |
| `4102` | Slot metadata | Authenticated read only, fixed 8-byte response |

Both handlers enforce LE Secure Connections security level 4. The command handler rejects offsets, prepared writes, write-without-response, malformed lengths and packets longer than 20 bytes. There is no read-key, export-key, seed-backup, arbitrary-memory, or BLE-sign opcode. ATT acknowledgements contain no echoed application payload. Metadata is assembled explicitly from allowlisted public fields; the internal key record is never serialized to a transport. There are no settings export callbacks for the key record.

Provisioning is connection-bound and expires after 30 seconds. Disconnect, cancellation, timeout and failed persistence clear the staging buffer. An occupied slot cannot be silently overwritten; it must first be erased with its own fresh physical approval. Persistence completes before a successful commit acknowledgment. App cancellations or link errors can race a completed durable commit: refresh the authoritative slot state before retrying.

This is an **interface invariant in trusted firmware**, not proof against arbitrary memory corruption, malicious replacement firmware or physical key extraction. The board's native C and Rust share memory. There is no signed device attestation or application-layer pinned device identity; iOS relies on the genuine peripheral enforcing authenticated pairing. A future production design must address counterfeit/downgraded peripherals as well as secure boot and key storage.

## First pairing and iOS behavior

1. Plug the development dongle into a trusted computer and focus a blank text editor.
2. Connect HIDHOP normally and open **Tune → Security keys**. With no pending login or slot operation, hold the dongle button for two seconds and release it to open a 30-second pairing window. Tap **Connect / refresh slots** during that window.
3. When iOS asks for the BLE pairing code, press the physical dongle button again. The dongle types its freshly generated six-digit code into the USB computer. Enter that code on the phone. Codes are never written to a BLE response or an application log. Unsolicited pairing requests outside the physically armed window are rejected.
4. Choose an empty slot. **Generate on dongle** uses fresh local randomness and optionally adds iPhone randomness (the default) or 32 bytes you supply as 64 hexadecimal characters. **Import exact key** instead stores your supplied 32 bytes unchanged; use an externally generated random key and keep its original backup securely.
5. Tap **Generate key on dongle** or **Import exact key into slot**, then press the dongle button again. Import and contributed randomness use two acknowledged 16-byte chunks; dongle-only generation sends no chunks. Commit returns success/failure only. Generated roots never reach the app and cannot be exported or backed up; keep another way to sign in. Extra input does not let you reconstruct a generated root.
6. Register the dongle on a test website supporting non-resident security keys. Press the dongle button when the browser requests presence.

Existing unauthenticated/legacy bonds may need to be forgotten and paired again. Verify the actual board's button produces a GPIO press in application mode: a reset-only switch cannot satisfy presence. Test the configured Raytac P0.18 behavior on real hardware before relying on it. Boards without a physical application button need one wired and described in devicetree.

The app keeps imported key bytes or optional generation contributions only while an operation is pending, uses secure text fields, and clears its owned buffers when done, cancelled, disconnected or backgrounded. It writes no keys to UserDefaults, Keychain, iCloud, logs or files. Swift strings, copy-on-write values and CoreBluetooth/OS buffers prevent a promise that every transient memory copy is synchronously zeroized.

## On-dongle generation without a secure element

Only after physical approval and receipt of any declared contribution, the firmware obtains 32 fresh bytes from Zephyr's `sys_csrand_get`. The checked Raytac build selects the hardware CSPRNG backend. Failure stops the transaction; no supplied input is ever used as a fallback key. iPhone contributions use `SecRandomCopyBytes`, and a phone RNG failure aborts before beginning the transaction.

The internal Rust helper computes `HMAC-SHA256(deviceRandom, "HIDHOP/FIDO2/master/v1" || slotByte || contributionFlagByte || optional32Bytes)`. The flag is 0 or 1. The fixed domain separates this operation from credential derivation. An all-zero local sample or output is rejected as a sanity check, not an entropy health test. Supplied extra input may be predictable, including all zero; local secure randomness remains mandatory. Exact-key import bypasses this mixer entirely.

The generated result goes directly into private slot storage. The helper is an internal C/Rust interface, not a transport command. Its output never enters an ATT response, metadata, notification or log. Local random buffers, temporary key results and staging buffers are cleared when their ownership ends. RNG/mixing failure does not call persistence; storage failure leaves the live record unchanged and requires a new approved transaction to retry. The existing 260-byte flash-record and website-credential formats are unchanged.

## Storage and production security

No secure-element backend is implemented. The development backend stores the eight roots in **plaintext NVS flash and RAM**, guarded by two explicit firmware opt-ins. NVS erasure is logical deletion; older flash pages may retain material until reclamation. SWD access, unsigned firmware replacement and physical extraction are not addressed. Do not describe this as a hardware vault or YubiKey-equivalent security.

An SE050/other secure-element implementation needs a separate design: provisioning policy, hardware-held roots or credential keys, non-exportable derivation/signing, authenticated host-to-element sessions, capacity limits, secure boot/update authorization and recovery. Simply moving the existing flash bytes into an SE while deriving signing keys into MCU RAM would not provide end-to-end secure-element signing protection.

The new Rust crates use RustCrypto P-256/HMAC/SHA-256 and minicbor, with exact dependency versions in Cargo.lock. The credential-handle construction and integration are new, unaudited code, not an audited FIDO implementation.

## Wire formats, versions 1 and 2

All packets begin `[version, opcode, slot=0..7]`. Version 1 import/erase/select remain supported; generation requires version 2. Every chunk/commit/cancel must match the pending operation's version, connection and slot.

| Opcode | Length | Meaning |
|---|---:|---|
| `10` | 3 | Begin import into an empty slot |
| `13` | 4 | Version 2 only: begin generation into an empty slot; fourth byte is contribution flag 0/1 |
| `20` | 3 | Begin erase |
| `30` | 3 | Begin select-active |
| `11` | 20 | Import or declared contribution chunk: header, chunk index 0/1, 16 bytes |
| `12` | 3 | Commit the approved operation |
| `7f` | 3 | Cancel this connection's operation |

Opcodes are hexadecimal. Begin requires secure transport; a later physical press changes the state from awaiting touch to approved. Both chunks are required exactly once for import or a declared contribution. Generation with flag 0 rejects chunks and proceeds directly to commit after approval. Invalid flags and version changes fail. Any unknown operation fails and has no output payload.

Metadata is `[2, 8, occupiedBitmap, activeSlotOr255, backend=1, state, pendingSlotOr255, storageError]`, still exactly eight bytes. State values: 0 idle, 1 awaiting touch, 2 approved, 3 committed, 4 failed/busy. Backend 1 means development software flash. Updated iOS accepts version 1 metadata from older firmware but disables generation there; unknown versions/backends or malformed metadata fail closed. Earlier iOS builds that understand only version 1 metadata must be updated with the dongle firmware.

Credential IDs are 50 bytes: version 1, slot index, 32-byte random nonce, and a 16-byte truncated HMAC-SHA256 tag binding the preceding bytes and RP-ID hash to the root. P-256 keys use a separate domain-separated HMAC derivation, RP-ID hash, nonce and rejection-sampling counter. Domains and layouts are versioned in `authenticator/src/lib.rs`. Changing them breaks existing credentials unless migration is explicitly implemented.

## Building and checking

Shared core and existing iOS protocol regressions:

```sh
bash scripts/test-rust-core.sh
swiftc BLEHIDBridge/BLEHIDBridge/Services/KeySlotProtocol.swift \
  shared/hidhop-core/tests/KeySlotProtocolTests.swift -o build/key-slot-tests
build/key-slot-tests
```

The firmware checkout contains `docs/fido2.md` with the matching build configuration and hardware checklist. Point its `HIDHOP_CORE_DIR` at this checkout's `shared/hidhop-core`; do not accidentally build a stale core from another checkout. FIDO2 is disabled in the ordinary firmware configuration.

Independent host interoperability (no physical USB/BLE coverage):

```sh
python3 -m venv build/fido-e2e-venv
build/fido-e2e-venv/bin/pip install 'fido2==2.1.1'
RUSTC="$(rustup which --toolchain stable rustc)" rustup run stable cargo rustc \
  --locked --release --manifest-path shared/hidhop-core/Cargo.toml \
  -p hidhop-authenticator-ffi -- --crate-type cdylib
# Pass the actual emitted .dylib (macOS) or .so (Linux) from target/release/deps:
build/fido-e2e-venv/bin/python shared/hidhop-core/tests/fido2_interop.py PATH_TO_LIBRARY
```

Reference: [published CTAP 2.1 specification](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html).
