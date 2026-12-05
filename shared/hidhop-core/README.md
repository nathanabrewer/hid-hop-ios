# Shared HID-HOP mobile core prototype

Both apps execute the same Rust encoder and response decoder. Swift and Kotlin
retain their existing public command builders, UI, Bluetooth and platform storage.
No firmware modification is needed for the migrated commands.

## Layout and ownership

- `protocol`: allocation-free `no_std` Rust, with unsafe code forbidden. Produces
  an owned packet of at most 128 bytes; decodes a borrowed response after checking
  the complete frame and the known payload's exact size.
- `ffi`: two synchronous C operations, encode and decode, plus an ABI version.
  Neither retains, allocates for, or frees a caller's buffer. Native callers own
  input and output memory. Raw-pointer preconditions are documented in the header.
- `include/hidhop_core.h`: ABI 1, shared by Swift's Clang importer and Android JNI.
  Its small fixed layout is checked by the C compatibility test. There are no
  Rust strings, vectors, objects, callbacks, or allocator handles across the ABI.
- iOS `RustProtocol.swift`: converts native values and buffers. `HIDProtocol`
  delegates all existing builders and response parsing to Rust. `BLEManager`
  consumes only validated decoded responses before updating PIN or device state.
- Android `RustProtocol.kt` / `hidhop_jni.c`: converts JVM arrays and primitive
  values. `CommandBuilder` and `ResponseParser` delegate to Rust. R8 keeps the JNI
  class and method names. Rust is statically linked into `libhidhop_jni.so`.

The shared source currently lives in the iOS fork only to keep this experiment
reviewable. Android points to that exact source directory; it does not carry a
second copy. A dedicated core repository/package can be extracted later without
changing this separation. The original `protocol` and `ffi` crates remain free
of third-party Rust dependencies.

The workspace also contains the experimental `authenticator` and
`authenticator-ffi` crates for dongle-side FIDO2. They use RustCrypto and minicbor,
are linked separately by the firmware, and are not added to the mobile protocol
library. See [FIDO2 implementation and security limits](../../docs/fido2.md).

## Compatibility contract

The fixtures were cross-checked against iOS `b45dd1741f3b`, Android `fa055d0`, and
firmware `b2c32d624190` (`inc/protocol.h` and `src/protocol.c`). They cover mouse,
keyboard, combinations, consumer/media, ping, name/PIN, and GPIO messages used by
the current apps. Later firmware RC, mode, Unicode and mesh features are not newly
exposed by this prototype.

All multibyte fields remain little-endian. Legacy byte limits are retained:
64 text bytes, six combo keys, 20 name bytes, eight PIN bytes. Native PIN encoding
is also preserved (UTF-8 in Swift; ASCII in Kotlin; the UI expects numeric PINs).
The existing keyboard-type command is not general Unicode input. Byte truncation
can split UTF-8 and can truncate long credentials. A future vault must explicitly
reject unsupported text or implement an approved, tested multi-packet delivery
operation; it must not mistake this legacy encoder for lossless credential delivery.

Intentional fixes:

- Android accepts the firmware's ten-byte device-info frame (eight payload bytes).
  The old parser required eleven bytes and did not validate the header length.
- Both apps reject truncated, extra-length and inconsistent known responses.
  Empty iOS notifications no longer reach an unchecked first-byte access.
- The Android text builder no longer logs plaintext text or its encoded bytes.

Unknown, structurally valid response types remain unknown to the native UI.
This preserves room for versioned extension without guessing their field layout.

## Build prerequisites

Tested with Rust 1.93.1 via rustup, Xcode 26.3, Java 21, Android SDK 35, NDK
28.2.13676358, CMake 3.22.1 and the existing Gradle 8.9/Kotlin 2.0.21 configuration.
Install the desired targets into the same toolchain:

```sh
rustup target add --toolchain stable aarch64-apple-ios aarch64-apple-ios-sim \
  aarch64-linux-android x86_64-linux-android thumbv7em-none-eabihf
```

Scripts select rustc through rustup explicitly, so a separate Homebrew rustc
earlier on PATH cannot silently compile for the wrong target installation.
`RUSTUP` and `RUST_TOOLCHAIN` can select another installed toolchain. Cargo.lock
is checked in and builds use `--locked`. Intel simulator builds additionally need
`x86_64-apple-ios`. Android currently packages arm64-v8a and x86_64 only; support
for 32-bit Android ABIs is a documented prototype limitation.

From the iOS fork root:

```sh
bash scripts/test-rust-core.sh /path/to/android-prototype
xcodebuild -project BLEHIDBridge/BLEHIDBridge.xcodeproj -scheme BLEHIDBridge \
  -sdk iphonesimulator -configuration Debug -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath build/DerivedData ARCHS=arm64 CODE_SIGNING_ALLOWED=NO build
```

Xcode's first build phase builds Rust for its current platform/architecture and
links the static library. Device Release uses the same phase. Cargo needs access
to its installed toolchain, so Xcode's user-script sandbox is disabled for this
app target. The host compatibility runner also needs `clang`, `swiftc`, and, when
an Android checkout is supplied, `kotlinc` and Java 21. It tests the actual native
adapters over the C ABI/JNI rather than substituting a Kotlin or Swift encoder.

From the Android prototype root (set `sdk.dir` in ignored `local.properties`):

```sh
./gradlew :app:assembleDebug -PhidhopCoreDir=/absolute/path/to/ios-fork/shared/hidhop-core
```

The default relative core location assumes sibling `hid-hop-ios` and
`hid-hop-android` repositories. `HIDHOP_CORE_DIR` is an alternative to the Gradle
property. The Gradle task tracks shared source inputs and runs before native
configuration/build. Its Rust libraries and JNI ELF segments use 16KB page
alignment. This fork also repairs the existing `gradlew` argument reset so the
wrapper can actually launch Gradle; the saved source checkout is untouched.

## Next module seams

The protocol accepts transient bytes. It does not unlock a vault, identify a
website, choose a dongle, authenticate a session, queue writes, retry credentials,
or store secrets. Native apps still own those decisions and the transport.

For a future phone-only vault, put encrypted storage/record operations in a
separate Rust crate, backed by reviewed cryptographic libraries. Keep key access,
biometric prompts and sync in platform adapters. The vault should release a
credential only to an explicit delivery operation tied to a selected destination
and a fresh user approval. Pass borrowed bytes to the protocol and expire that
approval if the connection or mode changes. Do not place vault storage or keys in
the embedded protocol crate. Current native buffers are not guaranteed to be
zeroized; this prototype makes no new vault or secret-erasure claim.

The sibling firmware-updater can own its existing native Nordic DFU/SMP adapter.
Before it claims a connection, stop HID input and pending credential delivery;
after the update, rediscover and verify the selected dongle before reenabling
input. Update progress is not a HID message, and update packages must not be sent
through this encoder. Firmware compatibility/signature verification, recovery and
transport arbitration belong to that updater task. This protocol module stays
independent of BLE, USB and the bootloader choice.

Rust prevents many mistakes in this module; C/JNI, platform frameworks and
firmware remain trusted code. No memory isolation or receiving-computer safety
is implied by using Rust.
