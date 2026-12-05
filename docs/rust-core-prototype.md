# Rust mobile-core fork

The existing iOS and Android apps now execute the shared Rust protocol encoder
and decoder. Native UI, Bluetooth, AutoFill and platform storage remain in place.
This is an executable compatibility prototype, not a new vault or firmware updater.

## Checkouts and baselines

| Item | Location / baseline |
|---|---|
| iOS fork | a Codex worktree on the development Mac (not published) |
| iOS branch | `codex/rust-mobile-core`, based on `b45dd1741f3b52b1e3030c126ed92aca668d947d` |
| Android isolated clone | `/private/tmp/hidhop-rust-core-android` |
| Android branch | `codex/rust-mobile-core`, based on `fa055d0` |
| Firmware reference | `feature/device-modes` at `b2c32d624190bfd589493b67ab8c582a4ce2dfed` (read only) |

Changes are local and uncommitted. Original Android and firmware checkouts remain
clean. The inherited iOS `APP_STORE_SUBMIT/` and `docs/ptz/` files were preserved.
The iOS worktree was successfully attached to this chat for recovery in Codex.

## Review and reproduce

Start with [the core architecture and build guide](../shared/hidhop-core/README.md).
The command/response compatibility fixtures are in `shared/hidhop-core/fixtures`.
The iOS bridge is `BLEHIDBridge/BLEHIDBridge/Services/RustProtocol.swift`.

All Android changes, including new JNI files and tests, are also saved in
[`integrations/android-rust-core.patch`](../integrations/android-rust-core.patch).
This makes the Android work recoverable if the temporary clone is removed.
To reconstruct it, use a fresh Android clone at `fa055d0`, then:

```sh
git apply /path/to/ios-fork/integrations/android-rust-core.patch
./gradlew :app:assembleDebug -PhidhopCoreDir=/path/to/ios-fork/shared/hidhop-core
```

The patch was checked against the clean saved Android baseline with
`git apply --check`. Do not apply it over unrelated local edits without reviewing
the patch first.

## Validation completed

- Rust protocol compatibility/bounds suite: six tests, including every command ID
  across integer extremes and every response ID across lengths up to 130 bytes.
- C ABI: layout, output capacity, null/empty input, overlapping input/output and
  unchanged output on failure.
- Swift and Kotlin/JNI: shared wire fixtures, malformed frames, and actual native
  public command builders. These execute the compiled Rust library on the host.
- Rust formatting and Clippy with warnings treated as errors.
- Protocol-only `no_std` check for `thumbv7em-none-eabihf` (nRF52840 Cortex-M).
- Complete iOS arm64 simulator Debug build.
- Complete unsigned iPhone arm64 Release build.
- Complete Android Debug APK, containing arm64-v8a and x86_64 JNI libraries.
- Android Release native build and R8 shrinking; JNI class/method names preserved.
- The new Android JNI library's ELF load segments have 16KB alignment.

The debug APK is at
`/private/tmp/hidhop-rust-core-android/app/build/outputs/apk/debug/app-debug.apk`.
The simulator app is under `build/DerivedData/Build/Products/Debug-iphonesimulator`;
the unsigned device app is under `build/DerivedDataDevice/Build/Products/Release-iphoneos`.
No app was installed and no physical dongle was flashed or exercised.

## Limits before broader integration

- Physical Bluetooth, AutoFill, reconnection and dongle compatibility still need
  device testing. Existing BLE/session security has not been redesigned or audited.
- The Android prototype currently packages two 64-bit ABIs; 32-bit Android devices
  need additional Rust targets and build configuration.
- The firmware reference has features newer than the current phone apps. This
  change migrates their existing commands without adding RC/mode/Unicode UI.
- Legacy text/name/PIN byte limits remain. A full vault needs lossless, explicit
  credential delivery and suitable memory handling; this prototype neither builds
  a vault nor guarantees secret zeroization.
- The sibling updater must exclusively own its transport during flashing. Its
  bootloader, package validation and recovery work is separate from this core.

The migration also fixes Android's device-info length mismatch, rejects invalid
response frames before state changes, and removes plaintext text logging from
the Android encoder.
