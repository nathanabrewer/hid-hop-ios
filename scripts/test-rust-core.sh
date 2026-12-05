#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CORE="$ROOT/shared/hidhop-core"
RUSTUP=${RUSTUP:-"$HOME/.cargo/bin/rustup"}
RUST_TOOLCHAIN=${RUST_TOOLCHAIN:-stable}
export RUSTC=$("$RUSTUP" which --toolchain "$RUST_TOOLCHAIN" rustc)
export RUSTDOC=$("$RUSTUP" which --toolchain "$RUST_TOOLCHAIN" rustdoc)
export CARGO_TARGET_DIR="$ROOT/build/rust-host-tests"
OUT="$ROOT/build/protocol-tests"
mkdir -p "$OUT"
"$RUSTUP" run "$RUST_TOOLCHAIN" cargo test --locked --manifest-path "$CORE/Cargo.toml"
"$RUSTUP" run "$RUST_TOOLCHAIN" cargo build --locked --manifest-path "$CORE/Cargo.toml" -p hidhop-ffi
clang -Wall -Wextra -Werror -I "$CORE/include" "$CORE/tests/ffi.c" \
  "$CARGO_TARGET_DIR/debug/libhidhop_core.a" -liconv -o "$OUT/ffi-test"
"$OUT/ffi-test"
swiftc -module-cache-path "$OUT/module-cache" -I "$CORE/include" -import-objc-header "$CORE/include/hidhop_core.h" \
  "$ROOT/BLEHIDBridge/BLEHIDBridge/Services/RustProtocol.swift" \
  "$ROOT/BLEHIDBridge/BLEHIDBridge/Services/HIDProtocol.swift" \
  "$CORE/tests/SwiftCompatibility.swift" "$CARGO_TARGET_DIR/debug/libhidhop_core.a" \
  -Xlinker -liconv -o "$OUT/swift-test"
"$OUT/swift-test" "$CORE/fixtures"
if [[ $# -gt 0 ]]; then
  ANDROID_CHECKOUT=$1
  JDK=$(/usr/libexec/java_home -v 21)
  clang -dynamiclib -Wall -Wextra -Werror -I "$JDK/include" -I "$JDK/include/darwin" \
    -I "$CORE/include" "$ANDROID_CHECKOUT/app/src/main/cpp/hidhop_jni.c" \
    "$CARGO_TARGET_DIR/debug/libhidhop_core.a" -liconv -o "$OUT/libhidhop_jni.dylib"
  kotlinc "$ANDROID_CHECKOUT"/app/src/main/java/org/dftz/hidhop/protocol/{Commands,CommandBuilder,ResponseParser,RustProtocol}.kt \
    "$ANDROID_CHECKOUT/tests/ProtocolCompatibility.kt" -jvm-target 11 -include-runtime -d "$OUT/kotlin-test.jar"
  "$JDK/bin/java" -Djava.library.path="$OUT" -jar "$OUT/kotlin-test.jar" "$CORE/fixtures"
fi
