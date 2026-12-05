#!/bin/bash
set -euo pipefail
CORE=$(cd "$(dirname "$0")/.." && pwd)
NDK=$1
OUT=$2
RUSTUP=${RUSTUP:-"$HOME/.cargo/bin/rustup"}
RUST_TOOLCHAIN=${RUST_TOOLCHAIN:-stable}
export RUSTC=$("$RUSTUP" which --toolchain "$RUST_TOOLCHAIN" rustc)
case "$(uname -s)" in
  Darwin) HOST=darwin-x86_64 ;;
  Linux) HOST=linux-x86_64 ;;
  *) echo "Run this build under macOS, Linux, or WSL." >&2; exit 1 ;;
esac
BIN="$NDK/toolchains/llvm/prebuilt/$HOST/bin"
export CARGO_TARGET_DIR="$OUT/target"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$BIN/aarch64-linux-android31-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$BIN/x86_64-linux-android31-clang"
export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384"
for pair in aarch64-linux-android:arm64-v8a x86_64-linux-android:x86_64; do
  TARGET=${pair%:*}
  ABI=${pair#*:}
  "$RUSTUP" run "$RUST_TOOLCHAIN" cargo build --locked --release --manifest-path "$CORE/Cargo.toml" -p hidhop-ffi --target "$TARGET"
  mkdir -p "$OUT/$ABI"
  cp "$CARGO_TARGET_DIR/$TARGET/release/libhidhop_core.a" "$OUT/$ABI/"
done
