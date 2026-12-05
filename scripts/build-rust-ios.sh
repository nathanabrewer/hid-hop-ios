#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CORE="$ROOT/shared/hidhop-core"
RUSTUP=${RUSTUP:-"$HOME/.cargo/bin/rustup"}
RUST_TOOLCHAIN=${RUST_TOOLCHAIN:-stable}
export RUSTC=$("$RUSTUP" which --toolchain "$RUST_TOOLCHAIN" rustc)
PROFILE=release
if [[ ${CONFIGURATION:-Release} == Debug ]]; then PROFILE=debug; fi
FLAGS=(--locked)
if [[ $PROFILE == release ]]; then FLAGS+=(--release); fi
PLATFORM=${PLATFORM_NAME:-iphonesimulator}
OUT=${BUILT_PRODUCTS_DIR:-"$ROOT/build/rust-ios/$PLATFORM"}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$ROOT/build/rust-target"}
LIBRARIES=()
for ARCH in ${ARCHS:-arm64}; do
  case "$PLATFORM:$ARCH" in
    iphoneos:arm64) TARGET=aarch64-apple-ios ;;
    iphonesimulator:arm64) TARGET=aarch64-apple-ios-sim ;;
    iphonesimulator:x86_64) TARGET=x86_64-apple-ios ;;
    *) echo "Unsupported Apple platform/architecture: $PLATFORM/$ARCH" >&2; exit 1 ;;
  esac
  "$RUSTUP" run "$RUST_TOOLCHAIN" cargo build --manifest-path "$CORE/Cargo.toml" -p hidhop-ffi --target "$TARGET" "${FLAGS[@]}"
  LIBRARIES+=("$CARGO_TARGET_DIR/$TARGET/$PROFILE/libhidhop_core.a")
done
mkdir -p "$OUT"
xcrun lipo -create "${LIBRARIES[@]}" -output "$OUT/libhidhop_core.a"
