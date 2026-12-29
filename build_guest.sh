#!/bin/bash
# Deterministic guest ELF and image_id build script.
# Requires:
#   - RISC Zero Rust toolchain r0.1.97.0 (RISC0_RUST_ROOT, default: $HOME/.risc0/toolchains/r0.1.97.0)
#   - Standard host Rust toolchain (cargo) for the pure-CPU packer/verifier
#   - Locked Cargo.lock files in guest/ and verifier/
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
R0_RUST="${RISC0_RUST_ROOT:-$HOME/.risc0/toolchains/r0.1.97.0}"
CARGO_FLAGS="${CARGO_BUILD_FLAGS:---locked}"
JOBS="${BUILD_JOBS:-4}"

if [ ! -x "$R0_RUST/bin/rustc" ]; then
    echo "ERROR: RISC Zero rustc not found at $R0_RUST/bin/rustc" >&2
    echo "Download r0.1.97.0: https://github.com/risc0/rust/releases/download/r0.1.97.0/rust-toolchain-x86_64-unknown-linux-gnu.tar.gz" >&2
    echo "Expected SHA-256: 100b597d605b706bec94e1d32bfaaf5851df8d75173f986d4b56a3e90916be53" >&2
    exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/guest" "$WORK/verifier"
cp "$ROOT/guest/Cargo.toml" "$ROOT/guest/Cargo.lock" "$WORK/guest/"
cp -R "$ROOT/guest/src" "$WORK/guest/src"
cp "$ROOT/verifier/Cargo.toml" "$ROOT/verifier/Cargo.lock" "$WORK/verifier/"
cp -R "$ROOT/verifier/src" "$WORK/verifier/src"

CARGO_HOME_EFF="${CARGO_HOME:-$HOME/.cargo}"

echo "Building pure-CPU verifier and ELF packer (disable-dev-mode)..."
(
    cd "$WORK/verifier"
    CARGO_TARGET_DIR="$WORK/target_verifier" \
    cargo build --release $CARGO_FLAGS --jobs "$JOBS"
)

echo "Building deterministic RV32IM guest ELF..."
(
    cd "$WORK/guest"
    CARGO_TARGET_DIR="$WORK/target_guest" \
    RUSTC="$R0_RUST/bin/rustc" \
    RUSTFLAGS="--remap-path-prefix=$WORK/guest=/src --remap-path-prefix=$CARGO_HOME_EFF=/cargo --remap-path-prefix=$R0_RUST=/rust -C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C link-arg=--fatal-warnings -C panic=abort -C overflow-checks=on --cfg getrandom_backend=\"custom\"" \
    PATH="$R0_RUST/bin:$PATH" \
    cargo build --release $CARGO_FLAGS --target riscv32im-risc0-zkvm-elf --jobs "$JOBS"
)

OUT_ELF="${1:-$ROOT/guest/guest.elf}"
OUT_ID="${2:-$ROOT/guest/image_id.txt}"
"$WORK/target_verifier/release/truncpoly_zkp_verify" pack \
    "$WORK/target_guest/riscv32im-risc0-zkvm-elf/release/truncpoly_sym_zkp_guest" \
    "$OUT_ELF" \
    "$OUT_ID"

echo "Built ELF SHA-256: $(sha256sum "$OUT_ELF" | awk '{print $1}')"
echo "Built image_id:    $(cat "$OUT_ID")"
