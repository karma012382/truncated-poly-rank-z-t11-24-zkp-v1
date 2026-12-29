# Zero-Knowledge Succinct Proof Bundle for Symmetric Integer Truncated Polynomial Multiplication (`n = 11..24`)

This self-contained, pre-peer-review release bundle contains 14 RISC Zero 3.2.0 Succinct proof receipts attesting to symmetric integer bilinear algorithms for length-$n$ truncated polynomial multiplication over $\mathbb{Z}$ for $n = 11, \dots, 24$, together with the deterministic RV32IM guest source, reproducible build recipe, and standalone pure-CPU verifier (`disable-dev-mode`).

No bilinear formulas, witness coefficients, salts, or construction methods are included anywhere in this package. Each receipt reveals only the 40-byte public journal `(n, r, h)` where `h` is the SHA-256 commitment to the salted JSON witness file. RISC Zero targets perfect zero-knowledge via STARK blinding and recursion; a formal mathematical proof of perfect zero-knowledge for the full RISC Zero proving system has not been published.

**Priority record:** The 14 witness SHA-256 commitments below match the timestamped priority deposit at DOI `10.5281/zenodo.25767884` (`SHA256SUMS_T11_24.txt`, SHA-256 `e13f4f4c1d30e33f4a88ed7238764c0cb8fbd7bdd19f4b726e319ad876df0bbb`), dated `2026-12-29 UTC (2026-12-30 KST)`.

## 1. Committed Tables and Receipts (`n = 11..24`)

| Table | $n$ | $r$ | Witness SHA-256 Commitment (`h`) | Receipt File |
|---|---:|---:|---|---|
| `T11_r34` | 11 | 34 | `cea37d3edb4cc4ecca7896e97096354ff1eb2a3bcf8784e993f06eaa7a209e9b` | `receipts/T11_r34.receipt.bin` |
| `T12_r38` | 12 | 38 | `245e02d70b091f4fa4aa1392ba606b1046d250e09e5ddadb26ef27181b62475a` | `receipts/T12_r38.receipt.bin` |
| `T13_r42` | 13 | 42 | `3b0c436405001ba21415adfabbd22992142eccd5ffad8d369d4400c30dbc6fd4` | `receipts/T13_r42.receipt.bin` |
| `T14_r47` | 14 | 47 | `59cb56653a707d5de399c627c58451633ef34db1455529a6b2530928491c8beb` | `receipts/T14_r47.receipt.bin` |
| `T15_r51` | 15 | 51 | `65691e4b89659323520891b74eae22c87a991c951fc2d29f6bda885893dc1173` | `receipts/T15_r51.receipt.bin` |
| `T16_r56` | 16 | 56 | `b286a16f459d60eff1eab2bd442f69448047714e061e6eb82313302a1b86a3a9` | `receipts/T16_r56.receipt.bin` |
| `T17_r61` | 17 | 61 | `eb7402080a882a12dc8b173025d91a5e92fe50565b4cf1db5676a6588d2ac664` | `receipts/T17_r61.receipt.bin` |
| `T18_r65` | 18 | 65 | `900f1dea26afc557bb77815a16333930fa745852290d165ccf98bb34425d77ba` | `receipts/T18_r65.receipt.bin` |
| `T19_r69` | 19 | 69 | `ae715c290a9ec31298019a85d258338e626ed946ab4e9daad9c90c559455e13b` | `receipts/T19_r69.receipt.bin` |
| `T20_r74` | 20 | 74 | `57ca066352e76a1c4360d13afc362daa03121e3cb1ff0b819bcac2af747cf5e9` | `receipts/T20_r74.receipt.bin` |
| `T21_r79` | 21 | 79 | `afdad69c0f43b639329e661cb4b7fe3009a50b6384fb1adefed11c57f865194a` | `receipts/T21_r79.receipt.bin` |
| `T22_r83` | 22 | 83 | `e7b43e941b1409a4196ea6e24d8713272df8621851849263a5107c1bbc876192` | `receipts/T22_r83.receipt.bin` |
| `T23_r89` | 23 | 89 | `acb8d2594e54785d1a67c43b6817ab745ae8dcd0fc9f3b2ef7a92c7e1bdf1cb8` | `receipts/T23_r89.receipt.bin` |
| `T24_r94` | 24 | 94 | `46576c8f606f75ff1582005bb0bbc902e889a04d6d923a3addbbb995146aef92` | `receipts/T24_r94.receipt.bin` |

Exact receipt SHA-256 digests and byte sizes are recorded in `receipts/MANIFEST.json` and `SHA256SUMS.txt`.

## 2. Proven Statement

For every committed entry `(n, r, h)` in `receipts/MANIFEST.json`, the RISC Zero guest (`image_id = 1ebf705229c1c6e197644ef4fb3d12a83162b4f58063499dad0838b3c74c6119`) proves that there exists a private byte stream `raw` such that:

1. **Commitment binding:** `SHA-256(raw) == h` (computed inside the zkVM via `risc0_zkvm::sha::Impl::hash_bytes`).
2. **Strict integer JSON schema:** `raw` parses under a strict JSON subset with no duplicate keys, no unknown keys, no floating-point tokens, no trailing bytes, `dimension == n`, `rank == r`, `terms.len() == r`, and every row `[U_s, V_s, W_s]` consists of three length-$n$ integer vectors.
3. **Explicit symmetry:** `U_s == V_s` holds identically for every term $s \in \{0, \dots, r-1\}$ (and `"symmetric": true` if present).
4. **Exact integer tensor identity (overflow-free over $\mathbb{Z}$):** For all $0 \le i, j, k < n$,
   $$\sum_{s=0}^{r-1} U_{s,i}\, V_{s,j}\, W_{s,k} = \begin{cases} 1 & \text{if } i + j = k, \\ 0 & \text{otherwise;} \end{cases}$$
   the guest checks $i \le j$; the $i > j$ half follows from $U = V$.
   Verification uses triangle-inequality certified exact integer paths (`i32` for $B < 2^{31}$, `i64` for $B < 2^{63}$), an exact signed 256-bit (`I256`) path covering up to 199-bit sums for `i64`-bounded coordinates, and a general overflow-checked `I256` fallback for arbitrary `i128` inputs, compiled with `-C overflow-checks=on`.
5. **Minimal public journal:** Only the 40 bytes `u32_le(n) || u32_le(r) || h` are committed via `env::commit_slice`.

## 3. Independent Pure-CPU Verification

The verifier crate (`verifier/`) pins `EXPECTED_IMAGE_ID = 1ebf705229c1c6e197644ef4fb3d12a83162b4f58063499dad0838b3c74c6119` in source so any receipt targeting a different `image_id` is rejected. Its Cargo dependencies (`verifier/Cargo.toml`) are `risc0-zkvm = "=3.2.0"` (`default-features = false, features = ["std", "disable-dev-mode"]`), `risc0-binfmt = "=3.0.6"` and `risc0-zkos-v1compat = "=2.2.3"` (used by the `pack` subcommand), `bincode = "1.3"`, `hex = "0.4"`, and `anyhow = "1"`. It links no GPU or CUDA libraries, rejects `RISC0_DEV_MODE` at compile time and runtime, and requires Rust/Cargo `>= 1.85` (verified locally with `cargo 1.99.1`).

```bash
# 1. Verify file integrity
sha256sum -c SHA256SUMS.txt

# 2. Build the standalone pure-CPU verifier and verify all 14 Succinct receipts + built-in tamper rejections
python3 -I -B -X utf8 verify_bundle.py

# 3. Confirm forced-failure behavior (must exit with code 1)
python3 -I -B -X utf8 verify_bundle.py --force-fail
```

Individual receipt verification CLI:

```bash
cd verifier && cargo build --release --locked
./target/release/truncpoly_zkp_verify verify \
  "$(cat ../guest/image_id.txt)" 11 34 \
  cea37d3edb4cc4ecca7896e97096354ff1eb2a3bcf8784e993f06eaa7a209e9b \
  ../receipts/T11_r34.receipt.bin
```

## 4. Reproducible Guest ELF and `image_id` Build

Option A (`build_guest.sh`, toolchain `r0.1.97.0`) reproduces `guest.elf` and `image_id` bit-for-bit; this has been checked independently. Option B (`Dockerfile`) is provided but has not been run.

Expected outputs: `guest/guest.elf` (SHA-256 `05b74b7007089aaa6bbb75c10ce8bf2a6b815a49a43a000885a4ed6930adbf39`) and `guest/image_id.txt` (`1ebf705229c1c6e197644ef4fb3d12a83162b4f58063499dad0838b3c74c6119`). Independent reproducibility was checked from two separate working directories with host `cargo 1.99.1` (host `cargo >= 1.85` required).

- **Option A — Pinned Toolchain (`build_guest.sh`):**
  Download the official RISC Zero Rust toolchain release `r0.1.97.0` (`rust-toolchain-x86_64-unknown-linux-gnu.tar.gz`, SHA-256 `100b597d605b706bec94e1d32bfaaf5851df8d75173f986d4b56a3e90916be53`), unpack to `$RISC0_RUST_ROOT`, and run:
  ```bash
  RISC0_RUST_ROOT=/path/to/rust-r0 ./build_guest.sh /tmp/repro_guest.elf /tmp/repro_image_id.txt
  cmp /tmp/repro_guest.elf guest/guest.elf
  diff -u /tmp/repro_image_id.txt guest/image_id.txt
  ```
  `build_guest.sh` remaps all build, Cargo, and toolchain paths via `--remap-path-prefix` and uses locked `Cargo.lock` files so builds from distinct working directories produce bit-for-bit identical ELFs.

- **Option B — Container Recipe (`Dockerfile`, provided but not executed locally):**
  ```bash
  docker build --output type=local,dest=./repro_out .
  cmp repro_out/guest.elf guest/guest.elf
  diff -u repro_out/image_id.txt guest/image_id.txt
  ```

## 5. License and Attribution

Released under the MIT License (`LICENSE`).

Large language models (Claude Opus, Gemini, and GPT/Codex) were used in proof search, exact-integer verification, software implementation, and drafting. KΛRMA Research directed the research, set the verification standards, reviewed all results, and takes full responsibility for the content.
