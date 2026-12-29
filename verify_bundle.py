#!/usr/bin/env python3
"""Standalone pure-CPU verifier for the T11..T24 Succinct ZKP bundle. FloatOps=0."""
import argparse
import ast
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def float_audit() -> None:
    tree = ast.parse(Path(__file__).read_text("utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            assert type(node.value) not in (float, complex)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("float", "complex")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            base = node.left
            while isinstance(base, ast.BinOp) and isinstance(base.op, ast.Div):
                base = base.left
            assert ast.unparse(base) in ("ROOT", "receipts_dir", "verifier_dir")


def find_or_build_verifier(explicit_bin: str) -> Path:
    if explicit_bin:
        p = Path(explicit_bin)
        assert p.is_file(), f"Verifier binary not found: {p}"
        return p
    verifier_dir = ROOT / "verifier"
    candidate = verifier_dir / "target" / "release" / "truncpoly_zkp_verify"
    if not candidate.is_file():
        subprocess.run(
            ["cargo", "build", "--release", "--locked"],
            cwd=verifier_dir,
            check=True,
        )
    assert candidate.is_file(), f"Expected verifier at {candidate}"
    return candidate


def main() -> int:
    assert __debug__
    float_audit()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", default="", help="Path to compiled truncpoly_zkp_verify binary")
    parser.add_argument("--force-fail", action="store_true", help="Inject deterministic tamper to verify exit code 1")
    args = parser.parse_args()

    # 1. Check SHA256SUMS.txt over all bundle files
    sums_path = ROOT / "SHA256SUMS.txt"
    if sums_path.is_file():
        for line in sums_path.read_text("ascii").splitlines():
            want_h, rel = line.split("  ", 1)
            got_h = sha256_file(ROOT / rel)
            assert got_h == want_h, f"SHA-256 mismatch: {rel}"

    # 2. Load public manifest and pinned image_id
    manifest = json.loads((ROOT / "receipts" / "MANIFEST.json").read_text("utf-8"))
    image_id = (ROOT / "guest" / "image_id.txt").read_text("ascii").strip()
    assert manifest["image_id"] == image_id
    assert sha256_file(ROOT / "guest" / "guest.elf") == manifest["elf_sha256"]
    assert len(manifest["receipts"]) == 14

    verifier = find_or_build_verifier(args.verifier)
    clean_env = {k: v for k, v in os.environ.items() if k != "RISC0_DEV_MODE"}
    clean_env["RAYON_NUM_THREADS"] = "4"

    receipts_dir = ROOT / "receipts"
    accepted = 0
    bad = 0
    for idx, entry in enumerate(manifest["receipts"]):
        rec_path = receipts_dir / entry["receipt_file"]
        assert rec_path.stat().st_size == entry["receipt_bytes"]
        assert sha256_file(rec_path) == entry["receipt_sha256"]
        n = entry["dimension"]
        r = entry["rank"]
        h = entry["input_sha256"]
        want_j = n.to_bytes(4, "little").hex() + r.to_bytes(4, "little").hex() + h
        assert entry["journal_hex"] == want_j

        cmd = [str(verifier), "verify", image_id, str(n), str(r), h, str(rec_path)]
        if args.force_fail and idx == 0:
            cmd.append("journal_hash_first")
        proc = subprocess.run(cmd, env=clean_env, capture_output=True, text=True, timeout=60)
        if proc.returncode == 0 and proc.stdout.strip().startswith("ACCEPT Succinct "):
            accepted += 1
        else:
            bad += 1

    # 3. Built-in negative controls on T11 (skipped when --force-fail already injected a failure)
    rejected = 0
    if not args.force_fail:
        t11 = manifest["receipts"][0]
        t12 = manifest["receipts"][1]
        rec_t11 = receipts_dir / t11["receipt_file"]
        # Cross-table commitment mismatch
        p_cross = subprocess.run(
            [str(verifier), "verify", image_id, str(t11["dimension"]), str(t11["rank"]), t12["input_sha256"], str(rec_t11)],
            env=clean_env, capture_output=True, text=True, timeout=60,
        )
        assert p_cross.returncode == 1 and p_cross.stdout.strip() == "REJECT receipt"
        rejected += 1
        # Hardcoded EXPECTED_IMAGE_ID CLI gate: different image_id argument must be rejected
        wrong_id = ("0" if image_id[0] != "0" else "1") + image_id[1:]
        p_wid = subprocess.run(
            [str(verifier), "verify", wrong_id, str(t11["dimension"]), str(t11["rank"]), t11["input_sha256"], str(rec_t11)],
            env=clean_env, capture_output=True, text=True, timeout=60,
        )
        assert p_wid.returncode == 1 and p_wid.stdout.strip() == "REJECT receipt"
        rejected += 1
        # 11 structural tamper modes
        for mode in (
            "image", "journal_n", "journal_r", "journal_hash_first", "journal_hash_last",
            "journal_truncate", "journal_append", "seal_first", "seal_middle", "seal_last", "claim_digest",
        ):
            p_t = subprocess.run(
                [str(verifier), "verify", image_id, str(t11["dimension"]), str(t11["rank"]), t11["input_sha256"], str(rec_t11), mode],
                env=clean_env, capture_output=True, text=True, timeout=60,
            )
            assert p_t.returncode == 1 and p_t.stdout.strip() == "REJECT receipt"
            rejected += 1
        # Dev-mode environment rejection
        dev_env = dict(clean_env, RISC0_DEV_MODE="1")
        p_dev = subprocess.run(
            [str(verifier), "verify", image_id, str(t11["dimension"]), str(t11["rank"]), t11["input_sha256"], str(rec_t11)],
            env=dev_env, capture_output=True, text=True, timeout=60,
        )
        assert p_dev.returncode == 1
        rejected += 1

    print(f"ACCEPT={accepted}/14 NEG_REJECT={rejected} FloatOps=0 BAD={bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
