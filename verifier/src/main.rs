use anyhow::{bail, ensure, Context, Result};
use risc0_binfmt::ProgramBinary;
use risc0_zkos_v1compat::V1COMPAT_ELF;
use risc0_zkvm::{Digest, InnerReceipt, Receipt, VerifierContext};
use std::{env, fs, time::Instant};

const EXPECTED_IMAGE_ID: &str = "1ebf705229c1c6e197644ef4fb3d12a83162b4f58063499dad0838b3c74c6119";

fn parse_digest(hex_str: &str) -> Result<Digest> {
    let bytes = hex::decode(hex_str.trim()).context("invalid hex digest")?;
    ensure!(bytes.len() == 32, "digest must be 32 bytes");
    let arr: [u8; 32] = bytes.as_slice().try_into().unwrap();
    Ok(Digest::from_bytes(arr))
}

fn expected_journal(n: u32, r: u32, h_hex: &str) -> Result<[u8; 40]> {
    let h = hex::decode(h_hex.trim()).context("invalid sha256 hex")?;
    ensure!(h.len() == 32, "sha256 must be 32 bytes");
    let mut j = [0u8; 40];
    j[0..4].copy_from_slice(&n.to_le_bytes());
    j[4..8].copy_from_slice(&r.to_le_bytes());
    j[8..40].copy_from_slice(&h);
    Ok(j)
}

fn verify_receipt(
    mut receipt: Receipt,
    mut image_id: Digest,
    expected_j: &[u8; 40],
    tamper: Option<&str>,
) -> Result<u128> {
    if let Some(mode) = tamper {
        match mode {
            "image" => {
                let mut b: [u8; 32] = image_id.as_bytes().try_into().unwrap();
                b[0] ^= 0x01;
                image_id = Digest::from_bytes(b);
            }
            "journal_n" => {
                receipt.journal.bytes[0] ^= 0x01;
            }
            "journal_r" => {
                receipt.journal.bytes[4] ^= 0x01;
            }
            "journal_hash_first" => {
                receipt.journal.bytes[8] ^= 0x01;
            }
            "journal_hash_last" => {
                receipt.journal.bytes[39] ^= 0x80;
            }
            "journal_truncate" => {
                receipt.journal.bytes.pop();
            }
            "journal_append" => {
                receipt.journal.bytes.push(0x00);
            }
            "seal_first" => {
                if let InnerReceipt::Succinct(ref mut sr) = receipt.inner {
                    sr.seal[0] ^= 1;
                }
            }
            "seal_middle" => {
                if let InnerReceipt::Succinct(ref mut sr) = receipt.inner {
                    let mid = sr.seal.len() / 2;
                    sr.seal[mid] ^= 1;
                }
            }
            "seal_last" => {
                if let InnerReceipt::Succinct(ref mut sr) = receipt.inner {
                    let last = sr.seal.len() - 1;
                    sr.seal[last] ^= 1;
                }
            }
            "claim_digest" => {
                if let InnerReceipt::Succinct(ref mut sr) = receipt.inner {
                    let mut b: [u8; 32] = sr.control_id.as_bytes().try_into().unwrap();
                    b[0] ^= 0x01;
                    sr.control_id = Digest::from_bytes(b);
                }
            }
            other => bail!("unknown tamper mode: {other}"),
        }
    }

    ensure!(
        matches!(receipt.inner, InnerReceipt::Succinct(_)),
        "receipt is not Succinct"
    );
    let ctx = VerifierContext::default();
    let t0 = Instant::now();
    receipt
        .verify_with_context(&ctx, image_id)
        .context("cryptographic receipt verification failed")?;
    let elapsed_ns = t0.elapsed().as_nanos();
    ensure!(
        receipt.journal.bytes.as_slice() == expected_j.as_slice(),
        "journal mismatch"
    );
    Ok(elapsed_ns)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage:");
        eprintln!("  pack <user_elf> <out_guest_elf> <out_image_id>");
        eprintln!("  verify <image_id_hex> <n> <r> <sha256_hex> <receipt.bin> [tamper_mode]");
        eprintln!("  inspect <receipt.bin>");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "pack" => {
            if args.len() != 5 {
                eprintln!("pack <user_elf> <out_guest_elf> <out_image_id>");
                std::process::exit(2);
            }
            let user_elf = fs::read(&args[2]).expect("read user_elf");
            let pb = ProgramBinary::new(&user_elf, V1COMPAT_ELF);
            let encoded = pb.encode();
            let image_id = pb.compute_image_id().expect("compute_image_id");
            fs::write(&args[3], &encoded).expect("write guest_elf");
            fs::write(&args[4], format!("{}\n", hex::encode(image_id.as_bytes())))
                .expect("write image_id");
            println!(
                "PACKED bytes={} image_id={}",
                encoded.len(),
                hex::encode(image_id.as_bytes())
            );
        }
        "inspect" => {
            if args.len() != 3 {
                eprintln!("inspect <receipt.bin>");
                std::process::exit(2);
            }
            let raw = fs::read(&args[2]).expect("read receipt");
            let receipt: Receipt = bincode::deserialize(&raw).expect("deserialize receipt");
            let (kind, seal_words, seal_bytes) = match &receipt.inner {
                InnerReceipt::Succinct(sr) => {
                    let sb = sr.get_seal_bytes();
                    ("Succinct", sr.seal.len(), sb.len())
                }
                InnerReceipt::Composite(_) => ("Composite", 0, 0),
                InnerReceipt::Groth16(_) => ("Groth16", 0, 0),
                InnerReceipt::Fake(_) => ("Fake", 0, 0),
                _ => ("Other", 0, 0),
            };
            println!(
                "{{\"kind\":\"{}\",\"receipt_bytes\":{},\"journal_len\":{},\"journal_hex\":\"{}\",\"seal_words\":{},\"seal_bytes\":{}}}",
                kind,
                raw.len(),
                receipt.journal.bytes.len(),
                hex::encode(&receipt.journal.bytes),
                seal_words,
                seal_bytes
            );
        }
        "verify" => {
            if args.len() != 7 && args.len() != 8 {
                eprintln!("verify <image_id_hex> <n> <r> <sha256_hex> <receipt.bin> [tamper_mode]");
                std::process::exit(2);
            }
            if env::var_os("RISC0_DEV_MODE").is_some() {
                eprintln!("REJECT dev_mode_env_set");
                std::process::exit(1);
            }
            let expected_id = parse_digest(EXPECTED_IMAGE_ID).expect("pinned EXPECTED_IMAGE_ID");
            let image_id = match parse_digest(&args[2]) {
                Ok(d) if d == expected_id => d,
                _ => {
                    eprintln!("REJECT image_id_mismatch");
                    println!("REJECT receipt");
                    std::process::exit(1);
                }
            };
            let n: u32 = args[3].parse().expect("invalid n");
            let r: u32 = args[4].parse().expect("invalid r");
            let exp_j = expected_journal(n, r, &args[5]).expect("invalid sha256");
            let raw = match fs::read(&args[6]) {
                Ok(b) => b,
                Err(_) => {
                    println!("REJECT receipt");
                    std::process::exit(1);
                }
            };
            let receipt: Receipt = match bincode::deserialize(&raw) {
                Ok(x) => x,
                Err(_) => {
                    println!("REJECT receipt");
                    std::process::exit(1);
                }
            };
            let tamper = args.get(7).map(|s| s.as_str());
            match verify_receipt(receipt, image_id, &exp_j, tamper) {
                Ok(ns) => {
                    println!(
                        "ACCEPT Succinct bytes={} journal_bytes={} verify_ns={} n={} r={} sha256={}",
                        raw.len(),
                        exp_j.len(),
                        ns,
                        n,
                        r,
                        args[5].trim()
                    );
                }
                Err(_) => {
                    println!("REJECT receipt");
                    std::process::exit(1);
                }
            }
        }
        _ => {
            eprintln!("unknown subcommand");
            std::process::exit(2);
        }
    }
}
