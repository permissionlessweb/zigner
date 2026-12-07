//! Published ZPQ-SHA2-160 vectors.
//!
//! `tests/data/bonsai_ledger_*` are Zakura's `zcash_transparent` fixtures
//! (`fixture-key-message-130` at tag zpq-sha2-160-v0.2.0). The fixture is
//! signed with no context. Every case in the local `kat.json` must verify
//! to its `valid` flag. A missing kat directory fails that test.

#![cfg(feature = "bonsai-pq")]

use std::fs;
use std::path::PathBuf;

use zpq_sha2_160::{verify, KeyMode, SigningKey};

fn vectors_dir() -> PathBuf {
    if let Ok(path) = std::env::var("BONSAI_VECTORS") {
        return PathBuf::from(path);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../../bonsai/vectors")
}

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn kat_verifies_every_case() {
    let dir = vectors_dir();
    let kat_path = dir.join("kat.json");
    let kat_text = fs::read_to_string(&kat_path).unwrap_or_else(|err| {
        panic!(
            "Bonsai vectors missing at {} ({err}). Set BONSAI_VECTORS to the vectors/ directory.",
            kat_path.display()
        )
    });
    let kat: serde_json::Value = serde_json::from_str(&kat_text).unwrap();
    assert_eq!(kat["scheme"], "ZPQ-SHA2-160");
    assert_eq!(kat["public_key_bytes"], 40);
    assert_eq!(kat["signature_bytes"], 7812);
    let cases = kat["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let pk = decode_hex(case["public_key"].as_str().unwrap());
        let message = decode_hex(case["message"].as_str().unwrap());
        let signature = decode_hex(case["signature"].as_str().unwrap());
        let valid = case["valid"].as_bool().unwrap();
        assert_eq!(verify(&pk, &message, &signature), valid, "{name} verify");
    }
}

/// Zakura's bundled ledger vector. Seed order is sk_seed || sk_prf || pk_seed.
/// The fixture message is signed with no context.
#[test]
fn ledger_vector_matches_zakura() {
    let seed = include_bytes!("data/bonsai_ledger.seed");
    let pk = include_bytes!("data/bonsai_ledger.pk");
    let message = include_bytes!("data/bonsai_ledger_130.msg");
    let signature = include_bytes!("data/bonsai_ledger_130.sig");
    assert_eq!(seed.len(), 60);
    assert_eq!(pk.len(), 40);
    assert_eq!(signature.len(), 7812);
    let key = SigningKey::from_seeds(
        KeyMode::Regular,
        seed[0..20].try_into().unwrap(),
        seed[20..40].try_into().unwrap(),
        seed[40..60].try_into().unwrap(),
    );
    assert_eq!(key.public_key().as_slice(), pk.as_slice());
    assert!(verify(pk, message, signature));
    assert_eq!(key.sign(message).as_slice(), signature.as_slice());
    let framed = bonsai_pq::frame(b"ZCASH/PQ/OUT/regtest\x00\x01", message).unwrap();
    assert_eq!(framed[0], 22);
    assert_ne!(&framed[1..], message.as_slice());
}
