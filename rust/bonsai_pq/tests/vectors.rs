//! Known answers for ZPQ-B2SB-160.
//!
//! `tests/data/blake2_regtest.pk` and `.sig` come from Zakura's
//! `pq::bonsai::SigningKey` in regular mode. The 60-byte seed is
//! `sk_seed || sk_prf || pk_seed` for BIP-39 seed `[0x11; 64]` at index 0.
//! The message is 32 bytes of `0x42`. The context is the regtest spend
//! context. Zakura signs the length-prefixed framing. This test checks both
//! directions against `zpq-blake2-160` 0.4.0-rc.1: our signature matches
//! that vector, and each side's signature verifies on the other side.

#![cfg(feature = "bonsai-pq")]

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use bonsai_pq::{
    derive_seeds, frame, public_key, sign_pq_spends, verify, PqInput, ZcashNetwork, SIGNATURE_LEN,
};
use zpq_blake2_160::{verify as crate_verify, KeyMode, SigningKey};

const MESSAGE: [u8; 32] = [0x42; 32];

#[test]
fn zakura_vector_matches_both_ways() {
    let seed = [0x11u8; 64];
    let context = ZcashNetwork::Regtest.signing_context();
    let pk = public_key(&seed, 0).unwrap();
    let expected_pk = include_bytes!("data/blake2_regtest.pk");
    let expected_sig = include_bytes!("data/blake2_regtest.sig");
    assert_eq!(pk.as_slice(), expected_pk.as_slice());
    assert_eq!(expected_sig.len(), SIGNATURE_LEN);

    let framed = frame(context, &MESSAGE).unwrap();
    assert_eq!(framed[0] as usize, context.len());
    assert_eq!(&framed[1..1 + context.len()], context);
    assert_eq!(&framed[1 + context.len()..], &MESSAGE);

    let seeds = derive_seeds(&seed, 0).unwrap();
    let mut secret = [0u8; 40];
    secret[..20].copy_from_slice(&seeds.sk_seed);
    secret[20..].copy_from_slice(&seeds.sk_prf);
    let direct = SigningKey::from_seed(KeyMode::Regular, secret, seeds.pk_seed);
    assert_eq!(direct.public_key(), pk);
    let direct_sig = direct.sign(&framed);
    assert_eq!(direct_sig.as_slice(), expected_sig.as_slice());

    assert!(verify(&pk, &MESSAGE, context, &direct_sig));
    assert!(crate_verify(&pk, &framed, &direct_sig));

    let dir = std::env::temp_dir().join(format!(
        "bonsai-pq-kat-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let signed = sign_pq_spends(
        &seed,
        0,
        ZcashNetwork::Regtest,
        &[PqInput {
            pq_input_index: 0,
            digest: MESSAGE,
            public_key: pk,
        }],
        &dir,
        4,
    )
    .unwrap();
    assert_eq!(signed.signatures.as_slice(), direct_sig.as_slice());
    assert!(crate_verify(&pk, &framed, &signed.signatures));
    assert!(verify(&pk, &MESSAGE, context, &signed.signatures));
    assert!(!crate_verify(&pk, &MESSAGE, &direct_sig));
    assert!(!verify(
        &pk,
        &MESSAGE,
        ZcashNetwork::Main.signing_context(),
        &direct_sig
    ));
    let mut flipped = direct_sig;
    flipped[0] ^= 1;
    assert!(!verify(&pk, &MESSAGE, context, &flipped));
    assert!(!crate_verify(&pk, &framed, &flipped));
    let _ = fs::remove_dir_all(&dir);
}
