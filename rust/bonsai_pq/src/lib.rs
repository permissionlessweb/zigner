//! Bonsai signer for NU8 testnet wallet keys.
//!
//! ZPQ-B2SB-160 (`zpq-blake2-160` on GitHub main) is research code. It has
//! no security proof and no outside review. Do not protect anything of
//! value with it.
//!
//! The signer crate enables `bonsai-pq` by default. Built alone, this crate
//! leaves the feature off: seed derivation, the Zcash script helpers, and
//! the counter still compile, and signing returns [`BonsaiError::FeatureOff`].
//!
//! A signature covers one message under one context. The scheme binds both.
//! A transparent Zcash PQ spend passes the sighash as the message and
//! `ZCASH/PQ/OUT/{main,test,regtest}\x00\x01` as the context.

#![forbid(unsafe_code)]

mod counter;
mod derive;
#[cfg(feature = "bonsai-pq")]
mod sign;
mod zcash;

pub use counter::{plan, Reservation, HARD_STOP, WARN_AT};
#[cfg(not(target_arch = "wasm32"))]
pub use counter::{read_count, reserve, restore_count};
pub use derive::{derive_seeds, Seeds, CURVE, PURPOSE, ROLE, SEED_LEN};
pub use zcash::{
    output_pays, receiver_data, script_commitment, single_key_body, single_key_unlock, PqInput,
    ZcashNetwork, BODY_LEN, COMMITMENT_LEN, DIGEST_LEN, MAX_PQ_INPUTS, OP_CHECKPQSIG, PQ_FORMAT,
    PQ_SCHEME_BONSAI, RECEIVER_LEN, SIGHASH_ALL, UA_TYPECODE, UNLOCK_LEN,
};

#[cfg(feature = "bonsai-pq")]
pub use zpq_blake2_160::{PUBLIC_KEY_BYTES as PUBLIC_KEY_LEN, SIGNATURE_BYTES as SIGNATURE_LEN};

// A feature-off build does not link the scheme, so it cannot name those
// constants. The script helpers still need the lengths.
#[cfg(not(feature = "bonsai-pq"))]
pub const PUBLIC_KEY_LEN: usize = 40;
#[cfg(not(feature = "bonsai-pq"))]
pub const SIGNATURE_LEN: usize = 7812;

#[cfg(feature = "bonsai-pq")]
pub use sign::{public_key, verify};
#[cfg(all(feature = "bonsai-pq", not(target_arch = "wasm32")))]
pub use sign::{sign_pq_spends, PqSignatures};

/// True only when this crate was built with `bonsai-pq`.
pub fn available() -> bool {
    cfg!(feature = "bonsai-pq")
}

#[derive(Debug)]
pub enum BonsaiError {
    FeatureOff,
    BadInput(&'static str),
    Budget,
    Ceiling,
    /// The counter directory is there and the count file is not. Signing
    /// would reuse a one-time index. Restore an attested count instead.
    CounterLost,
    Fault,
    Io(std::io::Error),
}

impl std::fmt::Display for BonsaiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BonsaiError::FeatureOff => write!(f, "bonsai-pq feature is not compiled in"),
            BonsaiError::BadInput(msg) => write!(f, "bonsai input: {msg}"),
            BonsaiError::Budget => write!(f, "bonsai signature budget exhausted"),
            BonsaiError::Ceiling => write!(f, "bonsai ceiling must be 1..=2^20"),
            BonsaiError::CounterLost => write!(f, "bonsai counter file is missing"),
            BonsaiError::Fault => write!(f, "bonsai sign disagreed with itself"),
            BonsaiError::Io(err) => write!(f, "bonsai counter io: {err}"),
        }
    }
}

impl std::error::Error for BonsaiError {}

impl From<std::io::Error> for BonsaiError {
    fn from(err: std::io::Error) -> Self {
        BonsaiError::Io(err)
    }
}

#[cfg(test)]
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Signing entry that exists with the feature off, so callers fail closed.
#[cfg(not(feature = "bonsai-pq"))]
pub fn sign_pq_spends(
    _bip39_seed: &[u8],
    _index: u32,
    _network: ZcashNetwork,
    _inputs: &[PqInput],
    _counter_dir: &std::path::Path,
    _ceiling: u64,
) -> Result<(), BonsaiError> {
    Err(BonsaiError::FeatureOff)
}

#[cfg(not(feature = "bonsai-pq"))]
pub fn public_key(_bip39_seed: &[u8], _index: u32) -> Result<[u8; PUBLIC_KEY_LEN], BonsaiError> {
    Err(BonsaiError::FeatureOff)
}

#[cfg(not(feature = "bonsai-pq"))]
pub fn verify(_public_key: &[u8], _message: &[u8], _context: &[u8], _signature: &[u8]) -> bool {
    false
}

#[cfg(all(test, not(feature = "bonsai-pq")))]
mod feature_off_tests {
    use super::*;

    #[test]
    fn signing_is_unavailable() {
        assert!(!available());
        assert_eq!(HARD_STOP, 1 << 20);
        assert_eq!(WARN_AT, 1 << 19);
        assert!(public_key(&[0; 64], 0).is_err());
        assert!(!verify(&[0; 40], b"m", b"ctx", &[0; 8]));
        let err = sign_pq_spends(
            &[0; 64],
            0,
            ZcashNetwork::Main,
            &[],
            std::path::Path::new("/tmp"),
            1,
        )
        .unwrap_err();
        assert!(matches!(err, BonsaiError::FeatureOff));
    }
}
