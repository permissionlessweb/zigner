//! Release one signature.
//!
//! The counter is written before either signature exists. The two
//! signatures must match, and the one we would release must verify.
//! Comparing the two is what catches a fault that still verifies.
//! `verify` alone does not.
//!
//! The scheme binds the context itself (`0x00 || len || context || message`).
//! Callers pass the raw sighash and the Zcash context. Do not pre-frame.

#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use zeroize::Zeroize;
use zpq_blake2_160::{verify as zpq_verify, KeyMode, SigningKey};

#[cfg(not(target_arch = "wasm32"))]
use crate::counter::reserve;
use crate::derive::{derive_seeds, Seeds};
use crate::zcash::{PqInput, ZcashNetwork, MAX_PQ_INPUTS};
use crate::{BonsaiError, PUBLIC_KEY_LEN, SIGNATURE_LEN};

/// Bare signatures, concatenated in PQ-input-index order. Each is
/// [`SIGNATURE_LEN`] bytes and has no hash-type byte.
#[derive(Debug)]
pub struct PqSignatures {
    pub signatures: Vec<u8>,
    pub count_used: u64,
    pub budget_warning: bool,
}

pub fn public_key(bip39_seed: &[u8], index: u32) -> Result<[u8; PUBLIC_KEY_LEN], BonsaiError> {
    Ok(signing_key(&derive_seeds(bip39_seed, index)?).public_key())
}

pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    zpq_verify(public_key, message, context, signature)
}

/// Sign each input whose public key is the derived key. Indices must be
/// unique. Signatures come back in ascending PQ-input order. Each input
/// consumes one count, persisted before that signature is produced. A later
/// failure returns no signatures; counts already persisted stay spent.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_pq_spends(
    bip39_seed: &[u8],
    index: u32,
    network: ZcashNetwork,
    inputs: &[PqInput],
    counter_dir: &Path,
    ceiling: u64,
) -> Result<PqSignatures, BonsaiError> {
    if inputs.is_empty() || inputs.len() > MAX_PQ_INPUTS {
        return Err(BonsaiError::BadInput("pq inputs"));
    }
    let mut ordered = inputs.to_vec();
    ordered.sort_by_key(|input| input.pq_input_index);
    if ordered
        .windows(2)
        .any(|pair| pair[0].pq_input_index == pair[1].pq_input_index)
    {
        return Err(BonsaiError::BadInput("pq input index"));
    }
    let key = signing_key(&derive_seeds(bip39_seed, index)?);
    let pk = key.public_key();
    if ordered.iter().any(|input| input.public_key != pk) {
        return Err(BonsaiError::BadInput("public key"));
    }
    let context = network.signing_context();
    let mut signatures = Vec::with_capacity(ordered.len() * SIGNATURE_LEN);
    let mut count_used = 0;
    let mut budget_warning = false;
    for input in &ordered {
        let reservation = reserve(counter_dir, ceiling)?;
        let signature = release(&key, &input.digest, context)?;
        signatures.extend_from_slice(&signature);
        count_used = reservation.count_used;
        budget_warning |= reservation.budget_warning;
    }
    Ok(PqSignatures {
        signatures,
        count_used,
        budget_warning,
    })
}

fn signing_key(seeds: &Seeds) -> SigningKey {
    // Zakura splits a 60-byte seed at 40/20 and passes those slices here.
    // The 40-byte secret is not the internal seed; the crate derives that.
    let mut secret = [0u8; 40];
    secret[..20].copy_from_slice(&seeds.sk_seed);
    secret[20..].copy_from_slice(&seeds.sk_prf);
    let key = SigningKey::from_seed(KeyMode::Regular, secret, seeds.pk_seed);
    secret.zeroize();
    key
}

#[cfg(not(target_arch = "wasm32"))]
fn sign_error(err: zpq_blake2_160::Error) -> BonsaiError {
    match err {
        zpq_blake2_160::Error::ContextTooLong => BonsaiError::BadInput("context"),
        _ => BonsaiError::BadInput("sign"),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn release(
    key: &SigningKey,
    message: &[u8],
    context: &[u8],
) -> Result<[u8; SIGNATURE_LEN], BonsaiError> {
    let mut first = key.sign(message, context).map_err(sign_error)?;
    let mut second = match key.sign(message, context) {
        Ok(signature) => signature,
        Err(err) => {
            first.zeroize();
            return Err(sign_error(err));
        }
    };
    let ok = first == second && zpq_verify(&key.public_key(), message, context, &first);
    second.zeroize();
    if !ok {
        first.zeroize();
        return Err(BonsaiError::Fault);
    }
    Ok(first)
}

/// Used by the fault test. Production `release` compares the same way.
#[cfg(test)]
pub(crate) fn signatures_agree(first: &[u8], second: &[u8]) -> Result<(), BonsaiError> {
    if first == second {
        Ok(())
    } else {
        Err(BonsaiError::Fault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::counter::read_count;
    use crate::zcash::single_key_unlock;
    #[cfg(not(target_arch = "wasm32"))]
    use std::fs;
    #[cfg(not(target_arch = "wasm32"))]
    use std::path::PathBuf;
    #[cfg(not(target_arch = "wasm32"))]
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(not(target_arch = "wasm32"))]
    fn scratch() -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("bonsai-pq-sign-{n}"))
    }

    #[test]
    fn a_context_longer_than_the_scheme_allows_does_not_verify() {
        assert!(!verify(
            &[0; PUBLIC_KEY_LEN],
            b"m",
            &[1; zpq_blake2_160::MAX_CONTEXT_BYTES + 1],
            &[0; SIGNATURE_LEN]
        ));
        assert!(!verify(&[0; PUBLIC_KEY_LEN], b"m", &[1; 22], &[0; 8]));
    }

    #[test]
    fn signing_contexts_fit_the_scheme() {
        for network in [
            ZcashNetwork::Main,
            ZcashNetwork::Test,
            ZcashNetwork::Regtest,
        ] {
            assert!(network.signing_context().len() <= zpq_blake2_160::MAX_CONTEXT_BYTES);
        }
    }

    #[test]
    fn disagreeing_signatures_are_a_fault() {
        assert!(signatures_agree(&[1, 2], &[1, 2]).is_ok());
        assert!(matches!(
            signatures_agree(&[1, 2], &[1, 3]).unwrap_err(),
            BonsaiError::Fault
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn spends_match_the_derived_key_and_the_network() {
        let dir = scratch();
        let seed = [0x11u8; 64];
        let pk = public_key(&seed, 0).unwrap();
        let wrong = PqInput {
            pq_input_index: 0,
            digest: [7; 32],
            public_key: [0; PUBLIC_KEY_LEN],
        };
        let err = sign_pq_spends(&seed, 0, ZcashNetwork::Regtest, &[wrong], &dir, 4).unwrap_err();
        assert!(matches!(err, BonsaiError::BadInput("public key")));
        assert!(!dir.exists());

        let first = PqInput {
            pq_input_index: 1,
            digest: [1; 32],
            public_key: pk,
        };
        let second = PqInput {
            pq_input_index: 0,
            digest: [2; 32],
            public_key: pk,
        };
        let signed =
            sign_pq_spends(&seed, 0, ZcashNetwork::Regtest, &[first, second], &dir, 4).unwrap();
        assert_eq!(signed.signatures.len(), 2 * SIGNATURE_LEN);
        assert_eq!(signed.count_used, 1);
        assert!(!signed.budget_warning);
        assert_eq!(read_count(&dir).unwrap(), 2);
        let sig0 = &signed.signatures[..SIGNATURE_LEN];
        let sig1 = &signed.signatures[SIGNATURE_LEN..];
        assert!(verify(
            &pk,
            &[2; 32],
            ZcashNetwork::Regtest.signing_context(),
            sig0
        ));
        assert!(verify(
            &pk,
            &[1; 32],
            ZcashNetwork::Regtest.signing_context(),
            sig1
        ));
        assert!(!verify(
            &pk,
            &[2; 32],
            ZcashNetwork::Main.signing_context(),
            sig0
        ));
        assert!(!verify(
            &pk,
            &[2; 32],
            ZcashNetwork::Test.signing_context(),
            sig0
        ));
        let bare: [u8; SIGNATURE_LEN] = sig0.try_into().unwrap();
        let body = crate::zcash::single_key_body(&pk);
        let unlock = single_key_unlock(&bare, &body).unwrap();
        assert_eq!(unlock.len(), 7859);
        assert_eq!(unlock[3 + SIGNATURE_LEN], 0x01);
        let err = sign_pq_spends(
            &seed,
            0,
            ZcashNetwork::Regtest,
            &[PqInput {
                pq_input_index: 0,
                digest: [3; 32],
                public_key: pk,
            }],
            &dir,
            2,
        )
        .unwrap_err();
        assert!(matches!(err, BonsaiError::Budget));
        let _ = fs::remove_dir_all(&dir);
    }
}
