//! Transparent Zcash PQ spend, matching Zakura.
//!
//! The watch-only side builds the v7 sighash
//! (`Transaction::v7_pq_input_sighash`, SIGHASH_ALL only) and sends it the
//! way `PqSigningRequest` does: network context, the input's index among PQ
//! inputs, the 32-byte digest, and the public key. This signer checks the
//! key, binds that network's signing context to the digest, and returns
//! the bare 7812-byte signature. The hash-type byte is not part of it.
//! The unlock script below is what a builder appends that byte into.
//!
//! Signing contexts are `output::signing_context` for Bonsai:
//! `ZCASH/PQ/OUT/main\x00\x01`, `.../test\x00\x01`, `.../regtest\x00\x01`.

use zcash_address::unified::PqScheme;
pub use zcash_script::pq::{OP_CHECKPQSIG, SIGHASH_ALL};

use crate::{BonsaiError, PUBLIC_KEY_LEN, SIGNATURE_LEN};

/// Same cap as a Keystone `zcash-sign-batch` (1..=40). Not a consensus rule.
pub const MAX_PQ_INPUTS: usize = 40;

pub const DIGEST_LEN: usize = 32;
/// Format byte of a PQ output. The unified-address typecode implies this.
pub const PQ_FORMAT: u8 = PqScheme::Bonsai.format();
/// Scheme byte of a Bonsai single-key body. Unknown schemes stay payable.
pub const PQ_SCHEME_BONSAI: u8 = PqScheme::Bonsai.scheme();
/// Provisional ZIP 316 typecode for a format-0 PQ receiver. `tu` prefix only.
pub const UA_TYPECODE: u8 = {
    let code = PqScheme::Bonsai.typecode();
    assert!(code <= 0xff);
    code as u8
};
pub const COMMITMENT_LEN: usize = PqScheme::Bonsai.commitment_bytes();
/// `scheme || commitment`. Any other length is rejected by a consumer.
pub const RECEIVER_LEN: usize = PQ_SCHEME_LEN + COMMITMENT_LEN;
const PQ_SCHEME_LEN: usize = 1;
pub const BODY_LEN: usize = PUBLIC_KEY_LEN + 2;
/// `4d 85 1e` || signature || `01` || `2a` || 42-byte body.
pub const UNLOCK_LEN: usize = 3 + SIGNATURE_LEN + 1 + 1 + BODY_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZcashNetwork {
    Main,
    Test,
    Regtest,
}

impl ZcashNetwork {
    pub const fn signing_context(self) -> &'static [u8] {
        match self {
            Self::Main => b"ZCASH/PQ/OUT/main\x00\x01",
            Self::Test => b"ZCASH/PQ/OUT/test\x00\x01",
            Self::Regtest => b"ZCASH/PQ/OUT/regtest\x00\x01",
        }
    }
}

/// One PQ input. `digest` is the watch-only v7 PQ sighash for
/// `pq_input_index`. `public_key` must be the key this device derived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqInput {
    pub pq_input_index: u32,
    pub digest: [u8; DIGEST_LEN],
    pub public_key: [u8; PUBLIC_KEY_LEN],
}

/// SHA-256 of the 42-byte single-key body. No prefix and no personalization.
pub fn script_commitment(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; COMMITMENT_LEN] {
    use sha2::{Digest, Sha256};
    Sha256::digest(single_key_body(public_key)).into()
}

/// Receiver data: scheme byte, then [`script_commitment`].
pub fn receiver_data(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; RECEIVER_LEN] {
    let mut data = [0u8; RECEIVER_LEN];
    data[0] = PQ_SCHEME_BONSAI;
    data[1..].copy_from_slice(&script_commitment(public_key));
    data
}

/// This key can spend a format-0 output whose scheme and commitment match
/// [`receiver_data`]. A different scheme is someone else's receiver.
pub fn output_pays(
    public_key: &[u8; PUBLIC_KEY_LEN],
    format: u8,
    scheme: u8,
    commitment: &[u8; COMMITMENT_LEN],
) -> bool {
    if format != PQ_FORMAT {
        return false;
    }
    let ours = receiver_data(public_key);
    scheme == ours[0] && commitment == &ours[1..]
}

/// `PUSH<40>(public key) OP_CHECKPQSIG`. Forty-two bytes.
pub fn single_key_body(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; BODY_LEN] {
    let mut body = [0u8; BODY_LEN];
    body[0] = PUBLIC_KEY_LEN as u8;
    body[1..1 + PUBLIC_KEY_LEN].copy_from_slice(public_key);
    body[BODY_LEN - 1] = OP_CHECKPQSIG;
    body
}

/// Shortest push of `signature || SIGHASH_ALL`, then the shortest push of
/// `body`. PQ inputs must use minimal pushes.
pub fn single_key_unlock(
    signature: &[u8; SIGNATURE_LEN],
    body: &[u8; BODY_LEN],
) -> Result<Vec<u8>, BonsaiError> {
    let mut signed = Vec::with_capacity(SIGNATURE_LEN + 1);
    signed.extend_from_slice(signature);
    signed.push(SIGHASH_ALL);
    let mut unlock = push_minimal(&signed)?;
    unlock.extend(push_minimal(body)?);
    Ok(unlock)
}

/// Zakura's `push`: 2..=0x4b is the length byte, 0x4c..=0xff is OP_PUSHDATA1,
/// longer is OP_PUSHDATA2 with a little-endian u16. Lengths under 2 or over
/// 64 KiB are refused. A signature push and a 42-byte body never hit those.
fn push_minimal(bytes: &[u8]) -> Result<Vec<u8>, BonsaiError> {
    let mut encoded = match bytes.len() {
        length @ 2..=0x4b => vec![length as u8],
        length @ 0x4c..=0xff => vec![0x4c, length as u8],
        length @ 0x100..=0xffff => {
            let mut prefix = vec![0x4d];
            prefix.extend_from_slice(&(length as u16).to_le_bytes());
            prefix
        }
        _ => return Err(BonsaiError::BadInput("push")),
    };
    encoded.extend_from_slice(bytes);
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// ZIP worked example. This public key shares the ledger vector's first
    /// 20 bytes and differs in the root half. It is not that vector's key.
    const ZIP_BODY: &str =
        "28c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07ba";
    const ZIP_COMMITMENT: &str = "28e3c0184c4c19c99ba71f135629cc9be25f4ecd0dc8429265e1c6e6cb70012e";

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn contexts_are_the_three_zakura_strings() {
        assert_eq!(
            ZcashNetwork::Main.signing_context(),
            b"ZCASH/PQ/OUT/main\x00\x01"
        );
        assert_eq!(
            ZcashNetwork::Test.signing_context(),
            b"ZCASH/PQ/OUT/test\x00\x01"
        );
        assert_eq!(
            ZcashNetwork::Regtest.signing_context(),
            b"ZCASH/PQ/OUT/regtest\x00\x01"
        );
    }

    #[test]
    fn zip_body_commitment_and_unlock_script() {
        let body = decode_hex(ZIP_BODY);
        let body: [u8; BODY_LEN] = body.as_slice().try_into().unwrap();
        let key: [u8; PUBLIC_KEY_LEN] = body[1..BODY_LEN - 1].try_into().unwrap();
        assert_eq!(single_key_body(&key), body);
        assert_eq!(body[0], 0x28);
        assert_eq!(body[BODY_LEN - 1], OP_CHECKPQSIG);
        let commitment = Sha256::digest(body);
        assert_eq!(crate::hex_encode(&commitment), ZIP_COMMITMENT);
        let commitment_bytes: [u8; COMMITMENT_LEN] = commitment.into();
        let receiver = receiver_data(&key);
        assert_eq!(receiver.len(), RECEIVER_LEN);
        assert_eq!(receiver[0], PQ_SCHEME_BONSAI);
        assert_eq!(&receiver[1..], &commitment_bytes);
        assert_eq!(UA_TYPECODE, 0x04);
        assert!(output_pays(
            &key,
            PQ_FORMAT,
            PQ_SCHEME_BONSAI,
            &commitment_bytes
        ));
        assert!(!output_pays(&key, 1, PQ_SCHEME_BONSAI, &commitment_bytes));
        let mut other = commitment_bytes;
        other[0] ^= 1;
        assert!(!output_pays(&key, PQ_FORMAT, PQ_SCHEME_BONSAI, &other));

        let signature = [0x55u8; SIGNATURE_LEN];
        let unlock = single_key_unlock(&signature, &body).unwrap();
        assert_eq!(unlock.len(), 7859);
        assert_eq!(UNLOCK_LEN, 7859);
        assert_eq!(unlock[..3], [0x4d, 0x85, 0x1e]);
        assert_eq!(unlock[3 + SIGNATURE_LEN], SIGHASH_ALL);
        assert_eq!(unlock[3 + SIGNATURE_LEN + 1], 0x2a);
        assert_eq!(&unlock[unlock.len() - BODY_LEN..], &body);
    }

    #[test]
    fn derived_key_is_not_the_zip_worked_example() {
        let pk = include_bytes!("../tests/data/blake2_regtest.pk");
        let key: [u8; PUBLIC_KEY_LEN] = pk.as_slice().try_into().unwrap();
        let body = single_key_body(&key);
        assert_eq!(body.len(), 42);
        assert_ne!(crate::hex_encode(&body), ZIP_BODY);
        assert_eq!(&body[1..1 + PUBLIC_KEY_LEN], pk.as_slice());
    }
}
