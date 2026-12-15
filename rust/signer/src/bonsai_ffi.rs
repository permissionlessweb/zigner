//! Bonsai entry points for NU8 testnet wallet keys and transparent spends.
//!
//! The signer enables `bonsai-pq` by default. The UDL functions exist in
//! every build. Without that feature they fail closed and do not link
//! ZPQ-B2SB-160. The three 20-byte seeds stay inside the crate and are
//! wiped there. Callers pass the BIP-39 seed.
//!
//! PQ spend signatures leave the device as a BC-UR fountain, the same
//! encoder and 1.3× redundancy as a signed Zcash PCZT. The UR type is
//! `zcash-pq-sig` so a PCZT decoder and the 64-byte batch decoder will not
//! accept the payload. The payload is a CBOR byte string of bare signatures
//! concatenated in PQ-input order.

use crate::ErrorDisplayed;

/// Network whose signing context is bound into a transparent PQ spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BonsaiZcashNetwork {
    Main,
    Test,
    Regtest,
}

/// One watch-only PQ input. `digest` is 32 bytes, `public_key` is 40.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BonsaiPqInput {
    pub pq_input_index: u32,
    pub digest: Vec<u8>,
    pub public_key: Vec<u8>,
}

/// Bare signatures, concatenated in PQ-input order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BonsaiPqSignatures {
    pub signatures: Vec<u8>,
    pub count_used: u64,
    pub budget_warning: bool,
}

#[cfg(feature = "bonsai-pq")]
use bonsai_pq::{MAX_PQ_INPUTS, SIGNATURE_LEN};
#[cfg(not(feature = "bonsai-pq"))]
const SIGNATURE_LEN: usize = 7812;
#[cfg(not(feature = "bonsai-pq"))]
const MAX_PQ_INPUTS: usize = 40;
const PQ_SIG_UR: &str = "zcash-pq-sig";

#[cfg(not(feature = "bonsai-pq"))]
const FEATURE_OFF: &str = "bonsai-pq feature is not compiled in";

#[cfg(not(feature = "bonsai-pq"))]
fn feature_off() -> ErrorDisplayed {
    ErrorDisplayed::Str {
        s: FEATURE_OFF.to_string(),
    }
}

pub fn bonsai_pq_available() -> bool {
    cfg!(feature = "bonsai-pq")
}

pub fn bonsai_hard_stop() -> u64 {
    #[cfg(feature = "bonsai-pq")]
    {
        bonsai_pq::HARD_STOP
    }
    #[cfg(not(feature = "bonsai-pq"))]
    {
        1 << 20
    }
}

pub fn bonsai_warn_at() -> u64 {
    #[cfg(feature = "bonsai-pq")]
    {
        bonsai_pq::WARN_AT
    }
    #[cfg(not(feature = "bonsai-pq"))]
    {
        1 << 19
    }
}

pub fn bonsai_public_key(seed: &[u8], index: u32) -> Result<Vec<u8>, ErrorDisplayed> {
    #[cfg(feature = "bonsai-pq")]
    {
        bonsai_pq::public_key(seed, index)
            .map(|pk| pk.to_vec())
            .map_err(displayed)
    }
    #[cfg(not(feature = "bonsai-pq"))]
    {
        let _ = (seed, index);
        Err(feature_off())
    }
}

pub fn bonsai_signature_count(counter_dir: &str) -> Result<u64, ErrorDisplayed> {
    #[cfg(feature = "bonsai-pq")]
    {
        bonsai_pq::read_count(std::path::Path::new(counter_dir)).map_err(displayed)
    }
    #[cfg(not(feature = "bonsai-pq"))]
    {
        let _ = counter_dir;
        Err(feature_off())
    }
}

pub fn bonsai_restore_count(counter_dir: &str, floor: u64) -> Result<u64, ErrorDisplayed> {
    #[cfg(feature = "bonsai-pq")]
    {
        bonsai_pq::restore_count(std::path::Path::new(counter_dir), floor).map_err(displayed)
    }
    #[cfg(not(feature = "bonsai-pq"))]
    {
        let _ = (counter_dir, floor);
        Err(feature_off())
    }
}

/// 33-byte unified-address receiver: scheme `0x01`, then SHA-256 of the body.
/// This does not sign. The testnet wallet key encodes it as `tutest`.
pub fn bonsai_receiver(public_key: &[u8]) -> Result<Vec<u8>, ErrorDisplayed> {
    #[cfg(feature = "bonsai-pq")]
    {
        let key = copy_array(public_key, "public key")?;
        Ok(bonsai_pq::receiver_data(&key).to_vec())
    }
    #[cfg(not(feature = "bonsai-pq"))]
    {
        let _ = public_key;
        Err(feature_off())
    }
}

/// NU8 testnet wallet key. Revision 2 `tutest` address for Bonsai index
/// `m/1009'/2'/{index}'`. This does not produce a mainnet `tu` address.
pub fn bonsai_testnet_address(seed_phrase: &str, index: u32) -> Result<String, ErrorDisplayed> {
    #[cfg(feature = "bonsai-pq")]
    {
        let seed =
            db_handling::zcash::bip39_seed(seed_phrase).map_err(|e| ErrorDisplayed::Str {
                s: format!("Failed to derive Bonsai key: {e}"),
            })?;
        let pk = bonsai_pq::public_key(seed.as_bytes(), index).map_err(displayed)?;
        encode_bonsai_lookup(&pk, false)
    }
    #[cfg(not(feature = "bonsai-pq"))]
    {
        let _ = (seed_phrase, index);
        Err(feature_off())
    }
}

/// Revision 2 lookup string for one Bonsai key. Testnet is `tutest`.
/// The `tu` string is covered by tests; the wallet key screen does not ask for it.
#[cfg(feature = "bonsai-pq")]
fn encode_bonsai_lookup(public_key: &[u8], mainnet: bool) -> Result<String, ErrorDisplayed> {
    let key = copy_array(public_key, "public key")?;
    let commitment = bonsai_pq::script_commitment(&key);
    let network = if mainnet {
        zcash_protocol::consensus::NetworkType::Main
    } else {
        zcash_protocol::consensus::NetworkType::Test
    };
    Ok(zcash_address::unified::pq_lookup::encode(
        network,
        zcash_address::unified::PqReceiver::new(
            zcash_address::unified::PqScheme::Bonsai,
            commitment,
        ),
    ))
}

pub fn bonsai_verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    #[cfg(feature = "bonsai-pq")]
    {
        bonsai_pq::verify(public_key, message, context, signature)
    }
    #[cfg(not(feature = "bonsai-pq"))]
    {
        let _ = (public_key, message, context, signature);
        false
    }
}

pub fn bonsai_verify_pq_spend(
    public_key: &[u8],
    network: BonsaiZcashNetwork,
    digest: &[u8],
    signature: &[u8],
) -> bool {
    #[cfg(feature = "bonsai-pq")]
    {
        bonsai_pq::verify(public_key, digest, network_context(network), signature)
    }
    #[cfg(not(feature = "bonsai-pq"))]
    {
        let _ = (public_key, network, digest, signature);
        false
    }
}

pub fn bonsai_sign_pq_spends(
    seed: &[u8],
    index: u32,
    network: BonsaiZcashNetwork,
    inputs: &[BonsaiPqInput],
    counter_dir: &str,
    ceiling: u64,
) -> Result<BonsaiPqSignatures, ErrorDisplayed> {
    #[cfg(feature = "bonsai-pq")]
    {
        let parsed = inputs
            .iter()
            .map(parse_pq_input)
            .collect::<Result<Vec<_>, _>>()?;
        let signed = bonsai_pq::sign_pq_spends(
            seed,
            index,
            to_network(network),
            &parsed,
            std::path::Path::new(counter_dir),
            ceiling,
        )
        .map_err(displayed)?;
        Ok(BonsaiPqSignatures {
            signatures: signed.signatures,
            count_used: signed.count_used,
            budget_warning: signed.budget_warning,
        })
    }
    #[cfg(not(feature = "bonsai-pq"))]
    {
        let _ = (seed, index, network, inputs, counter_dir, ceiling);
        Err(feature_off())
    }
}

/// Fountain-encode bare signatures with the signed-PCZT redundancy.
pub fn bonsai_pq_signatures_ur(
    signatures: &[u8],
    max_fragment_len: u32,
) -> Result<Vec<String>, ErrorDisplayed> {
    if signatures.is_empty() || !signatures.len().is_multiple_of(SIGNATURE_LEN) {
        return Err(ErrorDisplayed::Str {
            s: "bonsai input: signatures".to_string(),
        });
    }
    if signatures.len() / SIGNATURE_LEN > MAX_PQ_INPUTS {
        return Err(ErrorDisplayed::Str {
            s: "bonsai input: pq inputs".to_string(),
        });
    }
    let mut cbor = Vec::with_capacity(signatures.len() + 5);
    super::cbor_bstr_into(&mut cbor, signatures);
    if max_fragment_len == 0 || cbor.len() <= max_fragment_len as usize {
        return Ok(vec![ur::ur::encode(&cbor, &ur::Type::Custom(PQ_SIG_UR))]);
    }
    let mut encoder =
        ur::ur::Encoder::new(&cbor, max_fragment_len as usize, PQ_SIG_UR).map_err(|e| {
            ErrorDisplayed::Str {
                s: format!("Failed to create UR encoder: {e:?}"),
            }
        })?;
    let total_parts = (encoder.fragment_count() * 13).div_ceil(10);
    let mut parts = Vec::with_capacity(total_parts);
    for _ in 0..total_parts {
        parts.push(encoder.next_part().map_err(|e| ErrorDisplayed::Str {
            s: format!("Failed to encode UR part: {e:?}"),
        })?);
    }
    Ok(parts)
}

#[cfg(feature = "bonsai-pq")]
fn to_network(network: BonsaiZcashNetwork) -> bonsai_pq::ZcashNetwork {
    match network {
        BonsaiZcashNetwork::Main => bonsai_pq::ZcashNetwork::Main,
        BonsaiZcashNetwork::Test => bonsai_pq::ZcashNetwork::Test,
        BonsaiZcashNetwork::Regtest => bonsai_pq::ZcashNetwork::Regtest,
    }
}

#[cfg(feature = "bonsai-pq")]
fn network_context(network: BonsaiZcashNetwork) -> &'static [u8] {
    to_network(network).signing_context()
}

#[cfg(feature = "bonsai-pq")]
fn parse_pq_input(input: &BonsaiPqInput) -> Result<bonsai_pq::PqInput, ErrorDisplayed> {
    Ok(bonsai_pq::PqInput {
        pq_input_index: input.pq_input_index,
        digest: copy_array(&input.digest, "digest")?,
        public_key: copy_array(&input.public_key, "public key")?,
    })
}

#[cfg(feature = "bonsai-pq")]
fn copy_array<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], ErrorDisplayed> {
    if bytes.len() != N {
        return Err(ErrorDisplayed::Str {
            s: format!("bonsai input: {what}"),
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    Ok(out)
}

#[cfg(feature = "bonsai-pq")]
fn displayed(err: bonsai_pq::BonsaiError) -> ErrorDisplayed {
    ErrorDisplayed::Str { s: err.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceilings_stay_readable() {
        assert_eq!(bonsai_hard_stop(), 1 << 20);
        assert_eq!(bonsai_warn_at(), 1 << 19);
    }

    /// The PQ spend context, commitment hash, body, and unlock script must match
    /// `zakura-transparent` 7.0.0 directly, so we cannot drift from consensus.
    #[cfg(feature = "bonsai-pq")]
    #[test]
    fn signing_contexts_and_spend_match_zakura_transparent() {
        use std::convert::TryInto;
        use zcash_transparent::pq::output::{commitment_to, PqOutput, SIGNING_CONTEXT};
        use zcash_transparent::pq::{single_key, ParameterSet};

        for ours in [
            bonsai_pq::ZcashNetwork::Main,
            bonsai_pq::ZcashNetwork::Test,
            bonsai_pq::ZcashNetwork::Regtest,
        ] {
            assert_eq!(ours.signing_context(), SIGNING_CONTEXT);
        }

        let seed = [0x11u8; 64];
        let pk = bonsai_pq::public_key(&seed, 0).unwrap();
        let body = bonsai_pq::single_key_body(&pk);
        let upstream_body = single_key::body(ParameterSet::Bonsai, &pk).unwrap();
        assert_eq!(body.as_slice(), upstream_body.0.as_slice());
        let commitment = bonsai_pq::script_commitment(&pk);
        assert_eq!(commitment, commitment_to(&body));
        assert_eq!(
            commitment,
            single_key::commitment(ParameterSet::Bonsai, &pk).unwrap()
        );

        let spend_dir = std::env::temp_dir().join(format!(
            "bonsai-ffi-verify-spend-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let digest = [0x42u8; 32];
        let signed = bonsai_pq::sign_pq_spends(
            &seed,
            0,
            bonsai_pq::ZcashNetwork::Test,
            &[bonsai_pq::PqInput {
                pq_input_index: 0,
                digest,
                public_key: pk,
            }],
            &spend_dir,
            1,
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&spend_dir);
        let sig: [u8; SIGNATURE_LEN] = signed.signatures.as_slice().try_into().unwrap();
        let unlock = bonsai_pq::single_key_unlock(&sig, &body).unwrap();
        let output = PqOutput::committing_to(ParameterSet::Bonsai, &upstream_body).unwrap();
        let spend = output.authenticate_spend(&unlock).unwrap();
        assert_eq!(spend.body(), body.as_slice());
        assert_eq!(spend.sig_op_count(), 1);
        assert!(zcash_transparent::pq::verify(
            ParameterSet::Bonsai,
            &pk,
            &digest,
            SIGNING_CONTEXT,
            &sig
        )
        .is_ok());
    }

    #[cfg(not(feature = "bonsai-pq"))]
    #[test]
    fn feature_off_fails_closed() {
        assert!(!bonsai_pq_available());
        assert!(!bonsai_verify(&[0; 40], b"m", b"ctx", &[0; 8]));
        let err = bonsai_public_key(&[0; 64], 0).unwrap_err();
        match err {
            ErrorDisplayed::Str { s } => assert_eq!(s, FEATURE_OFF),
            other => panic!("unexpected {:?}", other),
        }
        let err = bonsai_signature_count("/tmp").unwrap_err();
        match err {
            ErrorDisplayed::Str { s } => assert_eq!(s, FEATURE_OFF),
            other => panic!("unexpected {:?}", other),
        }
        let err = bonsai_restore_count("/tmp", 1).unwrap_err();
        match err {
            ErrorDisplayed::Str { s } => assert_eq!(s, FEATURE_OFF),
            other => panic!("unexpected {:?}", other),
        }
        let err = bonsai_receiver(&[0; 40]).unwrap_err();
        match err {
            ErrorDisplayed::Str { s } => assert_eq!(s, FEATURE_OFF),
            other => panic!("unexpected {:?}", other),
        }
        let err = bonsai_testnet_address("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0)
            .unwrap_err();
        match err {
            ErrorDisplayed::Str { s } => assert_eq!(s, FEATURE_OFF),
            other => panic!("unexpected {:?}", other),
        }
        assert!(!bonsai_verify_pq_spend(
            &[0; 40],
            BonsaiZcashNetwork::Main,
            &[0; 32],
            &[0; 8]
        ));
        let err = bonsai_sign_pq_spends(&[0; 64], 0, BonsaiZcashNetwork::Main, &[], "/tmp", 1)
            .unwrap_err();
        match err {
            ErrorDisplayed::Str { s } => assert_eq!(s, FEATURE_OFF),
            other => panic!("unexpected {:?}", other),
        }
    }

    #[cfg(feature = "bonsai-pq")]
    #[test]
    fn feature_on_signs_one_pq_spend() {
        assert!(bonsai_pq_available());
        assert_eq!(bonsai_hard_stop(), bonsai_pq::HARD_STOP);
        assert_eq!(bonsai_warn_at(), bonsai_pq::WARN_AT);
        let seed = [0x11u8; 64];
        let pk = bonsai_public_key(&seed, 0).unwrap();
        assert_eq!(pk.len(), 40);
        let spend_dir = std::env::temp_dir().join(format!(
            "bonsai-ffi-spend-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let digest = vec![9u8; 32];
        let spent = bonsai_sign_pq_spends(
            &seed,
            0,
            BonsaiZcashNetwork::Regtest,
            &[BonsaiPqInput {
                pq_input_index: 0,
                digest: digest.clone(),
                public_key: pk.clone(),
            }],
            spend_dir.to_str().unwrap(),
            1,
        )
        .unwrap();
        assert_eq!(spent.signatures.len(), SIGNATURE_LEN);
        assert!(bonsai_verify_pq_spend(
            &pk,
            BonsaiZcashNetwork::Regtest,
            &digest,
            &spent.signatures
        ));
        let mut wrong_digest = digest.clone();
        wrong_digest[0] ^= 1;
        assert!(!bonsai_verify_pq_spend(
            &pk,
            BonsaiZcashNetwork::Regtest,
            &wrong_digest,
            &spent.signatures
        ));
        assert_eq!(
            bonsai_signature_count(spend_dir.to_str().unwrap()).unwrap(),
            1
        );
        let mut key = [0u8; 40];
        key.copy_from_slice(&pk);
        assert_eq!(
            bonsai_receiver(&pk).unwrap(),
            bonsai_pq::receiver_data(&key).to_vec()
        );
        assert!(bonsai_receiver(&[0; 39]).is_err());
        assert_eq!(
            bonsai_restore_count(spend_dir.to_str().unwrap(), 0).unwrap(),
            1
        );
        assert_eq!(
            bonsai_restore_count(spend_dir.to_str().unwrap(), 4).unwrap(),
            4
        );
        let _ = std::fs::remove_dir_all(spend_dir);
    }

    #[test]
    fn pq_signatures_use_the_pczt_fountain() {
        let one = vec![0x11u8; SIGNATURE_LEN];
        let four = vec![0x22u8; SIGNATURE_LEN * 4];
        let one_parts = bonsai_pq_signatures_ur(&one, 200).unwrap();
        let four_parts = bonsai_pq_signatures_ur(&four, 200).unwrap();
        let one_wide = bonsai_pq_signatures_ur(&one, 500).unwrap();
        let four_wide = bonsai_pq_signatures_ur(&four, 500).unwrap();
        assert!(one_parts
            .iter()
            .all(|part| part.starts_with("ur:zcash-pq-sig/")));
        assert_eq!(unwrap_ur(&one_parts), one);
        assert_eq!(unwrap_ur(&four_parts), four);
        // 200 and 500 are the animated-QR sizes the Zcash UR path documents.
        // 1.3× redundancy matches encode_signed_pczt_ur.
        assert_eq!(
            (
                one_parts.len(),
                four_parts.len(),
                one_wide.len(),
                four_wide.len()
            ),
            (52, 205, 21, 82)
        );
        // One part, then the next, every few hundred milliseconds.
        // QrPlaybackSpeed defaults to 350 and stays inside 60..=700.
        const PLAYBACK_MS: usize = 350;
        assert!((200..500).contains(&PLAYBACK_MS));
        assert!((60..=700).contains(&PLAYBACK_MS));
        assert!(one_parts.len() * PLAYBACK_MS < 60_000);
        let forty = vec![0x33u8; SIGNATURE_LEN * MAX_PQ_INPUTS];
        let forty_parts = bonsai_pq_signatures_ur(&forty, 200).unwrap();
        assert_eq!(forty_parts.len(), 2032);
        assert_eq!(unwrap_ur(&forty_parts), forty);
        assert!(bonsai_pq_signatures_ur(&[], 200).is_err());
        assert!(bonsai_pq_signatures_ur(&[0; SIGNATURE_LEN - 1], 200).is_err());
    }

    /// ZIP worked example. The wallet key screen encodes this commitment as `tutest`.
    #[cfg(feature = "bonsai-pq")]
    #[test]
    fn zip_key_encodes_a_tutest_lookup() {
        const ZIP_BODY: &str =
            "28c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07ba";
        const ZIP_COMMITMENT: &str =
            "40ea1dc25507b3479d9b268a47f3fd5b69abab599f6291780fb799d9ea5f1303";
        let body = hex::decode(ZIP_BODY).unwrap();
        let mut key = [0u8; 40];
        key.copy_from_slice(&body[1..41]);
        let address = encode_bonsai_lookup(&key, false).unwrap();
        assert!(address.starts_with("tutest1"), "{}", address);
        let parsed = zcash_address::unified::pq_lookup::parse(
            &address,
            zcash_protocol::consensus::NetworkType::Test,
        )
        .unwrap();
        assert_eq!(parsed.scheme(), zcash_address::unified::PqScheme::Bonsai);
        assert_eq!(parsed.canonical(), address);
        assert_eq!(hex::encode(parsed.commitment()), ZIP_COMMITMENT);
        let mainnet = encode_bonsai_lookup(&key, true).unwrap();
        assert!(mainnet.starts_with("tu1"), "{}", mainnet);
        assert!(!mainnet.contains("tutest"));
    }

    #[cfg(feature = "bonsai-pq")]
    #[test]
    fn testnet_wallet_key_is_the_derived_tutest_address() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = db_handling::zcash::bip39_seed(phrase).unwrap();
        let pk = bonsai_pq::public_key(seed.as_bytes(), 0).unwrap();
        let expected = encode_bonsai_lookup(&pk, false).unwrap();
        let address = bonsai_testnet_address(phrase, 0).unwrap();
        assert_eq!(address, expected);
        assert!(address.starts_with("tutest1"), "{}", address);
        let parsed = zcash_address::unified::pq_lookup::parse(
            &address,
            zcash_protocol::consensus::NetworkType::Test,
        )
        .unwrap();
        assert_eq!(parsed.commitment(), &bonsai_pq::script_commitment(&pk));
    }

    fn unwrap_ur(parts: &[String]) -> Vec<u8> {
        let cbor = crate::ur_message(parts).unwrap();
        crate::parse_cbor_bytes(&cbor).unwrap().0
    }
}
