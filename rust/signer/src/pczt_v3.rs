//! ZIP 374 PCZT v3 (NU8 V7 / PQ transparent + Ironwood) review and signing.
//!
//! Handled natively in the kernel (`signer`) rather than inside the stateless
//! `wasmi` module0 sandbox because Bonsai PQ transparent spends must persist a
//! monotonic signature counter on disk before any signature is released.
//! Both Ironwood -> PQ transparent (`tu1...`/`tutest1...`) and PQ transparent
//! -> Ironwood shielding ride the existing `ur:zigner-module` envelope
//! (`[0x53][0x04][0x03|0x05]`).

use std::convert::TryFrom;

use sha2::{Digest, Sha256};
use zcash_protocol::consensus::NetworkType;

use crate::{ErrorDisplayed, ModulePcztSummary, ModuleSigned, ZCASH_ACCOUNT_SEARCH};

const PRELUDE: u8 = 0x53;
const CRYPTO_ZCASH: u8 = 0x04;
const TX_SINGLE_FULL: u8 = 0x03;
const TX_SINGLE_COMPACT: u8 = 0x05;
const TX_SINGLE_COMPACT_RESPONSE: u8 = 0x07;
const COMPACT_VERSION: &str = "1";
const POOL_IRONWOOD: u8 = 1;
const PCZT_V3_MAGIC: &[u8; 8] = b"PCZT\x03\x00\x00\x00";

fn err(s: impl Into<String>) -> ErrorDisplayed {
    ErrorDisplayed::Str { s: s.into() }
}

/// True when `payload` is a single Zcash module envelope carrying a PCZT v3 (`PCZT\x03\0\0\0`).
pub fn is_pczt_v3_envelope(payload: &[u8]) -> bool {
    payload.len() >= 3 + PCZT_V3_MAGIC.len()
        && payload[0] == PRELUDE
        && payload[1] == CRYPTO_ZCASH
        && matches!(payload[2], TX_SINGLE_FULL | TX_SINGLE_COMPACT)
        && &payload[3..3 + PCZT_V3_MAGIC.len()] == PCZT_V3_MAGIC
}

fn unwrap_envelope(payload: &[u8]) -> Result<(bool, &[u8]), ErrorDisplayed> {
    if !is_pczt_v3_envelope(payload) {
        return Err(err("not a PCZT v3 module request"));
    }
    Ok((payload[2] == TX_SINGLE_COMPACT, &payload[3..]))
}

/// Parse a PCZT v3 offline by checking `coin_type` against Mainnet then Testnet,
/// and enforce Zigner's consensus/display rules (NU8 branch, no Sapling).
fn parse_checked(raw: &[u8]) -> Result<(pczt::v3::Pczt, bool), ErrorDisplayed> {
    let (pczt, mainnet) = match pczt::v3::Pczt::parse_on_device(raw, NetworkType::Main) {
        Ok(p) => (p, true),
        Err(pczt::v3::Error::WrongNetwork) => {
            let p = pczt::v3::Pczt::parse_on_device(raw, NetworkType::Test)
                .map_err(|e| err(format!("PCZT v3 parse failed: {e:?}")))?;
            (p, false)
        }
        Err(e) => return Err(err(format!("PCZT v3 parse failed: {e:?}"))),
    };

    let branch = pczt.global().consensus_branch_id();
    if branch != crate::zcash_consensus_gate::BRANCH_NU8 {
        return Err(err(format!(
            "unsupported v7 consensus branch {branch:#010x} - refusing to display or sign it"
        )));
    }
    if pczt.has_sapling() {
        return Err(err(
            "Transaction contains a Sapling component, which Zigner cannot display - refusing to sign it",
        ));
    }
    Ok((pczt, mainnet))
}

fn format_pq_output_label(network: NetworkType, scheme_byte: u8, commitment: &[u8; 32]) -> String {
    let scheme = zcash_address::unified::PqScheme::from_byte(scheme_byte);
    let addr = zcash_address::unified::pq_lookup::encode(
        network,
        zcash_address::unified::PqReceiver::new(scheme, *commitment),
    );
    format!("pq-transparent:{addr}")
}

/// Verify and summarize a V7 PCZT v3 envelope for the confirmation screen.
pub fn summarize_v3_envelope(payload: &[u8]) -> Result<Vec<ModulePcztSummary>, ErrorDisplayed> {
    let (_compact, raw) = unwrap_envelope(payload)?;
    let (pczt, mainnet) = parse_checked(raw)?;
    let network = if mainnet {
        NetworkType::Main
    } else {
        NetworkType::Test
    };

    // Verifies every shielded output commitment, cv_net, value balance, and v7 rules.
    let review = pczt
        .review_shielded()
        .map_err(|e| err(format!("PCZT v3 review failed: {e:?}")))?;

    let fee_zat = pczt
        .fee()
        .map_err(|e| err(format!("PCZT v3 fee invalid: {e:?}")))?
        .into_u64();

    let mut output_lines = Vec::new();
    for out in pczt.transparent().outputs() {
        let raw_script = zcash_transparent::address::Script::from(out.script_pubkey());
        let script_hex = hex::encode(&raw_script.0 .0);
        output_lines.push(format!("t-script:{script_hex}={}", out.value().into_u64()));
    }
    for out in pczt.pq_transparent().outputs() {
        let txout = out.txout();
        let label = format_pq_output_label(network, txout.scheme(), txout.commitment());
        output_lines.push(format!("{label}={}", txout.value().into_u64()));
    }
    for action in &review.orchard {
        let val = action.output_value.into_u64();
        if val > 0 {
            output_lines.push(format!("orchard:{}={val}", hex::encode(action.recipient)));
        }
    }
    for action in &review.ironwood {
        let val = action.output_value.into_u64();
        if val > 0 {
            output_lines.push(format!("ironwood:{}={val}", hex::encode(action.recipient)));
        }
    }

    let transparent_inputs =
        (pczt.transparent().inputs().len() + pczt.pq_transparent().inputs().len()) as u32;

    Ok(vec![ModulePcztSummary {
        orchard_actions: review.orchard.len() as u32,
        ironwood_actions: review.ironwood.len() as u32,
        transparent_inputs,
        fee_zat: Some(fee_zat),
        output_lines,
        is_delegation: false,
    }])
}

fn encode_full_response(req_pczt: &[u8], signed_pczt: &[u8]) -> Vec<u8> {
    let digest = Sha256::digest(req_pczt);
    let mut out = Vec::with_capacity(3 + 32 + 4 + signed_pczt.len());
    out.push(PRELUDE);
    out.push(CRYPTO_ZCASH);
    out.push(TX_SINGLE_FULL);
    out.extend_from_slice(&digest);
    out.extend_from_slice(&(signed_pczt.len() as u32).to_le_bytes());
    out.extend_from_slice(signed_pczt);
    out
}

fn encode_compact_single_response(contribs: &[(u8, u32, [u8; 64])]) -> Vec<u8> {
    let ver = COMPACT_VERSION.as_bytes();
    let mut out = Vec::with_capacity(3 + 1 + ver.len() + 2 + contribs.len() * 69);
    out.push(PRELUDE);
    out.push(CRYPTO_ZCASH);
    out.push(TX_SINGLE_COMPACT_RESPONSE);
    out.push(ver.len() as u8);
    out.extend_from_slice(ver);
    out.extend_from_slice(&(contribs.len() as u16).to_le_bytes());
    for (pool, idx, sig) in contribs {
        out.push(*pool);
        out.extend_from_slice(&idx.to_le_bytes());
        out.extend_from_slice(sig);
    }
    out
}

/// Sign a verified V7 PCZT v3 envelope (Ironwood spends and/or Bonsai PQ transparent inputs).
pub fn sign_v3_envelope(
    payload: &[u8],
    seed_phrase: &str,
    account_hint: u32,
    counter_dir: Option<&str>,
) -> Result<ModuleSigned, ErrorDisplayed> {
    let (compact, raw) = unwrap_envelope(payload)?;
    let (mut pczt, mainnet) = parse_checked(raw)?;

    // Re-run full verification before touching any signing key.
    let review = pczt
        .review_shielded()
        .map_err(|e| err(format!("PCZT v3 review failed: {e:?}")))?;
    let needs_orchard = review.orchard.iter().any(|a| a.alpha.is_some());
    let needs_ironwood = review.ironwood.iter().any(|a| a.alpha.is_some());
    let needs_pq = !pczt.pq_transparent().inputs().is_empty();
    let needs_legacy_t = !pczt.transparent().inputs().is_empty();

    if needs_legacy_t {
        return Err(err(
            "V7 PCZT with legacy transparent inputs is not supported on this signer yet",
        ));
    }
    if compact && (needs_pq || needs_orchard) {
        return Err(err("this V7 PCZT requires a full (0x03) PCZT response"));
    }

    let seed = db_handling::zcash::bip39_seed(seed_phrase)
        .map_err(|e| err(format!("Failed to derive seed: {e}")))?;
    let seed_bytes = seed.as_bytes();
    let coin_type: u32 = if mainnet { 133 } else { 1 };
    let account_order = |hint: u32| {
        std::iter::once(hint).chain((0..ZCASH_ACCOUNT_SEARCH).filter(move |&a| a != hint))
    };

    let mut total_signed: usize = 0;

    // 1. Sign Orchard / Ironwood spends with whichever ZIP-32 account owns them.
    if needs_orchard || needs_ironwood {
        for account in account_order(account_hint) {
            let Ok(acct_id) = zip32::AccountId::try_from(account) else {
                continue;
            };
            let Ok(sk) =
                orchard::keys::SpendingKey::from_zip32_seed(seed_bytes, coin_type, acct_id)
            else {
                continue;
            };
            let ask = orchard::keys::SpendAuthorizingKey::from(&sk);
            let mut signed_here = 0usize;
            if needs_orchard {
                signed_here += pczt
                    .sign_orchard(&ask)
                    .map_err(|e| err(format!("sign_orchard failed: {e:?}")))?;
            }
            if needs_ironwood {
                signed_here += pczt
                    .sign_ironwood(&ask)
                    .map_err(|e| err(format!("sign_ironwood failed: {e:?}")))?;
            }
            if signed_here > 0 {
                total_signed += signed_here;
                break;
            }
        }
    }

    // 2. Sign Bonsai PQ transparent inputs with durable monotonic counter persistence.
    if needs_pq {
        #[cfg(not(feature = "bonsai-pq"))]
        {
            let _ = counter_dir;
            return Err(err("bonsai-pq feature is not compiled in"));
        }
        #[cfg(feature = "bonsai-pq")]
        {
            let dir = counter_dir
                .filter(|d| !d.trim().is_empty())
                .ok_or_else(|| {
                    err("Bonsai counter directory is required to sign PQ transparent inputs")
                })?;
            let bonsai_net = if mainnet {
                bonsai_pq::ZcashNetwork::Main
            } else {
                bonsai_pq::ZcashNetwork::Test
            };

            let mut pq_signed = 0usize;
            pczt.sign_bonsai(|req| -> Result<Option<Vec<u8>>, ErrorDisplayed> {
                let target_pk: [u8; bonsai_pq::PUBLIC_KEY_LEN] =
                    TryFrom::try_from(req.public_key())
                        .map_err(|_| err("invalid PQ input public key length"))?;
                let matched_account = account_order(account_hint).find(|&a| {
                    bonsai_pq::public_key(seed_bytes, a)
                        .map(|pk| pk == target_pk)
                        .unwrap_or(false)
                });
                let Some(acct) = matched_account else {
                    return Ok(None);
                };
                let input = bonsai_pq::PqInput {
                    pq_input_index: req.pq_input() as u32,
                    digest: *req.digest(),
                    public_key: target_pk,
                };
                // Scope each Bonsai public key to its own counter directory;
                // ensure only the parent exists so bonsai_pq distinguishes a
                // fresh key (absent leaf dir) from a lost counter (empty leaf dir).
                let parent = std::path::Path::new(dir);
                std::fs::create_dir_all(parent)
                    .map_err(|e| err(format!("create bonsai counter parent dir: {e}")))?;
                let key_dir = parent.join(hex::encode(&target_pk[..16]));
                let signed = bonsai_pq::sign_pq_spends(
                    seed_bytes,
                    acct,
                    bonsai_net,
                    &[input],
                    &key_dir,
                    bonsai_pq::HARD_STOP,
                )
                .map_err(|e| err(format!("Bonsai PQ signing failed: {e}")))?;
                pq_signed += 1;
                Ok(Some(signed.signatures))
            })
            .map_err(|e| err(format!("PCZT v3 Bonsai signing failed: {e:?}")))?;
            total_signed += pq_signed;
        }
    }

    if total_signed == 0 {
        return Err(err(format!(
            "authorized no action - none of this seed's first {ZCASH_ACCOUNT_SEARCH} zcash accounts owns the spends (wrong wallet or account)"
        )));
    }

    let response = if compact {
        let mut contribs: Vec<(u8, u32, [u8; 64])> = Vec::new();
        if let Some(bundle) = pczt
            .ironwood_bundle()
            .map_err(|e| err(format!("ironwood_bundle: {e:?}")))?
        {
            for (idx, action) in bundle.actions().iter().enumerate() {
                if let Some(sig) = action.spend().spend_auth_sig().as_ref() {
                    let sig_bytes: [u8; 64] = sig.into();
                    contribs.push((POOL_IRONWOOD, idx as u32, sig_bytes));
                }
            }
        }
        encode_compact_single_response(&contribs)
    } else {
        encode_full_response(raw, &pczt.serialize())
    };

    Ok(ModuleSigned { response, mainnet })
}

#[cfg(all(test, feature = "bonsai-pq"))]
mod tests {
    use super::*;

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn nu8_local_network(mainnet: bool) -> zcash_protocol::local_consensus::LocalNetwork {
        use zcash_protocol::consensus::BlockHeight;
        let _ = mainnet;
        zcash_protocol::local_consensus::LocalNetwork {
            overwinter: Some(BlockHeight::from_u32(1)),
            sapling: Some(BlockHeight::from_u32(1)),
            blossom: Some(BlockHeight::from_u32(1)),
            heartwood: Some(BlockHeight::from_u32(1)),
            canopy: Some(BlockHeight::from_u32(1)),
            nu5: Some(BlockHeight::from_u32(1)),
            nu6: Some(BlockHeight::from_u32(1)),
            nu6_1: Some(BlockHeight::from_u32(1)),
            nu6_2: Some(BlockHeight::from_u32(1)),
            nu6_3: Some(BlockHeight::from_u32(1)),
            nu7: Some(BlockHeight::from_u32(1)),
            nu8: Some(BlockHeight::from_u32(1)),
        }
    }

    fn test_ironwood_note(
        fvk: &orchard::keys::FullViewingKey,
        value: u64,
    ) -> (
        orchard::Note,
        orchard::tree::MerklePath,
        orchard::tree::Anchor,
    ) {
        use orchard::note::{NoteVersion, RandomSeed, Rho};
        use orchard::tree::{MerkleHashOrchard, MerklePath};
        use orchard::value::NoteValue;
        let rho = Rho::from_bytes(&[7u8; 32]).unwrap();
        let rseed = (0u8..=255)
            .find_map(|b| RandomSeed::from_bytes([b; 32], &rho).into_option())
            .expect("valid rseed");
        let note = orchard::Note::from_parts(
            fvk.address_at(0u32, orchard::keys::Scope::External),
            NoteValue::from_raw(value),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .unwrap();
        let path =
            MerklePath::from_parts(0, [MerkleHashOrchard::from_bytes(&[0; 32]).unwrap(); 32]);
        let anchor = path.root(note.commitment().into());
        (note, path, anchor)
    }

    #[test]
    fn ur_zcash_accounts_includes_bonsai_pubkey_key_5() {
        let exported = crate::export_zcash_fvk(TEST_MNEMONIC, 0, "Main", false).unwrap();
        assert!(exported.ur_string.starts_with("ur:zcash-accounts/"));
        let (_, cbor) = ur::ur::decode(&exported.ur_string).unwrap();
        let seed = db_handling::zcash::bip39_seed(TEST_MNEMONIC).unwrap();
        let expected_pk = bonsai_pq::public_key(seed.as_bytes(), 0).unwrap();
        // Verify CBOR key 5 (0x05, 0x58, 0x28, <40 bytes>) is present in the exported payload.
        let mut needle = vec![0x05, 0x58, 0x28];
        needle.extend_from_slice(&expected_pk);
        assert!(
            cbor.windows(needle.len()).any(|w| w == needle.as_slice()),
            "ur:zcash-accounts CBOR must embed Bonsai 40-byte pubkey under key 5"
        );
    }

    #[test]
    fn v7_ironwood_to_pq_pczt_summarizes_and_signs_compact_and_full() {
        use std::convert::Infallible;
        use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
        use zcash_primitives::transaction::fees::zip317;
        use zcash_primitives::transaction::TxVersion;
        use zcash_protocol::consensus::BlockHeight;
        use zcash_protocol::memo::MemoBytes;
        use zcash_protocol::value::Zatoshis;
        use zcash_transparent::pq::{single_key, ParameterSet};

        let seed = db_handling::zcash::bip39_seed(TEST_MNEMONIC).unwrap();
        // LocalNetwork uses NetworkType::Regtest -> coin_type = 1 (same as testnet).
        let sk = orchard::keys::SpendingKey::from_zip32_seed(
            seed.as_bytes(),
            1,
            zip32::AccountId::try_from(0u32).unwrap(),
        )
        .unwrap();
        let fvk = orchard::keys::FullViewingKey::from(&sk);
        let (note, path, anchor) = test_ironwood_note(&fvk, 1_000_000);

        let dest_pk = bonsai_pq::public_key(seed.as_bytes(), 1).unwrap();
        let dest_commitment = single_key::commitment(ParameterSet::Bonsai, &dest_pk).unwrap();
        let expected_dest_addr = zcash_address::unified::pq_lookup::encode(
            NetworkType::Test,
            zcash_address::unified::PqReceiver::new(
                zcash_address::unified::PqScheme::Bonsai,
                dest_commitment,
            ),
        );

        let params = nu8_local_network(false);
        let mut builder = Builder::new(
            params,
            BlockHeight::from_u32(12),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: Some(anchor),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        )
        .with_expiry_height(BlockHeight::from_u32(52));
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
        builder
            .add_ironwood_spend::<Infallible>(fvk.clone(), note, path)
            .unwrap();
        builder
            .add_transparent_pq_output::<Infallible>(
                ParameterSet::Bonsai,
                &dest_commitment,
                Zatoshis::const_from_u64(300_000),
            )
            .unwrap();
        builder
            .add_ironwood_output::<Infallible>(
                Some(fvk.to_ovk(orchard::keys::Scope::Internal)),
                fvk.address_at(0u32, orchard::keys::Scope::Internal),
                Zatoshis::const_from_u64(680_000),
                MemoBytes::empty(),
            )
            .unwrap();

        let rule = zip317::FeeRule::standard();
        let built = builder
            .build_for_pczt(rand010::rand_core::UnwrapErr(rand010::rngs::SysRng), &rule)
            .unwrap();
        let mut pczt =
            pczt::v3::Pczt::from_parts(built.pczt_parts, BlockHeight::from_u32(12)).unwrap();
        pczt.finalize_io().unwrap();
        let raw_pczt = pczt.serialize();

        // Compact request (0x05)
        let mut compact_req = vec![PRELUDE, CRYPTO_ZCASH, TX_SINGLE_COMPACT];
        compact_req.extend_from_slice(&raw_pczt);

        let summaries = crate::module_summarize_request(&[], &compact_req).unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].fee_zat, Some(20_000));
        assert_eq!(summaries[0].ironwood_actions, 2);
        assert!(
            summaries[0]
                .output_lines
                .iter()
                .any(|l| l == &format!("pq-transparent:{expected_dest_addr}=300000")),
            "summary must display verified PQ transparent recipient and amount: {:?}",
            summaries[0].output_lines
        );

        let signed_compact =
            crate::module_sign_request(&[], &compact_req, TEST_MNEMONIC, 0).unwrap();
        assert!(!signed_compact.mainnet);
        assert_eq!(
            &signed_compact.response[..3],
            &[PRELUDE, CRYPTO_ZCASH, TX_SINGLE_COMPACT_RESPONSE]
        );
        // Parse compact signature and apply back to retained PCZT v3
        let ver_len = signed_compact.response[3] as usize;
        let off = 4 + ver_len;
        let count = u16::from_le_bytes([
            signed_compact.response[off],
            signed_compact.response[off + 1],
        ]) as usize;
        assert!(count >= 1);
        let mut pos = off + 2;
        let mut retained = pczt::v3::Pczt::parse_on_device(&raw_pczt, NetworkType::Test).unwrap();
        for _ in 0..count {
            assert_eq!(signed_compact.response[pos], POOL_IRONWOOD);
            let idx = u32::from_le_bytes([
                signed_compact.response[pos + 1],
                signed_compact.response[pos + 2],
                signed_compact.response[pos + 3],
                signed_compact.response[pos + 4],
            ]) as usize;
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&signed_compact.response[pos + 5..pos + 69]);
            retained.apply_ironwood_signature(idx, sig).unwrap();
            pos += 69;
        }
        assert_eq!(pos, signed_compact.response.len());
    }

    #[cfg(feature = "bonsai-pq")]
    #[test]
    fn v7_pq_shielding_pczt_summarizes_signs_with_counter_and_combines() {
        use std::convert::Infallible;
        use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
        use zcash_primitives::transaction::fees::zip317;
        use zcash_primitives::transaction::v7::PqTxOut;
        use zcash_primitives::transaction::TxVersion;
        use zcash_protocol::consensus::BlockHeight;
        use zcash_protocol::memo::MemoBytes;
        use zcash_protocol::value::Zatoshis;
        use zcash_transparent::bundle::OutPoint;
        use zcash_transparent::pq::{single_key, ParameterSet};

        let seed = db_handling::zcash::bip39_seed(TEST_MNEMONIC).unwrap();
        let pk = bonsai_pq::public_key(seed.as_bytes(), 0).unwrap();
        let commitment = single_key::commitment(ParameterSet::Bonsai, &pk).unwrap();
        let sk = orchard::keys::SpendingKey::from_zip32_seed(
            seed.as_bytes(),
            1,
            zip32::AccountId::try_from(0u32).unwrap(),
        )
        .unwrap();
        let recipient = orchard::keys::FullViewingKey::from(&sk)
            .address_at(0u32, orchard::keys::Scope::External);

        let params = nu8_local_network(false);
        let mut builder = Builder::new(
            params,
            BlockHeight::from_u32(12),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: Some(orchard::tree::Anchor::empty_tree()),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        )
        .with_expiry_height(BlockHeight::from_u32(52));
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .unwrap();
        builder
            .add_transparent_pq_input_external::<Infallible>(
                &pk,
                OutPoint::new([0xaa; 32], 0),
                PqTxOut::new(
                    Zatoshis::const_from_u64(500_000),
                    ParameterSet::Bonsai,
                    commitment,
                ),
            )
            .unwrap();
        builder
            .add_ironwood_output::<Infallible>(
                None,
                recipient,
                Zatoshis::const_from_u64(440_000),
                MemoBytes::empty(),
            )
            .unwrap();

        let rule = zip317::FeeRule::standard();
        let built = builder
            .build_for_pczt(rand010::rand_core::UnwrapErr(rand010::rngs::SysRng), &rule)
            .unwrap();
        let mut pczt =
            pczt::v3::Pczt::from_parts(built.pczt_parts, BlockHeight::from_u32(12)).unwrap();
        pczt.finalize_io().unwrap();
        let raw_pczt = pczt.serialize();

        let mut full_req = vec![PRELUDE, CRYPTO_ZCASH, TX_SINGLE_FULL];
        full_req.extend_from_slice(&raw_pczt);

        let summaries = crate::module_summarize_request(&[], &full_req).unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].transparent_inputs, 1);
        assert_eq!(summaries[0].fee_zat, Some(60_000));
        assert!(summaries[0]
            .output_lines
            .iter()
            .any(|l| l.starts_with("ironwood:") && l.ends_with("=440000")));

        // Fails closed without a counter directory
        assert!(crate::module_sign_request(&[], &full_req, TEST_MNEMONIC, 0).is_err());

        // Succeeds with a durable counter directory and increments the per-key counter
        let dir = std::env::temp_dir().join(format!(
            "zigner-v7-pq-shield-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dir_str = dir.to_string_lossy().to_string();

        let signed =
            crate::module_sign_request_with_counter(&[], &full_req, TEST_MNEMONIC, 0, &dir_str)
                .unwrap();
        assert!(!signed.mainnet);
        let key_dir = dir.join(hex::encode(&pk[..16]));
        assert_eq!(bonsai_pq::read_count(&key_dir).unwrap(), 1);
        let _ = std::fs::remove_dir_all(&dir);

        // Unwrap prelude response and combine into retained PCZT v3, then finalize
        assert_eq!(
            &signed.response[..3],
            &[PRELUDE, CRYPTO_ZCASH, TX_SINGLE_FULL]
        );
        let len = u32::from_le_bytes([
            signed.response[35],
            signed.response[36],
            signed.response[37],
            signed.response[38],
        ]) as usize;
        let signed_bytes = &signed.response[39..39 + len];
        let retained = pczt::v3::Pczt::parse_on_device(&raw_pczt, NetworkType::Test).unwrap();
        let signed_pczt = pczt::v3::Pczt::parse_on_device(signed_bytes, NetworkType::Test).unwrap();
        let combined = retained.combine(signed_pczt).unwrap();
        let finalized = combined.finalize().unwrap();
        assert_eq!(finalized.pq_transparent().inputs().len(), 1);
        assert!(finalized.pq_transparent().inputs()[0]
            .input_script()
            .is_some());
    }
}
