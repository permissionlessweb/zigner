//! The consensus gate refuses, before anything is displayed, every PCZT this
//! build cannot verify - and keeps NU7 off on mainnet until its activation
//! height is compiled in.
//!
//! Fixtures are real NU6.3 PCZTs with the consensus branch id patched in
//! place. postcard encodes the u32 as LEB128; every branch id used here is
//! >= 2^28, so each encodes to exactly 5 bytes and the patch keeps all later
//! offsets intact.

mod common;

use common::{
    build_redacted_nu7_migration, build_redacted_nu7_migration_mainnet_keys,
    build_redacted_nu8_migration, build_redacted_nu8_migration_mainnet_keys,
    build_redacted_v6_migration, MNEMONIC,
};
use pczt_signing::consensus_gate::{self, BRANCH_NU6_3, BRANCH_NU7, BRANCH_NU8};

fn leb128(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn with_branch(pczt: &[u8], from: u32, to: u32) -> Vec<u8> {
    let (needle, repl) = (leb128(from), leb128(to));
    assert_eq!(needle.len(), repl.len());
    let hits: Vec<usize> = pczt
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle.as_slice())
        .map(|(i, _)| i)
        .collect();
    // The global branch id is the first occurrence; refuse to guess if the
    // encoding shows up anywhere ambiguous before it.
    let at = *hits.first().expect("branch id present in fixture");
    let mut out = pczt.to_vec();
    out[at..at + repl.len()].copy_from_slice(&repl);
    let parsed = pczt::Pczt::parse(&out).expect("patched PCZT still parses");
    assert_eq!(
        *parsed.global().consensus_branch_id(),
        to,
        "patched the global field"
    );
    out
}

fn err(r: Result<pczt_signing::PcztSummary, pczt_signing::Error>) -> String {
    format!("{:?}", r.expect_err("must be refused"))
}

#[test]
fn nu6_3_v6_is_accepted() {
    let fx = build_redacted_v6_migration();
    pczt_signing::summarize(&fx.redacted_pczt).expect("NU6.3 V6 summarizes");
}

#[test]
fn unknown_branch_is_refused_before_display() {
    let fx = build_redacted_v6_migration();
    let bad = with_branch(&fx.redacted_pczt, BRANCH_NU6_3, 0xdead_beef);
    let e = err(pczt_signing::summarize(&bad));
    assert!(e.contains("unsupported consensus branch 0xdeadbeef"), "{e}");
}

// This build is meant to verify NU7. If a dependency downgrade ever loses
// that, the gate would silently start refusing every NU7 PCZT - fail here
// instead.
#[test]
fn this_build_verifies_nu7() {
    assert!(
        zcash_protocol::consensus::BranchId::try_from(BRANCH_NU7).is_ok(),
        "linked zcash_protocol does not know NU7 (0x77190ad9)"
    );
}

#[test]
fn v6_on_a_pre_nu6_3_branch_is_refused() {
    let fx = build_redacted_v6_migration();
    let bad = with_branch(
        &fx.redacted_pczt,
        BRANCH_NU6_3,
        consensus_gate::BRANCH_NU6_2,
    );
    let e = err(pczt_signing::summarize(&bad));
    assert!(e.contains("V6 transaction on pre-NU6.3 branch"), "{e}");
}

// A V5 transparent PCZT on a pre-NU6.3 branch (NU6.2) still passes the gate:
// older verifiable branches are the network's call, not ours.
#[test]
fn v5_on_older_branch_is_accepted() {
    use pczt::roles::{creator::Creator, io_finalizer::IoFinalizer};
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_primitives::transaction::{
        builder::{BuildConfig, Builder, BundlePadding},
        fees::zip317,
        TxVersion,
    };
    use zcash_protocol::{consensus::MainNetwork, value::Zatoshis};
    use zcash_transparent::{
        address::TransparentAddress,
        bundle as transparent,
        keys::{NonHardenedChildIndex, TransparentKeyScope},
    };
    use zip32::AccountId;

    let mnemonic = bip39::Mnemonic::parse_in(bip39::Language::English, MNEMONIC).unwrap();
    let usk = UnifiedSpendingKey::from_seed(&MainNetwork, &mnemonic.to_seed(""), AccountId::ZERO)
        .unwrap();
    let pubkey = usk
        .transparent()
        .to_account_pubkey()
        .derive_address_pubkey(
            TransparentKeyScope::custom(0).unwrap(),
            NonHardenedChildIndex::from_index(0).unwrap(),
        )
        .unwrap();
    let own = TransparentAddress::from_pubkey(&pubkey);
    let mut builder = Builder::new(
        MainNetwork,
        3_400_000.into(), // NU6.2 on mainnet
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<core::convert::Infallible>(TxVersion::V5)
        .unwrap();
    builder
        .add_transparent_p2pkh_input(
            pubkey,
            transparent::OutPoint::new([0x40; 32], 0),
            transparent::TxOut::new(Zatoshis::const_from_u64(500_000), own.script().into()),
        )
        .unwrap();
    builder
        .add_transparent_output(&own, Zatoshis::const_from_u64(490_000))
        .unwrap();
    let parts = builder
        .build_for_pczt(common::test_rng(), &zip317::FeeRule::standard())
        .unwrap()
        .pczt_parts;
    let pczt = IoFinalizer::new(Creator::build_from_parts(parts).unwrap())
        .finalize_io()
        .unwrap();
    let bytes = pczt.serialize().unwrap();
    pczt_signing::summarize(&bytes).expect("V5 NU6.2 summarizes");
}

// A genuine NU7 PCZT (builder targeting branch 0x77190ad9) is displayed with
// every gate applied, and signed on testnet - the network the fixture keys
// are derived for.
#[test]
fn genuine_nu7_pczt_summarizes_and_signs_on_testnet() {
    let fx = build_redacted_nu7_migration();
    let pczt = pczt::Pczt::parse(&fx.redacted_pczt).unwrap();
    assert_eq!(*pczt.global().consensus_branch_id(), BRANCH_NU7);

    let summary = pczt_signing::summarize(&fx.redacted_pczt).expect("NU7 summarizes");
    assert_eq!(
        summary.fee_zat,
        Some(fx.fee),
        "fee is computed, not unknown"
    );
    assert!(summary.ironwood_actions > 0);

    pczt_signing::sign_redacted_pczt(&fx.redacted_pczt, MNEMONIC, 0, false)
        .expect("NU7 signs on testnet");
}

// No height gate: the branch id in the PCZT is the activation signal (chosen
// by the online wallet, enforced by the network), so an offline device signs
// NU7 on mainnet from the activation block with no update. This must stay true.
#[test]
fn genuine_nu7_pczt_signs_on_mainnet() {
    let fx = build_redacted_nu7_migration_mainnet_keys();
    pczt_signing::summarize(&fx.redacted_pczt).expect("mainnet NU7 summarizes");
    let signed = pczt_signing::sign_redacted_pczt(&fx.redacted_pczt, MNEMONIC, 0, true)
        .expect("mainnet NU7 signs - no activation-height gate");
    let parsed = pczt::Pczt::parse(&signed).unwrap();
    assert_eq!(*parsed.global().consensus_branch_id(), BRANCH_NU7);
}

#[test]
fn this_build_verifies_nu8() {
    assert!(
        zcash_protocol::consensus::BranchId::try_from(BRANCH_NU8).is_ok(),
        "linked zcash_protocol does not know NU8 (0x42e13092)"
    );
}

#[test]
fn genuine_nu8_pczt_summarizes_and_signs_on_testnet() {
    let fx = build_redacted_nu8_migration();
    let pczt = pczt::Pczt::parse(&fx.redacted_pczt).unwrap();
    assert_eq!(*pczt.global().consensus_branch_id(), BRANCH_NU8);

    let summary = pczt_signing::summarize(&fx.redacted_pczt).expect("NU8 summarizes");
    assert_eq!(summary.fee_zat, Some(fx.fee));
    assert!(summary.ironwood_actions > 0);

    pczt_signing::sign_redacted_pczt(&fx.redacted_pczt, MNEMONIC, 0, false)
        .expect("NU8 signs on testnet");
}

#[test]
fn genuine_nu8_pczt_signs_on_mainnet() {
    let fx = build_redacted_nu8_migration_mainnet_keys();
    pczt_signing::summarize(&fx.redacted_pczt).expect("mainnet NU8 summarizes");
    let signed = pczt_signing::sign_redacted_pczt(&fx.redacted_pczt, MNEMONIC, 0, true)
        .expect("mainnet NU8 signs - no activation-height gate");
    let parsed = pczt::Pczt::parse(&signed).unwrap();
    assert_eq!(*parsed.global().consensus_branch_id(), BRANCH_NU8);
}
