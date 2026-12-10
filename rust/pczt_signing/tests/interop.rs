//! End-to-end interop: the wallet pipeline produces and redacts the PCZT,
//! THIS crate signs it as the cold signer, and the extractor turns the
//! result into a broadcastable transaction. This is the seam Keystone
//! occupies for zashi/vizor.
//!
//! The redaction is zafu's `redact_pczt_for_signer`, mirrored in
//! `tests/common/mod.rs` (see the note there on why it is no longer a
//! `zafu-wasm` dev-dependency).
//!
//! zakura 7 only constructs and proves protocol V3 bundles
//! (`ProtocolVersion::supports_proving` is V3-only, and
//! `ProvingKey::build` rejects `FixedPostNu6_2`). A NU6.2 / V5 orchard
//! payment can no longer be built here. This round-trip is therefore a V6
//! orchard shield in the NU6.3 window. The V5 wire encoding stays pinned
//! by `build_redacted_v5_send`, which does not prove.
//!
//! Slow test: builds the orchard proving key + one Halo2 proof.

mod common;

use common::{redact_pczt_for_signer, test_rng, MNEMONIC};
use pczt::{
    roles::{
        creator::Creator, io_finalizer::IoFinalizer, prover::Prover,
        spend_finalizer::SpendFinalizer, tx_extractor::TransactionExtractor,
    },
    Pczt,
};
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
};
use zcash_protocol::{consensus::MainNetwork, memo::MemoBytes, value::Zatoshis};
use zcash_transparent::{
    bundle as transparent,
    keys::{NonHardenedChildIndex, TransparentKeyScope},
};
use zip32::AccountId;

#[test]
fn wallet_produces_device_signs_wallet_extracts() {
    let params = MainNetwork;

    // The device seed owns the transparent input (m/44'/133'/0'/0/0).
    let mnemonic = bip39::Mnemonic::parse_in(bip39::Language::English, MNEMONIC).unwrap();
    let seed = mnemonic.to_seed("");
    let usk = UnifiedSpendingKey::from_seed(&params, &seed, AccountId::ZERO).unwrap();
    let scope = TransparentKeyScope::custom(0).unwrap();
    let child = NonHardenedChildIndex::from_index(0).unwrap();
    let t_pubkey = usk
        .transparent()
        .to_account_pubkey()
        .derive_address_pubkey(scope, child)
        .unwrap();

    let p2pkh = zcash_transparent::address::TransparentAddress::from_pubkey(&t_pubkey);
    let utxo = transparent::OutPoint::new([7u8; 32], 0);
    let coin = transparent::TxOut::new(Zatoshis::const_from_u64(1_000_000), p2pkh.script().into());

    // Both orchard outputs stay with this seed. Protocol V3 disables
    // cross-address transfers, so an output to a stranger cannot be built;
    // retained value has to be change this key owns. The device signs those
    // spends from the same mnemonic.
    let fvk = orchard::keys::FullViewingKey::from(usk.orchard());
    let recipient = fvk.to_ivk(orchard::keys::Scope::External).address_at(0u32);

    // ── wallet side: build ──
    // Target height sits in the NU6.3 window (mainnet NU6.3 = 3_428_143,
    // NU7 = 3_543_405), so the builder targets consensus branch Nu6_3 and
    // produces a TxVersion::V6 transaction with an `orchard_v3` bundle.
    // No ironwood anchor: this shield does not touch the ironwood pool.
    let mut builder = Builder::new(
        params,
        3_450_000.into(),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: Some(orchard::Anchor::empty_tree()),
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .add_transparent_p2pkh_input(t_pubkey, utxo, coin)
        .expect("add transparent input");
    builder
        .add_orchard_change_output::<zip317::FeeRule>(
            fvk.clone(),
            None,
            recipient,
            Zatoshis::const_from_u64(100_000),
            MemoBytes::empty(),
        )
        .expect("orchard change");
    builder
        .add_orchard_change_output::<zip317::FeeRule>(
            fvk,
            None,
            recipient,
            Zatoshis::const_from_u64(885_000),
            MemoBytes::empty(),
        )
        .expect("orchard change");

    let parts = builder
        .build_for_pczt(test_rng(), &zip317::FeeRule::standard())
        .expect("build_for_pczt")
        .pczt_parts;

    let pczt = Creator::build_from_parts(parts).expect("Creator");
    let pczt = IoFinalizer::new(pczt).finalize_io().expect("IoFinalizer");
    let pczt = Prover::new(pczt)
        .create_orchard_proof(
            &orchard::circuit::ProvingKey::build(
                orchard::circuit::OrchardCircuitVersion::PostNu6_3,
            )
            .expect("post-NU6.3 proving key"),
        )
        .expect("orchard prove")
        .finish();

    // ── wallet side: redact + ship over the airgap ──
    let redacted = redact_pczt_for_signer(pczt);
    let over_the_qr = redacted.serialize().expect("serialize redacted PCZT");
    // V6 always serializes as PCZT v2 (`serialize` skips v1 when
    // `tx_version` is V6). The v1 encoding for a V5 PCZT is pinned by
    // `build_redacted_v5_send`.
    assert_eq!(
        &over_the_qr[4..8],
        &[2, 0, 0, 0],
        "V6 PCZT uses the v2 encoding over the QR"
    );

    // ── device side: THIS crate, through the full QR envelope ──
    use pczt_signing::envelope::{self, RequestMessage, SignRequest};

    // Batch of two (same PCZT twice - proving is the expensive part and the
    // envelope/batch machinery is what's under test here).
    let batch_payload = envelope::encode_request(&SignRequest::Batch(vec![
        RequestMessage {
            id: b"m-1".to_vec(),
            pczt_bytes: over_the_qr.clone(),
        },
        RequestMessage {
            id: b"m-2".to_vec(),
            pczt_bytes: over_the_qr.clone(),
        },
    ]))
    .expect("encode batch");

    // Confirmation summaries: what the user would see on-device.
    let summaries = pczt_signing::summarize_request(&batch_payload).expect("summaries");
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].transparent_inputs, 1);
    assert!(summaries[0].orchard_actions >= 2);
    let orchard_total: u64 = summaries[0]
        .outputs
        .iter()
        .filter(|(l, _)| l.starts_with("orchard:"))
        .map(|(_, v)| v)
        .sum();
    assert_eq!(
        orchard_total, 985_000,
        "orchard output values visible for confirmation"
    );

    // COMPACT fall-back: the SAME transparent-input PCZT asked for via the
    // compact tx_types (0x06) must be refused loudly - the signatures-only
    // response cannot express secp256k1 input signatures, so the wallet must
    // resend with 0x03/0x04. Shielded-only sends and the Ironwood migration -
    // the flows compact exists for - never hit this.
    // One message: a batch may not repeat the same PCZT (that is refused
    // earlier, by the duplicate gate), and the transparent-input refusal is
    // per-message anyway.
    let compact_payload = envelope::encode_request_full(
        &SignRequest::Batch(vec![RequestMessage {
            id: b"m-1".to_vec(),
            pczt_bytes: over_the_qr.clone(),
        }]),
        true,
    )
    .expect("encode compact batch");
    let compact_err = pczt_signing::sign_request(&compact_payload, MNEMONIC, 0, true)
        .expect_err("compact must refuse transparent inputs");
    assert!(
        format!("{compact_err}").contains("transparent inputs"),
        "unexpected compact refusal reason: {compact_err}"
    );

    let response_payload =
        pczt_signing::sign_request(&batch_payload, MNEMONIC, 0, true).expect("device signs batch");

    // ── wallet side: parse response, verify Keystone-parity digests ──
    let responses = envelope::parse_response(&response_payload).expect("parse response");
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0].id, b"m-1");
    assert_eq!(responses[1].id, b"m-2");
    for r in &responses {
        assert_eq!(r.digest, envelope::integrity_digest(&r.signed_pczt));
    }
    let signed_bytes = responses[0].signed_pczt.clone();

    // ── wallet side: finalize + extract ──
    let signed = Pczt::parse(&signed_bytes).expect("signed PCZT parses");
    let finalized = SpendFinalizer::new(signed)
        .finalize_spends()
        .expect("SpendFinalizer - fails if the device did not actually sign");
    let tx = TransactionExtractor::new(finalized)
        .with_orchard(&orchard::circuit::VerifyingKey::build(
            orchard::circuit::OrchardCircuitVersion::PostNu6_3,
        ))
        .extract()
        .expect("extract broadcastable tx");
    let mut tx_bytes = Vec::new();
    tx.write(&mut tx_bytes).expect("serialize tx");

    assert!(tx_bytes.len() > 1000, "extracted tx suspiciously small");
    // v6 header: version 6 | 1<<31 little-endian
    assert_eq!(&tx_bytes[0..4], &[0x06, 0x00, 0x00, 0x80]);
}
