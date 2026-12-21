//! Test-only PCZT fixtures shaped like the compact requests zafu builds.
//!
//! Every fixture goes through one TestPcztBuilder: the same
//! zcash_primitives builder calls zafu's build_ironwood_send_pczt makes
//! (V6, add_ironwood_spend per selected note, a shielded or transparent
//! payment, ironwood change to the internal address), then zafu's signer
//! redaction and compact redaction. A test describes a transaction as a list
//! of TestPcztActions instead of hand-assembling bytes, so new action
//! formats are added once, as one more impl.

use super::{params, redact_for_signer, wallet_keys_at, NOTE_VALUE};
use orchard::keys::{FullViewingKey, Scope};
use orchard::note::{NoteVersion, RandomSeed, Rho};
use orchard::tree::{MerkleHashOrchard, MerklePath};
use pczt::roles::{creator::Creator, io_finalizer::IoFinalizer, redactor::Redactor};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
    TxVersion,
};
use zcash_protocol::{
    consensus::BlockHeight, local_consensus::LocalNetwork, memo::MemoBytes, value::Zatoshis,
};
use zcash_transparent::address::TransparentAddress;

type TxBuilder = Builder<LocalNetwork, ()>;

/// Shielded pool a note or output lives in. Ironwood is the NU6.3 pool zafu
/// spends from after NU6.3; Orchard is the pre-NU6.3 pool.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pool {
    Orchard,
    Ironwood,
}

/// What the builder knows while it adds actions.
struct Ctx<'a> {
    fvk: &'a FullViewingKey,
    spends: Vec<(Pool, orchard::Note, MerklePath)>,
}

/// One action format a PCZT can carry.
trait TestPcztAction {
    /// Adds this action to the transaction. payment is the resolved remainder.
    fn add(&self, b: &mut TxBuilder, cx: &Ctx, payment: u64) -> Result<(), String>;
    /// Pool and input value when this action spends a note.
    fn spend(&self) -> Option<(Pool, u64)> {
        None
    }
    /// Fixed output value this action pays out.
    fn fixed_out(&self) -> u64 {
        0
    }
    fn is_remainder(&self) -> bool {
        false
    }
}

fn note_at(fvk: &FullViewingKey, version: NoteVersion, rho_byte: u8, value: u64) -> orchard::Note {
    let rho = Rho::from_bytes(&[rho_byte; 32]).unwrap();
    let rseed = (0u8..=255)
        .find_map(|b| RandomSeed::from_bytes([b; 32], &rho).into_option())
        .expect("rseed");
    orchard::Note::from_parts(
        fvk.address_at(0u32, Scope::External),
        orchard::value::NoteValue::from_raw(value),
        rho,
        rseed,
        version,
    )
    .unwrap()
}

/// Witnesses for one or two notes placed at positions 0..n of one tree, so
/// every note proves the same anchor.
fn witnesses(notes: &[orchard::Note]) -> (Vec<MerklePath>, orchard::Anchor) {
    let zero = MerkleHashOrchard::from_bytes(&[0u8; 32]).unwrap();
    let cmxs: Vec<orchard::note::ExtractedNoteCommitment> =
        notes.iter().map(|n| n.commitment().into()).collect();
    let leaves: Vec<MerkleHashOrchard> = cmxs.iter().map(MerkleHashOrchard::from_cmx).collect();
    let paths: Vec<MerklePath> = (0..notes.len())
        .map(|i| {
            let mut auth = [zero; 32];
            if notes.len() == 2 {
                auth[0] = leaves[1 - i];
            }
            MerklePath::from_parts(i as u32, auth)
        })
        .collect();
    let anchor = paths[0].root(cmxs[0]);
    for (p, c) in paths.iter().zip(&cmxs) {
        assert_eq!(p.root(*c), anchor, "notes share one anchor");
    }
    (paths, anchor)
}

/// Spend of the index-th note of pool owned by the account.
struct Spend {
    pool: Pool,
    index: u8,
}

/// Shielded payment to an external address of the account.
struct ShieldedPayment {
    pool: Pool,
}

/// Shielded change back to the account's internal address.
struct Change(u64);

/// Transparent payment: P2PKH, or P2SH as a NEAR Intents deposit script.
struct TransparentPayment {
    p2sh: bool,
}

impl TestPcztAction for Spend {
    fn add(&self, b: &mut TxBuilder, cx: &Ctx, _: u64) -> Result<(), String> {
        let (_, note, path) = cx
            .spends
            .iter()
            .filter(|(p, _, _)| *p == self.pool)
            .nth(self.index as usize)
            .ok_or("missing spend")?;
        let r = match self.pool {
            Pool::Orchard => {
                b.add_orchard_spend::<zip317::FeeRule>(cx.fvk.clone(), *note, path.clone())
            }
            Pool::Ironwood => {
                b.add_ironwood_spend::<zip317::FeeRule>(cx.fvk.clone(), *note, path.clone())
            }
        };
        r.map_err(|e| format!("spend: {e:?}"))
    }
    fn spend(&self) -> Option<(Pool, u64)> {
        Some((self.pool, NOTE_VALUE))
    }
}

impl TestPcztAction for ShieldedPayment {
    fn add(&self, b: &mut TxBuilder, cx: &Ctx, payment: u64) -> Result<(), String> {
        let to = cx.fvk.address_at(1u32, Scope::External);
        let ovk = Some(cx.fvk.to_ovk(Scope::External));
        let value = Zatoshis::const_from_u64(payment);
        let memo = MemoBytes::empty();
        let r = match self.pool {
            Pool::Orchard => {
                b.add_orchard_change_output::<zip317::FeeRule>(cx.fvk.clone(), ovk, to, value, memo)
            }
            Pool::Ironwood => b.add_ironwood_output::<zip317::FeeRule>(ovk, to, value, memo),
        };
        r.map_err(|e| format!("shielded payment: {e:?}"))
    }
    fn is_remainder(&self) -> bool {
        true
    }
}

impl TestPcztAction for Change {
    fn add(&self, b: &mut TxBuilder, cx: &Ctx, _: u64) -> Result<(), String> {
        let to = cx.fvk.address_at(0u32, Scope::Internal);
        let ovk = Some(cx.fvk.to_ovk(Scope::Internal));
        let value = Zatoshis::const_from_u64(self.0);
        b.add_ironwood_output::<zip317::FeeRule>(ovk, to, value, MemoBytes::empty())
            .map_err(|e| format!("change: {e:?}"))
    }
    fn fixed_out(&self) -> u64 {
        self.0
    }
}

impl TestPcztAction for TransparentPayment {
    fn add(&self, b: &mut TxBuilder, _: &Ctx, payment: u64) -> Result<(), String> {
        let to = if self.p2sh {
            TransparentAddress::ScriptHash([0x22; 20])
        } else {
            TransparentAddress::PublicKeyHash([0x11; 20])
        };
        b.add_transparent_output(&to, Zatoshis::const_from_u64(payment))
            .map_err(|e| format!("transparent payment: {e:?}"))
    }
    fn is_remainder(&self) -> bool {
        true
    }
}

/// Change kept on a NEAR Intents deposit, as in the reported swap.
const DEPOSIT_CHANGE: u64 = 50_000;

/// Composes TestPcztActions into one compact PCZT for a ZIP 32 account.
pub(super) struct TestPcztBuilder {
    account: u32,
    actions: Vec<Box<dyn TestPcztAction>>,
    version: TxVersion,
}

impl TestPcztBuilder {
    pub(super) fn for_account(account: u32) -> Self {
        Self {
            account,
            actions: Vec::new(),
            version: TxVersion::V6,
        }
    }

    fn push(mut self, a: impl TestPcztAction + 'static) -> Self {
        self.actions.push(Box::new(a));
        self
    }

    /// Spends count Ironwood notes (1 or 2).
    pub(super) fn with_ironwood_spends(mut self, count: u8) -> Self {
        assert!((1..=2).contains(&count));
        for index in 0..count {
            self = self.push(Spend {
                pool: Pool::Ironwood,
                index,
            });
        }
        self
    }

    /// Spends one Orchard note.
    pub(super) fn with_orchard_spend(self) -> Self {
        self.push(Spend {
            pool: Pool::Orchard,
            index: 0,
        })
    }

    /// Pays the remainder to a shielded Ironwood recipient.
    pub(super) fn with_ironwood_payment(self) -> Self {
        self.push(ShieldedPayment {
            pool: Pool::Ironwood,
        })
    }

    /// Pays the remainder to a shielded Orchard recipient.
    pub(super) fn with_orchard_payment(self) -> Self {
        self.push(ShieldedPayment {
            pool: Pool::Orchard,
        })
    }

    /// Pays the remainder to a transparent P2PKH, or P2SH, address.
    pub(super) fn with_transparent_payment(self, p2sh: bool) -> Self {
        self.push(TransparentPayment { p2sh })
    }

    /// Keeps Ironwood change.
    pub(super) fn with_ironwood_change(self, value: u64) -> Self {
        self.push(Change(value))
    }

    /// A zafu shielded send: one Ironwood spend paid to a shielded recipient.
    pub(super) fn shielded_send(account: u32) -> Vec<u8> {
        Self::for_account(account)
            .with_ironwood_spends(1)
            .with_ironwood_payment()
            .build()
    }

    /// A pre-NU6.3 style shielded send: one Orchard spend paid to an Orchard
    /// recipient, as a V5 PCZT (NU6.3 disabled Orchard outputs).
    pub(super) fn orchard_send(account: u32) -> Vec<u8> {
        Self {
            version: TxVersion::V5,
            ..Self::for_account(account)
        }
        .with_orchard_spend()
        .with_orchard_payment()
        .build()
    }

    /// A zafu NEAR Intents deposit: notes Ironwood spends, a transparent
    /// P2PKH or P2SH deposit output, and Ironwood change.
    pub(super) fn near_deposit(account: u32, notes: u8, p2sh: bool) -> Vec<u8> {
        Self::for_account(account)
            .with_ironwood_spends(notes)
            .with_transparent_payment(p2sh)
            .with_ironwood_change(DEPOSIT_CHANGE)
            .build()
    }

    fn build(self) -> Vec<u8> {
        let (_, fvk) = wallet_keys_at(self.account);
        let spends_of = |pool: Pool| -> Vec<orchard::Note> {
            let version = match pool {
                Pool::Orchard => NoteVersion::V2,
                Pool::Ironwood => NoteVersion::V3,
            };
            self.actions
                .iter()
                .filter(|a| a.spend().map(|(p, _)| p) == Some(pool))
                .enumerate()
                .map(|(i, _)| note_at(&fvk, version, 7 + i as u8, NOTE_VALUE))
                .collect()
        };
        let mut spends = Vec::new();
        let mut anchors = [None, None];
        for (slot, pool) in [Pool::Orchard, Pool::Ironwood].iter().copied().enumerate() {
            let notes = spends_of(pool);
            if notes.is_empty() {
                continue;
            }
            let (paths, anchor) = witnesses(&notes);
            anchors[slot] = Some(anchor);
            for (n, p) in notes.into_iter().zip(paths) {
                spends.push((pool, n, p));
            }
        }
        assert!(!spends.is_empty(), "a fixture spends at least one note");
        let cx = Ctx { fvk: &fvk, spends };

        let input: u64 = self
            .actions
            .iter()
            .filter_map(|a| a.spend())
            .map(|(_, v)| v)
            .sum();
        let fixed: u64 = self.actions.iter().map(|a| a.fixed_out()).sum();
        assert_eq!(
            self.actions.iter().filter(|a| a.is_remainder()).count(),
            1,
            "one payment"
        );

        let make = |payment: u64| -> TxBuilder {
            let mut b = Builder::new(
                params(true),
                BlockHeight::from_u32(100),
                BuildConfig::Standard {
                    sapling_anchor: None,
                    orchard_anchor: anchors[0],
                    ironwood_anchor: anchors[1],
                    orchard_padding: BundlePadding::DEFAULT,
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            );
            b.propose_version::<zip317::FeeRule>(self.version)
                .expect("version");
            for a in &self.actions {
                a.add(&mut b, &cx, payment).expect("action");
            }
            b
        };
        let fee = u64::from(make(1).get_fee(&zip317::FeeRule::standard()).expect("fee"));
        let payment = input.checked_sub(fee + fixed).expect("inputs cover fee");
        let parts = make(payment)
            .build_for_pczt(
                rand010::rand_core::UnwrapErr(rand010::rngs::SysRng),
                &zip317::FeeRule::standard(),
            )
            .expect("build")
            .pczt_parts;
        let pczt = Creator::build_from_parts(parts).expect("creator");
        let pczt = IoFinalizer::new(pczt).finalize_io().expect("finalize");
        let pczt = redact_for_signer(pczt);
        // zafu compact request (V6): cmx and the memo ciphertext cleared and
        // the anchors cleared in both shielded bundles. A V5 PCZT keeps the
        // signer redaction only, as zafu sends it.
        let pczt = if self.version == TxVersion::V5 {
            pczt
        } else {
            Redactor::new(pczt)
                .redact_orchard_with(|mut o| {
                    o.clear_anchor();
                    o.redact_actions(|mut a| {
                        a.clear_cmx();
                        a.replace_enc_ciphertext_with_memo_plaintext([0u8; 512]);
                    });
                })
                .redact_ironwood_with(|mut o| {
                    o.clear_anchor();
                    o.redact_actions(|mut a| {
                        a.clear_cmx();
                        a.replace_enc_ciphertext_with_memo_plaintext([0u8; 512]);
                    });
                })
                .finish()
        };
        pczt.serialize().expect("serialize")
    }
}
