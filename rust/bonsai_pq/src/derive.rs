//! SLIP-0010 seeds for one Bonsai key.
//!
//! The curve label is `bonsai seed`, so this node cannot collide with the
//! ed25519 sign role or the X25519 Noise role on the same BIP-39 seed.
//! `pk_seed` comes from a keyed HMAC on that node, which is unique to
//! `m/1009'/2'/{index}'`.
//!
//! Zakura's `from_seed` takes `sk_seed`, then `sk_prf`, then `pk_seed`.
//! The first 40 bytes are the secret. The crate derives its internal seeds
//! from that secret. This path is not a ZIP and not a wallet standard.
//! Zakura's smoke key repeats one integer and does not define a derivation.

use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::Zeroize;

use crate::BonsaiError;

pub const SEED_LEN: usize = 20;
pub const CURVE: &str = "bonsai seed";
pub const PURPOSE: u32 = 1009;
pub const ROLE: u32 = 2;

const HARDENED: u32 = 0x8000_0000;

type HmacSha512 = Hmac<Sha512>;

/// The 40-byte secret, in two halves, then the public seed. Wiped on drop.
pub struct Seeds {
    pub sk_seed: [u8; SEED_LEN],
    pub sk_prf: [u8; SEED_LEN],
    pub pk_seed: [u8; SEED_LEN],
}

impl Drop for Seeds {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
        self.pk_seed.zeroize();
    }
}

impl std::fmt::Debug for Seeds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Seeds([redacted])")
    }
}

pub fn derive_seeds(bip39_seed: &[u8], index: u32) -> Result<Seeds, BonsaiError> {
    if bip39_seed.len() != 64 {
        return Err(BonsaiError::BadInput("bip39 seed must be 64 bytes"));
    }
    if index >= HARDENED {
        return Err(BonsaiError::BadInput("index must be below 2^31"));
    }
    let mut node = slip10(bip39_seed, CURVE, &[PURPOSE, ROLE, index])?;
    let seeds = Seeds {
        sk_seed: hmac20(&node, b"ZIGNER-BONSAI-SK-SEED-V1")?,
        sk_prf: hmac20(&node, b"ZIGNER-BONSAI-SK-PRF-V1")?,
        pk_seed: hmac20(&node, b"ZIGNER-BONSAI-PK-SEED-V1")?,
    };
    node.zeroize();
    Ok(seeds)
}

fn slip10(seed: &[u8], curve: &str, path: &[u32]) -> Result<[u8; 64], BonsaiError> {
    let mut node = hmac_sha512(curve.as_bytes(), seed)?;
    for index in path {
        let mut child = slip10_child(&node, *index)?;
        node.zeroize();
        node.copy_from_slice(&child);
        child.zeroize();
    }
    Ok(node)
}

fn slip10_child(parent: &[u8; 64], index: u32) -> Result<[u8; 64], BonsaiError> {
    let hardened = index | HARDENED;
    let mut data = [0u8; 37];
    data[0] = 0;
    data[1..33].copy_from_slice(&parent[..32]);
    data[33..].copy_from_slice(&hardened.to_be_bytes());
    let child = hmac_sha512(&parent[32..], &data)?;
    data.zeroize();
    Ok(child)
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<[u8; 64], BonsaiError> {
    let mut mac = HmacSha512::new_from_slice(key).map_err(|_| BonsaiError::BadInput("hmac key"))?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn hmac20(key: &[u8], label: &[u8]) -> Result<[u8; SEED_LEN], BonsaiError> {
    let mut full = hmac_sha512(key, label)?;
    let mut out = [0u8; SEED_LEN];
    out.copy_from_slice(&full[..SEED_LEN]);
    full.zeroize();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        crate::hex_encode(bytes)
    }

    /// SLIP-0010 ed25519 test vector 1. Locks the child derivation, not the
    /// Bonsai labels.
    #[test]
    fn slip10_ed25519_vector() {
        let seed = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let master = slip10(&seed, "ed25519 seed", &[]).unwrap();
        assert_eq!(
            hex(&master[..32]),
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
        let child = slip10(&seed, "ed25519 seed", &[0]).unwrap();
        assert_eq!(
            hex(&child[..32]),
            "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"
        );
    }

    #[test]
    fn bonsai_seeds_at_role_two() {
        let seed = [0x11u8; 64];
        let seeds = derive_seeds(&seed, 0).unwrap();
        assert_eq!(
            hex(&seeds.sk_seed),
            "01705436a0a18a035fcabefc1b6fffdff34794fd"
        );
        assert_eq!(
            hex(&seeds.sk_prf),
            "454d348f075f4de69a47cd84015aed3731a6b6e3"
        );
        assert_eq!(
            hex(&seeds.pk_seed),
            "f7f46512eb4b8139b91ccdf9ccd9baa8da13615b"
        );
        let other = derive_seeds(&seed, 1).unwrap();
        assert_ne!(seeds.pk_seed, other.pk_seed);
    }

    #[test]
    fn rejects_a_short_seed_and_a_hardened_index() {
        assert!(derive_seeds(&[0; 32], 0).is_err());
        assert!(derive_seeds(&[0; 64], HARDENED).is_err());
    }
}
