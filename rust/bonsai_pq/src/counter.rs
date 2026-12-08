//! Per-key signature counter.
//!
//! Bonsai does not count. The signer does. The next count is fsynced
//! before a signature is returned, so a crash burns that count instead of
//! reusing it. The file is 16 bytes: a little-endian `u64` of how many
//! signatures have already been reserved, then the bitwise complement of
//! that integer. Any other contents are a lost counter. A stat error is
//! not zero. One process locks `reserve` and `restore_count` together.
//! Two processes can still race.
//!
//! No directory means this key has not signed here: the count is zero.
//! A directory with no count file is a lost counter. That is not zero.
//! [`restore_count`] is the only way to sign again, and it never lowers
//! the stored count. Deleting the directory entirely looks like a new
//! key. A seed restore has to call [`restore_count`] with the last
//! reserved count before the next signature. A crash after the directory
//! is created and before the count file is renamed is the same loss.

use crate::BonsaiError;

pub const WARN_AT: u64 = 1 << 19;
pub const HARD_STOP: u64 = 1 << 20;

#[derive(Debug)]
pub struct Reservation {
    /// The count this signature consumes. Warning starts when this is
    /// at least [`WARN_AT`].
    pub count_used: u64,
    /// The value that must be durable before the signature is released.
    pub next: u64,
    pub budget_warning: bool,
}

pub fn check_ceiling(ceiling: u64) -> Result<u64, BonsaiError> {
    if (1..=HARD_STOP).contains(&ceiling) {
        Ok(ceiling)
    } else {
        Err(BonsaiError::Ceiling)
    }
}

/// Decide the next count. Does not touch the disk.
pub fn plan(issued: u64, ceiling: u64) -> Result<Reservation, BonsaiError> {
    let ceiling = check_ceiling(ceiling)?;
    if issued >= ceiling {
        return Err(BonsaiError::Budget);
    }
    Ok(Reservation {
        count_used: issued,
        next: issued + 1,
        budget_warning: issued >= WARN_AT,
    })
}

#[cfg(not(target_arch = "wasm32"))]
mod file {
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::path::Path;

    #[cfg(unix)]
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    use std::sync::Mutex;

    use super::{plan, Reservation};
    use crate::BonsaiError;

    /// One process. Two overlapping reserves must not both keep the same count.
    /// A poisoned lock fails closed. Two processes are still a race.
    static GATE: Mutex<()> = Mutex::new(());

    fn decode_count(bytes: &[u8]) -> Result<u64, BonsaiError> {
        if bytes.len() != 16 {
            return Err(BonsaiError::CounterLost);
        }
        let mut lo = [0u8; 8];
        let mut hi = [0u8; 8];
        lo.copy_from_slice(&bytes[..8]);
        hi.copy_from_slice(&bytes[8..]);
        let count = u64::from_le_bytes(lo);
        if u64::from_le_bytes(hi) != !count {
            return Err(BonsaiError::CounterLost);
        }
        Ok(count)
    }

    fn encode_count(count: u64) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&count.to_le_bytes());
        out[8..].copy_from_slice(&(!count).to_le_bytes());
        out
    }

    pub fn read_count(dir: &Path) -> Result<u64, BonsaiError> {
        match fs::metadata(dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(BonsaiError::CounterLost),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(err.into()),
        }
        match fs::read(dir.join("count")) {
            Ok(bytes) => decode_count(&bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(BonsaiError::CounterLost),
            Err(err) => Err(err.into()),
        }
    }

    /// Persist `issued + 1` before the caller signs. A bad ceiling, a lost
    /// count, or a count already at the ceiling leaves the directory untouched.
    pub fn reserve(dir: &Path, ceiling: u64) -> Result<Reservation, BonsaiError> {
        let _hold = GATE.lock().map_err(|_| BonsaiError::Fault)?;
        let issued = read_count(dir)?;
        let reservation = plan(issued, ceiling)?;
        write_count(dir, reservation.next)?;
        Ok(reservation)
    }

    /// Raise the reserved count to `floor` when `floor` is higher.
    /// A missing directory or a lost count file takes `floor` as the
    /// attested number of signatures already reserved. A valid stored
    /// value never goes down.
    pub fn restore_count(dir: &Path, floor: u64) -> Result<u64, BonsaiError> {
        let _hold = GATE.lock().map_err(|_| BonsaiError::Fault)?;
        let stored = match read_count(dir) {
            Ok(count) => Some(count),
            Err(BonsaiError::CounterLost) => None,
            Err(err) => return Err(err),
        };
        let next = stored.unwrap_or(floor).max(floor);
        if stored == Some(next) {
            return Ok(next);
        }
        write_count(dir, next)?;
        Ok(next)
    }

    fn write_count(dir: &Path, next: u64) -> Result<(), BonsaiError> {
        #[cfg(unix)]
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir)?;
        }
        let path = dir.join("count");
        let tmp = dir.join("count.tmp");
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut file = opts.open(&tmp)?;
            file.write_all(&encode_count(next))?;
            file.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        File::open(dir)?.sync_all()?;
        #[cfg(unix)]
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() {
                File::open(parent)?.sync_all()?;
            }
        }
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use file::{read_count, reserve, restore_count};

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn scratch() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("bonsai-pq-count-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn bad_ceiling_does_not_create_a_directory() {
        let dir = scratch();
        assert!(matches!(
            reserve(&dir, 0).unwrap_err(),
            BonsaiError::Ceiling
        ));
        assert!(matches!(
            reserve(&dir, HARD_STOP + 1).unwrap_err(),
            BonsaiError::Ceiling
        ));
        assert!(!dir.exists());
    }

    #[test]
    fn ceiling_one_persists_before_a_second_call_can_proceed() {
        let dir = scratch();
        let first = reserve(&dir, 1).unwrap();
        assert_eq!(first.count_used, 0);
        assert_eq!(first.next, 1);
        assert!(!first.budget_warning);
        assert_eq!(read_count(&dir).unwrap(), 1);
        let err = reserve(&dir, 1).unwrap_err();
        assert!(matches!(err, BonsaiError::Budget));
        assert_eq!(read_count(&dir).unwrap(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_directory_without_a_count_file_is_not_zero() {
        let dir = scratch();
        fs::create_dir(&dir).unwrap();
        assert!(matches!(
            read_count(&dir).unwrap_err(),
            BonsaiError::CounterLost
        ));
        assert!(matches!(
            reserve(&dir, 1).unwrap_err(),
            BonsaiError::CounterLost
        ));
        assert!(!dir.join("count").exists());
        assert_eq!(restore_count(&dir, 4).unwrap(), 4);
        assert_eq!(read_count(&dir).unwrap(), 4);
        assert_eq!(restore_count(&dir, 2).unwrap(), 4);
        assert_eq!(read_count(&dir).unwrap(), 4);
        assert_eq!(restore_count(&dir, 9).unwrap(), 9);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_path_that_is_not_a_directory_is_not_zero() {
        let path = scratch();
        fs::write(&path, b"x").unwrap();
        assert!(matches!(
            read_count(&path).unwrap_err(),
            BonsaiError::CounterLost
        ));
        assert!(matches!(
            reserve(&path, 1).unwrap_err(),
            BonsaiError::CounterLost
        ));
        assert_eq!(fs::read(&path).unwrap(), b"x");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_flipped_bit_is_a_lost_counter() {
        let dir = scratch();
        reserve(&dir, HARD_STOP).unwrap();
        let path = dir.join("count");
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            read_count(&dir).unwrap_err(),
            BonsaiError::CounterLost
        ));
        assert!(matches!(
            reserve(&dir, HARD_STOP).unwrap_err(),
            BonsaiError::CounterLost
        ));
        assert_eq!(restore_count(&dir, 6).unwrap(), 6);
        assert_eq!(read_count(&dir).unwrap(), 6);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleting_the_directory_looks_like_a_new_key() {
        let dir = scratch();
        assert_eq!(restore_count(&dir, 6).unwrap(), 6);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(read_count(&dir).unwrap(), 0);
        let first = reserve(&dir, HARD_STOP).unwrap();
        assert_eq!(first.count_used, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn warning_starts_at_two_to_the_19() {
        let quiet = plan(WARN_AT - 1, HARD_STOP).unwrap();
        assert!(!quiet.budget_warning);
        let loud = plan(WARN_AT, HARD_STOP).unwrap();
        assert!(loud.budget_warning);
        assert_eq!(loud.count_used, WARN_AT);
        let stopped = plan(HARD_STOP, HARD_STOP).unwrap_err();
        assert!(matches!(stopped, BonsaiError::Budget));
    }
}
