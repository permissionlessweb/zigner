//! Per-key signature counter.
//!
//! Bonsai does not count. The signer does. The next count is fsynced
//! before a signature is returned, so a crash burns that count instead of
//! reusing it. The file is little-endian `u64`: how many signatures have
//! already been reserved. A missing file means zero.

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

    use super::{plan, Reservation};
    use crate::BonsaiError;

    pub fn read_count(dir: &Path) -> Result<u64, BonsaiError> {
        let path = dir.join("count");
        if !path.exists() {
            return Ok(0);
        }
        let bytes = fs::read(path)?;
        if bytes.len() != 8 {
            return Err(BonsaiError::Io(std::io::Error::other("count file length")));
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes);
        Ok(u64::from_le_bytes(buf))
    }

    /// Persist `issued + 1` before the caller signs. A bad ceiling or a
    /// count already at the ceiling leaves the directory untouched.
    pub fn reserve(dir: &Path, ceiling: u64) -> Result<Reservation, BonsaiError> {
        let issued = if dir.join("count").exists() {
            read_count(dir)?
        } else {
            0
        };
        let reservation = plan(issued, ceiling)?;
        write_count(dir, reservation.next)?;
        Ok(reservation)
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
            file.write_all(&next.to_le_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use file::{read_count, reserve};

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch() -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("bonsai-pq-count-{n}"));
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
