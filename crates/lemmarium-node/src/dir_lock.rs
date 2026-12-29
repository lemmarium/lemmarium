//! Cross-platform OS exclusive data-directory lock (`#06`).
//!
//! Ensures at most one `lemmarium-node` consensus writer process can operate on a
//! given `<data_dir>` at a time using standard-library [`std::fs::File::try_lock`]
//! (zero `unsafe` code, zero external crate dependencies).
//!
//! - Uses OS-enforced non-blocking exclusive locks (`flock(LOCK_EX | LOCK_NB)` on Unix,
//!   `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)` on Windows).
//! - Automatically released by the OS kernel when [`DataDirLock`] is dropped OR if the
//!   owning process terminates unexpectedly (including `SIGKILL`).
//! - Never unlinks `<data_dir>/.lemmarium.lock` on `Drop`, avoiding Unix inode-unlink
//!   races where two concurrent processes could lock distinct inodes at the same path.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Lock filename created inside `<data_dir>` to guard single-writer consensus access.
pub const DATA_DIR_LOCK_FILENAME: &str = ".lemmarium.lock";

/// Exclusive OS kernel lock guard on `<data_dir>/.lemmarium.lock`.
#[derive(Debug)]
pub struct DataDirLock {
    file: File,
    path: PathBuf,
}

impl DataDirLock {
    /// Acquire an exclusive non-blocking OS lock on `<data_dir>/.lemmarium.lock`.
    ///
    /// Creates `data_dir` if it does not yet exist, refuses symlinks at the lock path,
    /// acquires the exclusive lock without truncating prior to lock acquisition, and
    /// writes the current process PID for operator diagnostics.
    #[allow(clippy::incompatible_msrv)] // `File::try_lock` stabilized in Rust 1.89 (workspace uses 1.99+)
    pub fn acquire(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "failed to create data_dir '{}': {e}",
                data_dir.display()
            )
        })?;
        let lock_path = data_dir.join(DATA_DIR_LOCK_FILENAME);
        if let Ok(meta) = fs::symlink_metadata(&lock_path)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "SECURITY VIOLATION: data-dir lock path '{}' must not be a symlink",
                lock_path.display()
            ));
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| {
                format!(
                    "failed to open data-dir lock file '{}': {e}",
                    lock_path.display()
                )
            })?;

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(format!(
                    "DATA_DIR_LOCKED: another lemmarium-node instance holds exclusive consensus writer lock on '{}'",
                    lock_path.display()
                ));
            }
            Err(TryLockError::Error(e)) => {
                return Err(format!(
                    "failed to acquire exclusive lock on '{}': {e}",
                    lock_path.display()
                ));
            }
        }

        // Write current PID strictly AFTER holding the exclusive lock (never truncate before lock!).
        file.set_len(0).map_err(|e| {
            format!(
                "failed to reset data-dir lock file '{}': {e}",
                lock_path.display()
            )
        })?;
        file.seek(SeekFrom::Start(0)).map_err(|e| {
            format!(
                "failed to seek data-dir lock file '{}': {e}",
                lock_path.display()
            )
        })?;
        writeln!(file, "{}", std::process::id()).map_err(|e| {
            format!(
                "failed to write PID to data-dir lock file '{}': {e}",
                lock_path.display()
            )
        })?;
        let _ = file.flush();

        Ok(Self {
            file,
            path: lock_path,
        })
    }

    /// Full filesystem path to `<data_dir>/.lemmarium.lock`.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DataDirLock {
    #[allow(clippy::incompatible_msrv)] // `File::unlock` stabilized in Rust 1.89 (workspace uses 1.99+)
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_lock_dir(tag: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_dir_lock_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn acquire_blocks_second_holder_and_releases_on_drop() {
        let dir = temp_lock_dir("exclusive");
        assert!(!dir.exists());

        // (a) First acquire creates data_dir, locks `.lemmarium.lock`, and records PID.
        let guard1 = DataDirLock::acquire(&dir).expect("first lock acquire must succeed");
        assert_eq!(guard1.path(), dir.join(DATA_DIR_LOCK_FILENAME));
        assert!(guard1.path().is_file());

        // (b) Concurrent second acquire on the same dir MUST fail with DATA_DIR_LOCKED.
        let err = DataDirLock::acquire(&dir)
            .expect_err("second concurrent lock acquire must fail");
        assert!(
            err.contains("DATA_DIR_LOCKED"),
            "expected DATA_DIR_LOCKED error, got: {err}"
        );

        // (c) Dropping the first guard releases the OS kernel lock cleanly; re-acquire succeeds.
        drop(guard1);
        let guard2 = DataDirLock::acquire(&dir).expect("re-acquire after drop must succeed");
        let lock_path = guard2.path().to_path_buf();
        drop(guard2);

        // Verify diagnostic PID was written cleanly to `.lemmarium.lock`.
        let pid_txt = fs::read_to_string(&lock_path).expect("read diagnostic PID");
        assert_eq!(pid_txt.trim(), std::process::id().to_string());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn acquire_rejects_symlink_lock_file() {
        use std::os::unix::fs::symlink;

        let dir = temp_lock_dir("symlink");
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("decoy.txt");
        fs::write(&target, b"untouched").unwrap();
        let lock_link = dir.join(DATA_DIR_LOCK_FILENAME);
        symlink(&target, &lock_link).unwrap();

        let err = DataDirLock::acquire(&dir)
            .expect_err("symlink lock path must be rejected");
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("symlink"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"untouched");

        let _ = fs::remove_dir_all(&dir);
    }
}
