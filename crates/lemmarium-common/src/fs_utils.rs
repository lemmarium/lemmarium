//! Cross-platform atomic file writes, restricted-permission secret files, and safe zeroization.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[inline]
pub fn atomic_tmp_path(path: &Path) -> PathBuf {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    PathBuf::from(tmp_os)
}

#[inline]
pub fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            let dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let d = fs::File::open(dir)?;
            d.sync_all()?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Windows- and POSIX-safe atomic file replacement: writes `<path>.tmp`, flushes via
/// `File::sync_all`, replaces `path` cleanly (retrying transient Windows sharing locks without
/// swallowing errors), and `fsync`s the parent directory on POSIX.
pub fn atomic_write_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = atomic_tmp_path(path);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    #[cfg(windows)]
    {
        if fs::rename(&tmp, path).is_ok() {
            return Ok(());
        }
        let mut last_err = None;
        for attempt in 0..5u32 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            }
            match fs::rename(&tmp, path) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")))
    }
    #[cfg(not(windows))]
    {
        fs::rename(&tmp, path)?;
        sync_parent_dir(path)?;
        Ok(())
    }
}

/// Safe in-place zeroization of sensitive secret byte buffers (zero `unsafe` code, `P3C-03`).
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = core::hint::black_box(0u8);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Verify an existing secret file is NOT a symlink and (on Unix) has no group/world access bits
/// (`mode & 0o077 == 0`) before loading sensitive keys from disk (`P3C-03`).
pub fn verify_restricted_file_permissions(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect secret file {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "SECURITY VIOLATION: refusing to load secret file through symlink {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "SECURITY VIOLATION: secret path {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "SECURITY VIOLATION: secret file {} has overly permissive mode {mode:04o} (expected 0600)",
                path.display()
            ));
        }
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn should_restrict_parent_dir(parent: &Path) -> bool {
    if parent.as_os_str().is_empty() || parent == Path::new(".") || parent.parent().is_none() {
        return false;
    }
    let tmp = std::env::temp_dir();
    if parent == tmp {
        return false;
    }
    if let (Ok(cp), Ok(ct)) = (fs::canonicalize(parent), fs::canonicalize(&tmp))
        && cp == ct
    {
        return false;
    }
    true
}

#[cfg(windows)]
fn windows_system32_exe(exe_name: &str) -> Result<PathBuf, String> {
    let sys_root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "SystemRoot environment variable is not set".to_string())?;
    let exe = PathBuf::from(sys_root).join("System32").join(exe_name);
    if !exe.is_file() {
        return Err(format!(
            "required Windows system binary missing: {}",
            exe.display()
        ));
    }
    Ok(exe)
}

#[cfg(windows)]
fn resolve_windows_current_user_sid() -> Result<String, String> {
    let whoami = windows_system32_exe("whoami.exe")?;
    let out = std::process::Command::new(&whoami)
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", whoami.display()))?;
    if !out.status.success() {
        return Err(format!(
            "whoami.exe exited with status {} while resolving current user SID",
            out.status
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| "whoami.exe returned empty output".to_string())?
        .trim();
    let (_, raw_sid) = line
        .rsplit_once(',')
        .ok_or_else(|| "unexpected whoami.exe CSV format".to_string())?;
    let sid = raw_sid.trim().trim_matches('"');
    if !sid.starts_with("S-1-")
        || sid.len() > 128
        || !sid[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err("whoami.exe returned invalid Windows SID format".to_string());
    }
    Ok(sid.to_string())
}

#[cfg(windows)]
fn apply_windows_owner_only_acl(target: &Path, sid: &str, is_dir: bool) -> Result<(), String> {
    let icacls = windows_system32_exe("icacls.exe")?;
    let grant = if is_dir {
        format!("*{sid}:(OI)(CI)(F)")
    } else {
        format!("*{sid}:(F)")
    };
    let out = std::process::Command::new(&icacls)
        .arg(target)
        .args(["/inheritance:r", "/grant:r", &grant])
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", icacls.display()))?;
    if !out.status.success() {
        return Err(format!(
            "icacls.exe ACL hardening failed for {} (status {})",
            target.display(),
            out.status
        ));
    }
    Ok(())
}

/// Atomically write sensitive material (bearer token, node/wallet key file) with owner-only
/// permissions and ZERO TOCTOU exposure (`P3C-03`, zero `unsafe` code).
pub fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "SECURITY VIOLATION: refusing to write secret file through symlink {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "refusing to overwrite directory {} with secret file",
                path.display()
            ));
        }
    }

    #[cfg(windows)]
    let win_sid = resolve_windows_current_user_sid()?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            if !parent.exists() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| {
                        format!("failed to create restricted dir {}: {e}", parent.display())
                    })?;
            }
            if should_restrict_parent_dir(parent) {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    format!("failed to restrict dir {}: {e}", parent.display())
                })?;
            }
        }
        #[cfg(windows)]
        {
            if !parent.exists() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("failed to create restricted dir {}: {e}", parent.display())
                })?;
            }
            if should_restrict_parent_dir(parent) {
                apply_windows_owner_only_acl(parent, &win_sid, true)?;
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }

    let mut rand_suffix = [0u8; 16];
    getrandom::fill(&mut rand_suffix).map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let tmp_name = format!(".{base_name}.{}.tmp", hex::encode(rand_suffix));
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "failed to create restricted temp file {}: {e}",
                    tmp_path.display()
                )
            })?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to write secret file {}: {e}", path.display()));
        }
        drop(file);
    }

    #[cfg(windows)]
    {
        let empty_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "failed to create restricted temp file {}: {e}",
                    tmp_path.display()
                )
            })?;
        drop(empty_file);

        if let Err(e) = apply_windows_owner_only_acl(&tmp_path, &win_sid, false) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Ok(meta) = fs::symlink_metadata(&tmp_path)
            && meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(&tmp_path);
            return Err("SECURITY VIOLATION: temp secret file became a symlink".into());
        }

        let mut file = match fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&tmp_path)
        {
            Ok(f) => f,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "failed to reopen restricted temp file {}: {e}",
                    tmp_path.display()
                ));
            }
        };
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to write secret file {}: {e}", path.display()));
        }
        drop(file);
    }

    #[cfg(not(any(unix, windows)))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(e.to_string());
        }
        drop(file);
    }

    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "SECURITY VIOLATION: refusing to overwrite symlink {}",
            path.display()
        ));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to install restricted secret file {}: {e}",
            path.display()
        ));
    }

    Ok(())
}
