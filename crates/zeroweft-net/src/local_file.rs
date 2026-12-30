//! Shared handling for local files/sockets that must stay owner-only.
//!
//! The IPC socket and the event log both need: create the parent
//! directory, restrict to mode `0600`, and — when running under `sudo` —
//! chown to `SUDO_UID:SUDO_GID` so the invoking user can still read
//! status/logs without `sudo`. That logic was duplicated verbatim;
//! keep it here.

use std::io;
use std::path::Path;

/// Create `path`'s parent directory if it has a non-empty one.
pub fn ensure_parent_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

/// Restrict `path` to mode `0600` and, under `sudo`, chown it to
/// `SUDO_UID:SUDO_GID`. Best-effort: failures are logged, not fatal.
/// `what` names the file in log messages (e.g. `"IPC socket"`).
#[cfg(unix)]
pub fn restrict_to_owner(path: &Path, what: &str) {
    use std::os::unix::fs::{chown, PermissionsExt};
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    if let (Ok(uid_s), Ok(gid_s)) = (std::env::var("SUDO_UID"), std::env::var("SUDO_GID")) {
        if let (Ok(uid), Ok(gid)) = (uid_s.parse::<u32>(), gid_s.parse::<u32>()) {
            if let Err(e) = chown(path, Some(uid), Some(gid)) {
                tracing::warn!(
                    path = %path.display(),
                    uid,
                    gid,
                    error = %e,
                    "failed to chown {what} to SUDO_UID:SUDO_GID"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_parent_dir_creates_nested_and_tolerates_bare_filename() {
        let dir = std::env::temp_dir().join(format!("zw-localfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let nested = dir.join("a/b/file.bin");
        ensure_parent_dir(&nested).unwrap();
        assert!(dir.join("a/b").is_dir());
        ensure_parent_dir(Path::new("bare.bin")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
