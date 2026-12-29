//! Managed `/etc/hosts` block for `.zw.internal` peer name resolution.
//!
//! Only touches lines between `# BEGIN ZEROWEFT` and `# END ZEROWEFT`, leaving
//! every other line in the hosts file untouched. All writes are atomic
//! (temp file + rename).

use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

pub const BEGIN_MARKER: &str = "# BEGIN ZEROWEFT";
pub const END_MARKER: &str = "# END ZEROWEFT";
pub const INTERNAL_DOMAIN: &str = "zw.internal";
const MAX_LABEL_LEN: usize = 63;

/// A single peer mapping inside the managed `.zw.internal` hosts block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    pub name: String,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

/// Returns the platform default hosts file path.
pub fn default_hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Sanitizes a peer alias into a strict DNS label containing only `[a-z0-9-]`.
/// Returns `None` if no valid characters remain.
pub fn sanitize_host_label(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(MAX_LABEL_LEN));
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '-' {
            out.push(lower);
        }
        if out.len() >= MAX_LABEL_LEN {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Produces the updated hosts file content with only the delimited ZeroWeft block replaced
/// (or removed when `entries` is empty).
pub fn render_hosts_content(existing: &str, entries: &[HostEntry]) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut in_block = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == BEGIN_MARKER {
            in_block = true;
            continue;
        }
        if trimmed == END_MARKER {
            in_block = false;
            continue;
        }
        if !in_block {
            kept.push(line);
        }
    }

    // Trim trailing blank lines produced by removing a previous managed block.
    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }

    let mut block_lines: Vec<String> = Vec::new();
    for entry in entries {
        let Some(label) = sanitize_host_label(&entry.name) else {
            continue;
        };
        let fqdn = format!("{label}.{INTERNAL_DOMAIN}");
        block_lines.push(format!("{:<15} {fqdn}", entry.ipv4));
        block_lines.push(format!("{:<39} {fqdn}", entry.ipv6));
    }

    let mut out = String::new();
    if !kept.is_empty() {
        out.push_str(&kept.join("\n"));
        out.push('\n');
    }
    if !block_lines.is_empty() {
        if !kept.is_empty() {
            out.push('\n');
        }
        out.push_str(BEGIN_MARKER);
        out.push('\n');
        for line in block_lines {
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str(END_MARKER);
        out.push('\n');
    }
    out
}

/// Atomically replaces the `# BEGIN ZEROWEFT` ... `# END ZEROWEFT` section in `hosts_path`.
/// Refuses to follow symlinks and refuses to overwrite if `# BEGIN ZEROWEFT` lacks a matching
/// `# END ZEROWEFT` marker (never deletes trailing content).
pub fn sync_hosts_block(hosts_path: &Path, entries: &[HostEntry]) -> io::Result<()> {
    match fs::symlink_metadata(hosts_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to modify symlinked hosts file",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let existing = match fs::read_to_string(hosts_path) {
        Ok(content) => content,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let mut in_block = false;
    for line in existing.lines() {
        let t = line.trim();
        if t == BEGIN_MARKER {
            in_block = true;
        } else if t == END_MARKER {
            in_block = false;
        }
    }
    if in_block {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hosts file has '# BEGIN ZEROWEFT' without matching '# END ZEROWEFT'",
        ));
    }
    let updated = render_hosts_content(&existing, entries);
    let tmp = hosts_path.with_extension("zw.tmp");
    fs::write(&tmp, updated)?;
    fs::rename(tmp, hosts_path)
}

/// Atomically removes the `# BEGIN ZEROWEFT` ... `# END ZEROWEFT` section from `hosts_path`.
pub fn clean_hosts_block(hosts_path: &Path) -> io::Result<()> {
    sync_hosts_block(hosts_path, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_host_label_blocks_injection_and_normalizes() {
        assert_eq!(sanitize_host_label("Laptop-01"), Some("laptop-01".into()));
        assert_eq!(
            sanitize_host_label("evil\n127.0.0.1 google.com #"),
            Some("evil127001googlecom".into())
        );
        assert_eq!(sanitize_host_label("---My_Host!---"), Some("myhost".into()));
        assert_eq!(sanitize_host_label("!!!@@@"), None);
        assert_eq!(sanitize_host_label("  "), None);
        assert_eq!(
            sanitize_host_label(&"a".repeat(100)).map(|s| s.len()),
            Some(63)
        );
    }

    #[test]
    fn sync_hosts_block_is_idempotent_preserves_lines_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("zw-hosts-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let hosts_path = dir.join("hosts");

        let original = "127.0.0.1 localhost\n::1 localhost\n";
        fs::write(&hosts_path, original).unwrap();

        let entries = vec![
            HostEntry {
                name: "Laptop-A".into(),
                ipv4: Ipv4Addr::new(100, 64, 1, 10),
                ipv6: "fd7a::1".parse().unwrap(),
            },
            HostEntry {
                name: "!!!@@@".into(),
                ipv4: Ipv4Addr::new(100, 64, 1, 99),
                ipv6: "fd7a::99".parse().unwrap(),
            },
        ];

        sync_hosts_block(&hosts_path, &entries).unwrap();
        let once = fs::read_to_string(&hosts_path).unwrap();
        assert!(once.contains("127.0.0.1 localhost"));
        assert!(once.contains("::1 localhost"));
        assert!(once.contains(BEGIN_MARKER));
        assert!(once.contains("laptop-a.zw.internal"));
        assert!(once.contains("100.64.1.10"));
        assert!(once.contains("fd7a::1"));
        assert!(!once.contains("100.64.1.99"));
        assert!(once.contains(END_MARKER));

        // Second sync is strictly idempotent.
        sync_hosts_block(&hosts_path, &entries).unwrap();
        let twice = fs::read_to_string(&hosts_path).unwrap();
        assert_eq!(once, twice);

        // Clean removes only the managed block and restores original lines.
        clean_hosts_block(&hosts_path).unwrap();
        let cleaned = fs::read_to_string(&hosts_path).unwrap();
        assert_eq!(cleaned, original);

        let _ = fs::remove_dir_all(&dir);
    }
}
