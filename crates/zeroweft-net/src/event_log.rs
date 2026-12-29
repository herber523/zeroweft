//! Append-only JSONL state-transition log for dogfooding.
//!
//! Records only operational metadata (event kind, short peer id prefix,
//! timings, path kind). Never keys, secrets, or payload bytes. Rotates at
//! [`MAX_EVENT_LOG_BYTES`] keeping one previous file (`events.jsonl.1`).

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_EVENT_LOG_BYTES: u64 = 5 * 1024 * 1024;

pub struct EventLog {
    path: PathBuf,
    max_bytes: u64,
    written: u64,
}

impl EventLog {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        Self::with_max_bytes(path, MAX_EVENT_LOG_BYTES)
    }

    pub fn with_max_bytes(path: PathBuf, max_bytes: u64) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        reject_symlink(&path)?;
        let written = std::fs::symlink_metadata(&path)
            .map(|m| m.len())
            .unwrap_or(0);
        let log = Self {
            path,
            max_bytes,
            written,
        };
        log.open_append()?;
        Ok(log)
    }

    fn open_append(&self) -> io::Result<std::fs::File> {
        reject_symlink(&self.path)?;
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&self.path)?;
        #[cfg(unix)]
        chown_to_sudo_owner(&self.path);
        Ok(file)
    }

    /// Append one event. `fields` must contain metadata only.
    pub fn log(&mut self, event: &str, mut fields: serde_json::Value) {
        if self.written >= self.max_bytes {
            let rotated = self.path.with_extension("jsonl.1");
            if reject_symlink(&self.path).is_err() || reject_symlink(&rotated).is_err() {
                return;
            }
            let _ = std::fs::rename(&self.path, &rotated);
            self.written = 0;
        }
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Some(obj) = fields.as_object_mut() {
            obj.insert("ts_ms".into(), ts_ms.into());
            obj.insert("event".into(), event.into());
        }
        let Ok(mut line) = serde_json::to_string(&fields) else {
            return;
        };
        line.push('\n');
        if let Ok(mut f) = self.open_append() {
            if f.write_all(line.as_bytes()).is_ok() {
                self.written += line.len() as u64;
            }
        }
    }
}

fn reject_symlink(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "event log path must not be a symlink",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn chown_to_sudo_owner(path: &Path) {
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
                    "failed to chown event log to SUDO_UID:SUDO_GID"
                );
            }
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct EventStats {
    pub total: usize,
    pub counts: BTreeMap<String, usize>,
    pub handshake_ok: usize,
    pub peer_stale: usize,
    pub discovery_ok: usize,
    pub discovery_fail: usize,
    pub rtt_p95_ms: Option<f64>,
    pub max_clock_skew_secs: Option<i64>,
    pub first_ts_ms: Option<u64>,
    pub last_ts_ms: Option<u64>,
}

/// Summarize an events.jsonl file (plus its `.1` rotation if present).
pub fn summarize(path: &Path) -> io::Result<EventStats> {
    let mut stats = EventStats::default();
    let mut rtts: Vec<f64> = Vec::new();
    let rotated = path.with_extension("jsonl.1");
    for p in [rotated.as_path(), path] {
        let text = match std::fs::read_to_string(p) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
            Err(_) => continue,
        };
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let Some(event) = v.get("event").and_then(|e| e.as_str()) else {
                continue;
            };
            stats.total += 1;
            *stats.counts.entry(event.to_string()).or_insert(0) += 1;
            match event {
                "handshake_ok" => {
                    stats.handshake_ok += 1;
                    if let Some(r) = v.get("rtt_ms").and_then(|r| r.as_f64()) {
                        rtts.push(r);
                    }
                }
                "peer_stale" => stats.peer_stale += 1,
                "clock_skew" => {
                    if let Some(skew) = v.get("skew_secs").and_then(|s| s.as_i64()) {
                        stats.max_clock_skew_secs =
                            Some(stats.max_clock_skew_secs.map_or(skew, |m| {
                                if skew.abs() > m.abs() {
                                    skew
                                } else {
                                    m
                                }
                            }));
                    }
                }
                "discovery_ok" => stats.discovery_ok += 1,
                "discovery_fail" => stats.discovery_fail += 1,
                _ => {}
            }
            if let Some(ts) = v.get("ts_ms").and_then(|t| t.as_u64()) {
                stats.first_ts_ms = Some(stats.first_ts_ms.map_or(ts, |f| f.min(ts)));
                stats.last_ts_ms = Some(stats.last_ts_ms.map_or(ts, |l| l.max(ts)));
            }
        }
    }
    if !rtts.is_empty() {
        rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let idx = ((rtts.len() as f64 * 0.95).ceil() as usize).saturating_sub(1);
        stats.rtt_p95_ms = Some(rtts[idx.min(rtts.len() - 1)]);
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_rotate_and_summarize() {
        let dir = std::env::temp_dir().join(format!("zw-eventlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("events.jsonl");
        let mut log = EventLog::with_max_bytes(path.clone(), 200).unwrap();
        for i in 0..10 {
            log.log(
                "handshake_ok",
                serde_json::json!({"peer": "abcd1234", "rtt_ms": i as f64}),
            );
        }
        log.log("peer_stale", serde_json::json!({"peer": "abcd1234"}));
        let stats = summarize(&path).unwrap();
        assert!(stats.total >= 2);
        assert_eq!(stats.peer_stale, 1);
        assert!(stats.rtt_p95_ms.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
