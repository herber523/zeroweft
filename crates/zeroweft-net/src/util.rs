//! Small shared helpers used across `zeroweft-net` and `zw-cli`.
//!
//! These exist because the same patterns (short peer ids in logs/events,
//! wall-clock unix timestamps, fixed-size hex decoding) were open-coded
//! in many places; keep one implementation here instead of re-deriving
//! them at each call site.

use std::time::{SystemTime, UNIX_EPOCH};

use rand_core::{OsRng, RngCore};
use zeroweft_core::NodeId;

/// Short display form of a node id: hex of the first 4 bytes (8 chars).
/// Used in logs, event-log fields, and labels — never for identity checks.
pub fn short_node_id(node_id: &NodeId) -> String {
    hex::encode(&node_id[..4])
}

/// Current wall-clock time as seconds since the Unix epoch (0 if the
/// system clock is before the epoch).
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Current wall-clock time as milliseconds since the Unix epoch.
pub fn unix_now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Current wall-clock time as nanoseconds since the Unix epoch.
pub fn unix_now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

/// Fresh random bytes from the OS RNG (nonces, ids, secrets).
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Why [`decode_hex_array`] failed, so callers can keep their own
/// user-facing error messages.
#[derive(Debug, Clone, PartialEq)]
pub enum HexArrayError {
    /// Input is not valid hex.
    InvalidHex(hex::FromHexError),
    /// Input decoded, but to the wrong number of bytes.
    WrongLength { expected: usize, got: usize },
}

impl std::fmt::Display for HexArrayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidHex(e) => write!(f, "{e}"),
            Self::WrongLength { expected, got } => {
                write!(f, "expected {expected} bytes, got {got}")
            }
        }
    }
}

impl std::error::Error for HexArrayError {}

/// Decode a hex string into a fixed-size byte array.
pub fn decode_hex_array<const N: usize>(value: &str) -> Result<[u8; N], HexArrayError> {
    let bytes = hex::decode(value).map_err(HexArrayError::InvalidHex)?;
    let got = bytes.len();
    bytes
        .try_into()
        .map_err(|_| HexArrayError::WrongLength { expected: N, got })
}

/// Fresh, empty temp directory for unit tests, unique to this process
/// and `name`. Any previous contents are removed.
#[cfg(test)]
pub(crate) fn test_temp_dir(name: &str) -> std::path::PathBuf {
    let dir = test_temp_path(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Temp path (not created) for unit tests that need a file/socket path.
#[cfg(test)]
pub(crate) fn test_temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("zeroweft-test-{name}-{}", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_node_id_is_first_four_bytes_hex() {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&[0xab, 0xcd, 0x12, 0x34]);
        assert_eq!(short_node_id(&id), "abcd1234");
    }

    #[test]
    fn decode_hex_array_round_trips_and_reports_errors() {
        assert_eq!(decode_hex_array::<2>("abcd").unwrap(), [0xab, 0xcd]);
        assert!(matches!(
            decode_hex_array::<2>("zz"),
            Err(HexArrayError::InvalidHex(_))
        ));
        assert_eq!(
            decode_hex_array::<2>("aabbcc"),
            Err(HexArrayError::WrongLength {
                expected: 2,
                got: 3
            })
        );
    }

    #[test]
    fn unix_now_units_are_consistent() {
        let secs = unix_now_secs();
        assert!(secs > 1_700_000_000);
        assert!(unix_now_millis() >= secs * 1000);
        assert!(unix_now_nanos() >= secs * 1_000_000_000);
    }
}
