//! Shared integration-test helpers. Each test binary includes this via
//! `mod common;` instead of open-coding temp-dir setup.

use std::path::PathBuf;

/// Fresh, empty temp directory unique to this process and `name`
/// (include a port or similar in `name` if a test runs variants in
/// parallel). Any previous contents are removed.
pub fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zeroweft-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
