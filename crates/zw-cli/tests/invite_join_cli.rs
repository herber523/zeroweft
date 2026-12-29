use std::process::Command;

#[test]
fn invite_and_join_cli_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_zw");
    let dir = std::env::temp_dir().join(format!("zeroweft-invite-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg_a = dir.join("a.toml");
    let cfg_b = dir.join("b.toml");

    // Initialize node A.
    let out = Command::new(bin)
        .env("ZW_CONFIG", &cfg_a)
        .arg("init")
        .output()
        .unwrap();
    assert!(out.status.success(), "init A failed: {:?}", out);

    // Export invite URI from node A.
    let out = Command::new(bin)
        .env("ZW_CONFIG", &cfg_a)
        .arg("invite")
        .output()
        .unwrap();
    assert!(out.status.success(), "invite failed: {:?}", out);
    let uri = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(uri.starts_with("zw://v1/"), "unexpected URI: {uri}");

    // Join node B using the invite URI.
    let out = Command::new(bin)
        .env("ZW_CONFIG", &cfg_b)
        .args(["join", &uri, "--name", "node-a"])
        .output()
        .unwrap();
    assert!(out.status.success(), "join failed: {:?}", out);

    let b_toml = std::fs::read_to_string(&cfg_b).unwrap();
    assert!(b_toml.contains("node-a"), "{b_toml}");
    assert!(b_toml.contains("network_epoch = 1"), "{b_toml}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn compact_enroll_uri_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_zw");
    let dir = std::env::temp_dir().join(format!("zeroweft-enroll-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg_a = dir.join("a.toml");
    let cfg_b = dir.join("b.toml");

    let out = Command::new(bin)
        .env("ZW_CONFIG", &cfg_a)
        .arg("init")
        .output()
        .unwrap();
    assert!(out.status.success(), "init A failed: {:?}", out);

    let out = Command::new(bin)
        .env("ZW_CONFIG", &cfg_a)
        .args(["invite", "--enroll", "bob"])
        .output()
        .unwrap();
    assert!(out.status.success(), "invite --enroll failed: {:?}", out);
    let uri = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(uri.starts_with("zw://e/"), "unexpected URI: {uri}");
    assert!(
        uri.len() < 300,
        "expected compact enrollment URI (<300 chars), got {} chars: {uri}",
        uri.len()
    );

    let out = Command::new(bin)
        .env("ZW_CONFIG", &cfg_b)
        .args(["join", &uri])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "join enroll failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.join("node-cert.bin").exists());
    assert!(dir.join("delegation.bin").exists());

    let _ = std::fs::remove_dir_all(&dir);
}
