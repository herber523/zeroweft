use std::process::Command;

use rand_core::OsRng;
use zeroweft_core::Identity;

#[test]
fn blocklist_cli_init_revoke_and_verify() {
    let bin = env!("CARGO_BIN_EXE_zw");
    let admin = Identity::generate(&mut OsRng);
    let revoked = Identity::generate(&mut OsRng);

    let admin_priv = hex::encode(admin.ed25519_secret_bytes());
    let admin_pub = hex::encode(admin.node_id());
    let revoked_hex = hex::encode(revoked.node_id());

    let dir = std::env::temp_dir().join(format!("zeroweft-cli-bl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bl_path = dir.join("blocklist.bin");

    // init v1 (empty)
    let out = Command::new(bin)
        .args(["blocklist", "init", "--key", &admin_priv, "--out"])
        .arg(&bl_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "init failed: {:?}", out);

    // revoke -> v2
    let out = Command::new(bin)
        .args([
            "blocklist",
            "revoke",
            "--key",
            &admin_priv,
            "--in",
        ])
        .arg(&bl_path)
        .args(["--node", &revoked_hex])
        .output()
        .unwrap();
    assert!(out.status.success(), "revoke failed: {:?}", out);

    // verify succeeds with correct pubkey and reports v2 + revoked node
    let out = Command::new(bin)
        .args(["blocklist", "verify", "--pubkey", &admin_pub, "--in"])
        .arg(&bl_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "verify failed: {:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("version=2"), "unexpected stdout: {stdout}");
    assert!(stdout.contains(&revoked_hex), "unexpected stdout: {stdout}");

    // verify fails with wrong pubkey
    let wrong_pub = hex::encode(Identity::generate(&mut OsRng).node_id());
    let out = Command::new(bin)
        .args(["blocklist", "verify", "--pubkey", &wrong_pub, "--in"])
        .arg(&bl_path)
        .output()
        .unwrap();
    assert!(!out.status.success(), "verify should fail with wrong key");

    let _ = std::fs::remove_dir_all(&dir);
}
