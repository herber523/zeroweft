use std::path::{Path, PathBuf};
use std::process::Command;

use zeroweft_core::Identity;

fn zw_paths(args: &[&Path]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_zw"))
        .args(args)
        .output()
        .unwrap()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("zeroweft-epoch-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config_value(config: &Path, key: &str) -> Option<String> {
    let raw = std::fs::read_to_string(config).unwrap();
    raw.lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix(key)
            .and_then(|rest| rest.trim().strip_prefix('='))
            .map(|v| v.trim().trim_matches('"').to_string())
    })
}

#[cfg(unix)]
fn assert_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{} mode {mode:o}", path.display());
}

#[test]
fn epoch_rotate_and_apply_across_nodes() {
    let dir = temp_dir("rotate-apply");
    let admin_cfg = dir.join("admin.toml");
    let member_cfg = dir.join("member.toml");

    let out = zw_paths(&[Path::new("init"), Path::new("--config"), &admin_cfg]);
    assert!(out.status.success(), "admin init: {:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("small-network mode"), "{stdout}");
    let admin_node_id = stdout
        .lines()
        .find_map(|l| l.strip_prefix("node_id:"))
        .map(|v| v.trim().to_string())
        .unwrap();
    let old_secret = config_value(&admin_cfg, "network_secret").unwrap();

    let out = zw_paths(&[Path::new("init"), Path::new("--config"), &member_cfg]);
    assert!(out.status.success(), "member init: {:?}", out);
    // Point the member at the admin (discovery is the last section).
    let mut member_raw = std::fs::read_to_string(&member_cfg).unwrap();
    member_raw.push_str(&format!(
        "admin_pubkey = {}\n",
        toml_edit::Value::from(admin_node_id.as_str())
    ));
    std::fs::write(&member_cfg, member_raw).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&member_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Rotate on the admin node.
    let bundle = dir.join("epoch.bundle");
    let out = Command::new(env!("CARGO_BIN_EXE_zw"))
        .args(["epoch", "rotate", "--config"])
        .arg(&admin_cfg)
        .arg("--out")
        .arg(&bundle)
        .output()
        .unwrap();
    assert!(out.status.success(), "rotate: {:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("epoch 1 -> 2"), "{stdout}");
    assert!(stdout.contains("do NOT give it to revoked"), "{stdout}");
    assert!(stdout.contains("restart"), "{stdout}");
    #[cfg(unix)]
    assert_mode_0600(&bundle);

    let new_secret = config_value(&admin_cfg, "network_secret").unwrap();
    assert_ne!(new_secret, old_secret, "rotation must replace the secret");
    assert_eq!(
        config_value(&admin_cfg, "network_epoch").as_deref(),
        Some("2")
    );

    // Member applies the bundle and lands on the same secret/epoch.
    let out = Command::new(env!("CARGO_BIN_EXE_zw"))
        .args(["epoch", "apply"])
        .arg(&bundle)
        .arg("--config")
        .arg(&member_cfg)
        .output()
        .unwrap();
    assert!(out.status.success(), "apply: {:?}", out);
    assert_eq!(
        config_value(&member_cfg, "network_secret").as_deref(),
        Some(new_secret.as_str())
    );
    assert_eq!(
        config_value(&member_cfg, "network_epoch").as_deref(),
        Some("2")
    );

    // Re-applying the same bundle is stale and must fail.
    let out = Command::new(env!("CARGO_BIN_EXE_zw"))
        .args(["epoch", "apply"])
        .arg(&bundle)
        .arg("--config")
        .arg(&member_cfg)
        .output()
        .unwrap();
    assert!(!out.status.success(), "stale apply must fail: {:?}", out);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn init_separate_admin_key_and_rotate_with_it() {
    let dir = temp_dir("separate-admin");
    let cfg = dir.join("node.toml");

    let out = Command::new(env!("CARGO_BIN_EXE_zw"))
        .args(["init", "--separate-admin-key", "--config"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(out.status.success(), "init: {:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("move the admin key file offline"),
        "{stdout}"
    );

    let admin_key_path = dir.join("admin-key.hex");
    assert!(admin_key_path.exists());
    #[cfg(unix)]
    assert_mode_0600(&admin_key_path);

    let admin_pubkey = config_value(&cfg, "admin_pubkey").expect("admin_pubkey in config");
    let node_id = stdout
        .lines()
        .find_map(|l| l.strip_prefix("node_id:"))
        .map(|v| v.trim().to_string())
        .unwrap();
    assert_ne!(admin_pubkey, node_id);

    // The key file really is the admin identity named in the config.
    let admin_secret = std::fs::read_to_string(&admin_key_path).unwrap();
    let secret_bytes: [u8; 32] = hex::decode(admin_secret.trim())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        hex::encode(Identity::from_ed25519_bytes(secret_bytes).node_id()),
        admin_pubkey
    );

    // Rotating without the offline admin key must fail (interface != admin).
    let out = Command::new(env!("CARGO_BIN_EXE_zw"))
        .args(["epoch", "rotate", "--config"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!out.status.success(), "rotate without admin key: {:?}", out);

    // With --admin-key-file it succeeds and writes the default bundle.
    let out = Command::new(env!("CARGO_BIN_EXE_zw"))
        .args(["epoch", "rotate", "--config"])
        .arg(&cfg)
        .arg("--admin-key-file")
        .arg(&admin_key_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "rotate with admin key: {:?}", out);
    assert!(dir.join("epoch-2.bundle").exists());
    assert_eq!(config_value(&cfg, "network_epoch").as_deref(), Some("2"));

    let _ = std::fs::remove_dir_all(&dir);
}
