use std::process::Command;

use rand_core::OsRng;
use zeroweft_core::{derive_node_ipv4, Identity};

#[test]
fn zero_config_cli_init_id_add_status_flow() {
    let bin = env!("CARGO_BIN_EXE_zw");
    let dir = std::env::temp_dir().join(format!("zeroweft-zcfg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg_path = dir.join("node.toml");

    // 1. zw init (using ZW_CONFIG env var, zero --config flags)
    let out = Command::new(bin)
        .env("ZW_CONFIG", &cfg_path)
        .arg("init")
        .output()
        .unwrap();
    assert!(out.status.success(), "init failed: {:?}", out);
    let content = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(content.contains("private_key ="));
    assert!(content.contains("dht = true"));
    assert!(content.contains("wss://relay.damus.io"));
    assert!(content.contains("wss://nos.lol"));
    assert!(content.contains("wss://relay.primal.net"));
    assert!(content.contains("network_secret ="));
    assert!(!content.contains("x25519_private_key"));

    // 2. zw id
    let out = Command::new(bin)
        .env("ZW_CONFIG", &cfg_path)
        .arg("id")
        .output()
        .unwrap();
    assert!(out.status.success(), "id failed: {:?}", out);
    let id_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(id_stdout.contains("node_id:"), "{id_stdout}");
    assert!(id_stdout.contains("ipv4:    100."), "{id_stdout}");
    assert!(id_stdout.contains("ipv6:    fd7a:"), "{id_stdout}");

    // 3. zw add <peer_node_id> --name laptop
    let peer = Identity::generate(&mut OsRng);
    let peer_hex = hex::encode(peer.node_id());
    let peer_ipv4 = derive_node_ipv4(&peer.node_id());

    let out = Command::new(bin)
        .env("ZW_CONFIG", &cfg_path)
        .args(["add", &peer_hex, "--name", "laptop"])
        .output()
        .unwrap();
    assert!(out.status.success(), "add failed: {:?}", out);
    let add_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(add_stdout.contains("laptop"), "{add_stdout}");
    assert!(
        add_stdout.contains(&format!("{peer_ipv4}/32")),
        "{add_stdout}"
    );

    // Duplicate add must fail cleanly.
    let dup = Command::new(bin)
        .env("ZW_CONFIG", &cfg_path)
        .args(["add", &peer_hex])
        .output()
        .unwrap();
    assert!(!dup.status.success(), "duplicate add should fail");

    // 4. zw status (zero flags)
    let out = Command::new(bin)
        .env("ZW_CONFIG", &cfg_path)
        .arg("status")
        .output()
        .unwrap();
    assert!(out.status.success(), "status failed: {:?}", out);
    let status_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(status_stdout.contains("laptop"), "{status_stdout}");
    assert!(status_stdout.contains(&peer_hex), "{status_stdout}");
    assert!(
        status_stdout.contains(&format!("{peer_ipv4}/32")),
        "{status_stdout}"
    );
    assert!(
        status_stdout.contains("listen_port:       0"),
        "{status_stdout}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Verify zw init wrote mode 0600.
        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 on node.toml, got {:o}", mode);

        // Relaxing permissions to 0644 must cause zw id/status to fail with chmod hint.
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let bad = Command::new(bin)
            .env("ZW_CONFIG", &cfg_path)
            .arg("id")
            .output()
            .unwrap();
        assert!(!bad.status.success(), "expected failure for 0644 config");
        let stderr = String::from_utf8_lossy(&bad.stderr);
        assert!(stderr.contains("chmod 600"), "unexpected stderr: {stderr}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}
