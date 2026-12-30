use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use rand_core::{OsRng, RngCore};
use toml_edit::{value, ArrayOfTables, DocumentMut, Item, Table};
use zeroweft_core::{
    derive_node_ipv4, derive_node_ipv6, derive_x25519_public_from_ed25519, DelegationCert,
    Identity, NodeCert,
};

use crate::commands::{
    decode_enroll_uri, encode_enroll_uri, write_private_file_new, DecodedEnroll, ENROLL_TTL_SECS,
    ENROLL_URI_PREFIX,
};
use crate::config::{
    check_ipv4_collisions, decode_key32, load_config, parse_identity, parse_network_secret,
    parse_peers, resolve_addresses, resolve_config_path, set_private_permissions, toml_string,
};

pub fn cmd_init(
    config: Option<PathBuf>,
    network_secret: Option<String>,
    force: bool,
    separate_admin_key: bool,
    admin_key_out: Option<PathBuf>,
) -> Result<(), String> {
    cmd_init_inner(
        config,
        network_secret,
        force,
        separate_admin_key,
        admin_key_out,
        true,
    )
}

/// `announce_admin_mode` is false for internal auto-init during `zw join`,
/// where the admin is the inviting peer rather than this node.
fn cmd_init_inner(
    config: Option<PathBuf>,
    network_secret: Option<String>,
    force: bool,
    separate_admin_key: bool,
    admin_key_out: Option<PathBuf>,
    announce_admin_mode: bool,
) -> Result<(), String> {
    if admin_key_out.is_some() && !separate_admin_key {
        return Err("--admin-key-out requires --separate-admin-key".to_string());
    }
    let path = resolve_config_path(config)?;
    if path.exists() && !force {
        return Err(format!(
            "config {} already exists (use --force to overwrite)",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }

    // Resolve (and pre-check) the separate admin key destination before
    // writing anything, so a clash cannot leave a half-initialized node.
    let admin_key_path = if separate_admin_key {
        let dest = admin_key_out.unwrap_or_else(|| {
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|d| d.join("admin-key.hex"))
                .unwrap_or_else(|| PathBuf::from("admin-key.hex"))
        });
        if dest.exists() {
            return Err(format!(
                "admin key file {} already exists; refusing to overwrite it (move it away or pass --admin-key-out)",
                dest.display()
            ));
        }
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
        }
        Some(dest)
    } else {
        None
    };

    let secret = match network_secret {
        Some(hex_str) => decode_key32(&hex_str, "network_secret")?,
        None => {
            let mut s = [0u8; 32];
            OsRng.fill_bytes(&mut s);
            s
        }
    };
    let secret_hex = hex::encode(secret);

    let generated = Identity::generate(&mut OsRng);
    let identity = Identity::from_ed25519_bytes(generated.ed25519_secret_bytes());
    let node_id = identity.node_id();
    let ipv4 = derive_node_ipv4(&node_id);
    let ipv6 = derive_node_ipv6(&node_id);

    // Separate-admin mode: an independent admin identity whose private key
    // is written beside the config (mode 0600) for the operator to move
    // offline; only its public key lands in the config.
    let admin = admin_key_path.as_ref().map(|_| {
        let generated = Identity::generate(&mut OsRng);
        Identity::from_ed25519_bytes(generated.ed25519_secret_bytes())
    });
    if let (Some(dest), Some(admin)) = (&admin_key_path, &admin) {
        let mut hex_key = hex::encode(admin.ed25519_secret_bytes());
        hex_key.push('\n');
        write_private_file_new(dest, hex_key.as_bytes())?;
    }

    let admin_line = match &admin {
        Some(admin) => format!(
            "admin_pubkey = {}\n",
            toml_string(&hex::encode(admin.node_id()))
        ),
        None => String::new(),
    };
    let relays = [
        "wss://relay.damus.io",
        "wss://nos.lol",
        "wss://relay.primal.net",
    ]
    .iter()
    .map(|r| toml_string(r))
    .collect::<Vec<_>>()
    .join(", ");
    let content = format!(
        "[interface]\nprivate_key = {}\n\n[discovery]\ndht = true\nnostr_relays = [{relays}]\nnetwork_secret = {}\n{admin_line}",
        toml_string(&hex::encode(identity.ed25519_secret_bytes())),
        toml_string(&secret_hex)
    );
    fs::write(&path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    set_private_permissions(&path)?;

    println!("initialized {}", path.display());
    println!("node_id:        {}", hex::encode(node_id));
    println!("ipv4:           {ipv4}/10");
    println!("ipv6:           {ipv6}/16");
    println!("network_secret: {secret_hex}");
    match (&admin, &admin_key_path) {
        (Some(admin), Some(dest)) => {
            println!("admin_pubkey:   {}", hex::encode(admin.node_id()));
            println!("admin key:      {} (mode 0600)", dest.display());
            println!(
                "warning: move the admin key file offline now (back it up separately and remove it from this node); it is only needed to sign blocklists, certs, rosters, and epoch rotations"
            );
        }
        _ if announce_admin_mode => {
            println!(
                "note: admin identity = node identity (small-network mode); for a separate offline admin key, re-init with `zw init --separate-admin-key`"
            );
        }
        _ => {}
    }
    Ok(())
}

pub fn cmd_id(config: Option<PathBuf>, show_secret: bool) -> Result<(), String> {
    let path = resolve_config_path(config)?;
    let cfg = load_config(&path)?;
    let identity = parse_identity(&cfg.interface)?;
    let node_id = identity.node_id();
    let ipv4 = derive_node_ipv4(&node_id);
    let ipv6 = derive_node_ipv6(&node_id);

    println!("node_id: {}", hex::encode(node_id));
    println!("ipv4:    {ipv4}");
    println!("ipv6:    {ipv6}");
    if show_secret {
        if let Some(ref secret) = cfg.discovery.network_secret {
            println!("network_secret: {secret}");
        }
    }
    Ok(())
}

pub(crate) fn append_peer_toml(
    raw: &str,
    public_key: &str,
    name: Option<&str>,
    endpoint: Option<SocketAddr>,
) -> Result<String, String> {
    let mut doc = raw
        .parse::<DocumentMut>()
        .map_err(|e| format!("failed to parse TOML document: {e}"))?;
    let mut table = Table::new();
    table["public_key"] = value(public_key);
    if let Some(alias) = name {
        table["name"] = value(alias);
    }
    if let Some(ep) = endpoint {
        table["endpoint"] = value(ep.to_string());
    }
    match doc.get_mut("peer") {
        Some(Item::ArrayOfTables(arr)) => arr.push(table),
        None => {
            let mut arr = ArrayOfTables::new();
            arr.push(table);
            doc["peer"] = Item::ArrayOfTables(arr);
        }
        Some(_) => return Err("existing `peer` entry is not an array of tables".to_string()),
    }
    Ok(doc.to_string())
}

pub(crate) fn update_discovery_toml(
    raw: &str,
    secret_hex: &str,
    epoch: u32,
    extra: &[(&str, String)],
) -> Result<String, String> {
    let mut doc = raw
        .parse::<DocumentMut>()
        .map_err(|e| format!("failed to parse TOML document: {e}"))?;
    if !doc.contains_key("discovery") {
        let mut t = Table::new();
        t["dht"] = value(true);
        doc["discovery"] = Item::Table(t);
    }
    let Some(discovery) = doc.get_mut("discovery").and_then(Item::as_table_mut) else {
        return Err("existing `discovery` entry is not a TOML table".to_string());
    };
    discovery["network_secret"] = value(secret_hex);
    discovery["network_epoch"] = value(i64::from(epoch));
    for (k, v) in extra {
        discovery[*k] = value(v.as_str());
    }
    Ok(doc.to_string())
}

pub fn cmd_add(
    peer_node_id: String,
    name: Option<String>,
    endpoint: Option<SocketAddr>,
    config: Option<PathBuf>,
) -> Result<(), String> {
    let path = resolve_config_path(config)?;
    let node_id = decode_key32(&peer_node_id, "peer_node_id")?;
    if derive_x25519_public_from_ed25519(&node_id).is_none() {
        return Err("peer_node_id is not a valid Ed25519 public key".to_string());
    }
    let normalized = hex::encode(node_id);

    let cfg = load_config(&path)?;
    for existing in &cfg.peer {
        if let Ok(existing_id) = decode_key32(&existing.public_key, "peer.public_key") {
            if existing_id == node_id {
                return Err(format!(
                    "peer {normalized} already exists in {}",
                    path.display()
                ));
            }
        }
    }

    let existing_identity = parse_identity(&cfg.interface)?;
    let local_addrs = resolve_addresses(&cfg.interface, &existing_identity);
    let mut all_peers = parse_peers(&cfg.peer)?;
    let peer_ipv4 = derive_node_ipv4(&node_id);
    all_peers.push(zeroweft_net::PeerSpec {
        node_id,
        x25519_public: derive_x25519_public_from_ed25519(&node_id).unwrap(),
        allowed_ips: vec![ipnet::IpNet::from(std::net::IpAddr::V4(peer_ipv4))],
        endpoint,
        allowed_subnets: Vec::new(),
        acl_rules: Vec::new(),
    });
    check_ipv4_collisions(&local_addrs, &all_peers)?;

    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let updated = append_peer_toml(&raw, &normalized, name.as_deref(), endpoint)?;
    fs::write(&path, updated).map_err(|e| format!("failed to update {}: {e}", path.display()))?;
    set_private_permissions(&path)?;

    let ipv4 = derive_node_ipv4(&node_id);
    let ipv6 = derive_node_ipv6(&node_id);
    match name {
        Some(alias) => println!("added peer {alias} ({normalized})"),
        None => println!("added peer {normalized}"),
    }
    println!("peer_ipv4: {ipv4}/32");
    println!("peer_ipv6: {ipv6}/128");
    Ok(())
}

/// Renders a compact UTF-8 half-block (`▀`/`▄`/`█`/` `) QR code for terminal scanning.
pub fn render_ascii_qr(data: &str) -> Result<String, String> {
    use qrcode::types::Color;
    use qrcode::QrCode;

    let code = QrCode::new(data.as_bytes()).map_err(|e| format!("QR encoding failed: {e}"))?;
    let width = code.width();
    let colors = code.to_colors();
    let is_dark = |x: isize, y: isize| -> bool {
        if x < 0 || y < 0 || x >= width as isize || y >= width as isize {
            return false;
        }
        colors[(y as usize) * width + (x as usize)] == Color::Dark
    };

    let mut out = String::new();
    let quiet = 1isize;
    let total = width as isize + quiet * 2;
    let mut y = -quiet;
    while y < total - quiet {
        for x in -quiet..total - quiet {
            let top = is_dark(x, y);
            let bot = is_dark(x, y + 1);
            let ch = match (top, bot) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            out.push(ch);
        }
        out.push('\n');
        y += 2;
    }
    Ok(out)
}

fn cmd_invite_enroll(config: Option<PathBuf>, name: String, qr: bool) -> Result<(), String> {
    let path = resolve_config_path(config)?;
    let cfg = load_config(&path)?;
    let admin = parse_identity(&cfg.interface)?;
    let secret = parse_network_secret(&cfg.discovery)?
        .ok_or_else(|| "no network_secret configured in [discovery]".to_string())?;
    let enroll_identity = Identity::generate(&mut OsRng);
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    let now = zeroweft_net::unix_now_secs();
    let delegation = DelegationCert::sign(
        &admin,
        id,
        enroll_identity.node_id(),
        name.clone(),
        now,
        now + u64::from(ENROLL_TTL_SECS),
    )
    .map_err(|e| format!("failed to sign delegation: {e}"))?;
    let uri = encode_enroll_uri(
        &admin.node_id(),
        &secret,
        cfg.discovery.network_epoch,
        &enroll_identity.ed25519_secret_bytes(),
        &delegation,
    )?;
    eprintln!("warning: enrollment blob for '{name}' is valid 15 minutes, first claim only; send privately.");
    println!("{uri}");
    if qr {
        eprint!("{}", render_ascii_qr(&uri)?);
    }
    Ok(())
}

pub fn cmd_invite(config: Option<PathBuf>, enroll: Option<String>, qr: bool) -> Result<(), String> {
    if let Some(name) = enroll {
        return cmd_invite_enroll(config, name, qr);
    }
    let path = resolve_config_path(config)?;
    let cfg = load_config(&path)?;
    let identity = parse_identity(&cfg.interface)?;
    let secret = parse_network_secret(&cfg.discovery)?
        .ok_or_else(|| "no network_secret configured in [discovery]".to_string())?;
    let epoch = cfg.discovery.network_epoch;
    eprintln!(
        "warning: this invite URI contains network_secret; avoid shell history, logs, or screenshots. If it leaks or a member is revoked, run `zw epoch rotate` to replace the secret itself and distribute the new bundle only to current members (bumping network_epoch alone does not rotate the secret)."
    );
    let uri = format!(
        "zw://v1/{}/{}/{}",
        hex::encode(identity.node_id()),
        hex::encode(secret),
        epoch
    );
    println!("{uri}");
    if qr {
        eprint!("{}", render_ascii_qr(&uri)?);
    }
    Ok(())
}

fn cmd_join_enroll(encoded: &str, config: Option<PathBuf>, force: bool) -> Result<(), String> {
    let DecodedEnroll {
        admin_id,
        secret,
        epoch,
        enroll_key,
        delegation,
    } = decode_enroll_uri(encoded)?;
    if !delegation.verify(&admin_id, zeroweft_net::unix_now_secs()) {
        return Err("enrollment delegation invalid or expired (15 min window)".to_string());
    }
    let enroll_identity = Identity::from_ed25519_bytes(enroll_key);

    let path = resolve_config_path(config)?;
    let existed = path.exists();
    if !existed {
        cmd_init_inner(
            Some(path.clone()),
            Some(hex::encode(secret)),
            false,
            false,
            None,
            false,
        )?;
    }
    let cfg = load_config(&path)?;
    if existed && !force {
        let admin_hex = hex::encode(admin_id);
        let secret_hex = hex::encode(secret);
        if cfg
            .discovery
            .network_secret
            .as_deref()
            .is_some_and(|s| s != secret_hex)
            || cfg
                .discovery
                .admin_pubkey
                .as_deref()
                .is_some_and(|a| a != admin_hex)
        {
            return Err(format!(
                "config {} already belongs to a different network/admin (pass --force to overwrite)",
                path.display()
            ));
        }
    }
    let identity = parse_identity(&cfg.interface)?;
    let now = zeroweft_net::unix_now_secs();
    let issued_at = now.max(delegation.issued_at);
    let expires_at = delegation
        .issued_at
        .saturating_add(zeroweft_core::MAX_DELEGATED_CERT_LIFETIME_SECS);
    let cert = NodeCert::sign(
        &enroll_identity,
        identity.node_id(),
        delegation.name.clone(),
        issued_at,
        expires_at,
    )
    .map_err(|e| format!("failed to self-sign cert: {e}"))?;
    let dir = path.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let cert_path = dir.join("node-cert.bin");
    let delegation_path = dir.join("delegation.bin");
    fs::write(&cert_path, cert.encode()).map_err(|e| format!("write cert: {e}"))?;
    set_private_permissions(&cert_path)?;
    fs::write(&delegation_path, delegation.encode())
        .map_err(|e| format!("write delegation: {e}"))?;
    set_private_permissions(&delegation_path)?;

    let raw_cfg = fs::read_to_string(&path).map_err(|e| format!("read config: {e}"))?;
    let updated = update_discovery_toml(
        &raw_cfg,
        &hex::encode(secret),
        epoch,
        &[
            ("admin_pubkey", hex::encode(admin_id)),
            ("node_cert_path", cert_path.to_string_lossy().into_owned()),
            (
                "delegation_path",
                delegation_path.to_string_lossy().into_owned(),
            ),
        ],
    )?;
    fs::write(&path, updated).map_err(|e| format!("write config: {e}"))?;
    set_private_permissions(&path)?;
    println!(
        "enrolled as '{}' (cert valid 7 days, first-claim); run `zw up`",
        delegation.name
    );
    match cmd_add(
        hex::encode(admin_id),
        Some("admin".into()),
        None,
        Some(path),
    ) {
        Ok(()) => Ok(()),
        Err(e) if e.contains("already exists") => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn cmd_join(
    uri: String,
    name: Option<String>,
    config: Option<PathBuf>,
    force: bool,
) -> Result<(), String> {
    let raw_uri = if uri == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_line(&mut buf)
            .map_err(|e| format!("failed to read invite URI from stdin: {e}"))?;
        buf
    } else {
        uri
    };
    if let Some(encoded) = raw_uri.trim().strip_prefix(ENROLL_URI_PREFIX) {
        return cmd_join_enroll(encoded, config, force);
    }
    let rest = raw_uri.trim().strip_prefix("zw://v1/").ok_or_else(|| {
        "invalid invite URI: expected zw://v1/<node_id>/<secret>/<epoch>".to_string()
    })?;
    let mut parts = rest.split('/');
    let node_hex = parts.next().ok_or("missing node_id in invite URI")?;
    let secret_hex = parts.next().ok_or("missing network_secret in invite URI")?;
    let epoch_str = parts.next().ok_or("missing epoch in invite URI")?;
    if parts.next().is_some() {
        return Err("unexpected trailing segments in invite URI".into());
    }

    let peer_node_id = decode_key32(node_hex, "invite node_id")?;
    if derive_x25519_public_from_ed25519(&peer_node_id).is_none() {
        return Err("invite node_id is not a valid Ed25519 public key".into());
    }
    let secret = decode_key32(secret_hex, "invite network_secret")?;
    let epoch: u32 = epoch_str
        .parse()
        .map_err(|_| format!("invalid epoch '{epoch_str}' in invite URI"))?;

    let path = resolve_config_path(config)?;
    let existed = path.exists();
    if !existed {
        cmd_init_inner(
            Some(path.clone()),
            Some(hex::encode(secret)),
            false,
            false,
            None,
            false,
        )?;
    } else if !force {
        let cfg = load_config(&path)?;
        let new_secret_hex = hex::encode(secret);
        if cfg
            .discovery
            .network_secret
            .as_deref()
            .is_some_and(|s| s != new_secret_hex)
        {
            return Err(format!(
                "config {} already belongs to a different network (pass --force to overwrite)",
                path.display()
            ));
        }
    }

    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let updated = update_discovery_toml(&raw, &hex::encode(secret), epoch, &[])?;
    fs::write(&path, updated).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    set_private_permissions(&path)?;

    cmd_add(hex::encode(peer_node_id), name, None, Some(path))
}

pub fn cmd_keygen() {
    let generated = Identity::generate(&mut OsRng);
    let identity = Identity::from_ed25519_bytes(generated.ed25519_secret_bytes());
    let node_id = identity.node_id();
    let ipv4 = derive_node_ipv4(&node_id);

    println!("# zeroweft minimal config (keep private_key secret!)");
    println!("[interface]");
    println!(
        "private_key = {}",
        toml_string(&hex::encode(identity.ed25519_secret_bytes()))
    );
    println!("# Optional overrides:");
    println!("# address = [{}]", toml_string(&format!("{ipv4}/10")));
    println!("# listen_port = 51877");
    println!("# mtu = 1280");
    println!();
    println!("# Share this NodeID with peers:");
    println!("# public_key = {}", toml_string(&hex::encode(node_id)));
    println!("# derived_ipv4 = {}", toml_string(&ipv4.to_string()));
    println!();
    println!("[discovery]");
    println!("dht = true");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FileConfig;

    fn sample_config() -> String {
        let id = Identity::generate(&mut OsRng);
        format!(
            "[interface]\nprivate_key = {}\n\n[discovery]\ndht = true\n",
            toml_string(&hex::encode(id.ed25519_secret_bytes()))
        )
    }

    #[test]
    fn toml_edit_safely_escapes_malicious_peer_names() {
        let base = sample_config();
        let peer_id = hex::encode(Identity::generate(&mut OsRng).node_id());
        let nasty_name = "alice\"\n[discovery]\nnetwork_epoch = 999\n# [peer] \"\\";

        let updated = append_peer_toml(&base, &peer_id, Some(nasty_name), None).unwrap();
        let parsed: FileConfig = toml::from_str(&updated).expect("updated TOML must stay valid");

        assert_eq!(parsed.peer.len(), 1);
        assert_eq!(parsed.peer[0].public_key, peer_id);
        assert_eq!(parsed.peer[0].name.as_deref(), Some(nasty_name));
        assert_eq!(
            parsed.discovery.network_epoch,
            zeroweft_net::DEFAULT_NETWORK_EPOCH
        );
    }

    #[test]
    fn toml_edit_update_discovery_escapes_paths_with_special_chars() {
        let base = sample_config();
        let secret_hex = hex::encode([0xabu8; 32]);
        let admin_hex = hex::encode(Identity::generate(&mut OsRng).node_id());
        let weird_path = "/tmp/my \"dir\" [1]\nnode-cert.bin".to_string();

        let updated = update_discovery_toml(
            &base,
            &secret_hex,
            7,
            &[
                ("admin_pubkey", admin_hex.clone()),
                ("node_cert_path", weird_path.clone()),
            ],
        )
        .unwrap();
        let parsed: FileConfig = toml::from_str(&updated).expect("updated TOML must stay valid");

        assert_eq!(
            parsed.discovery.network_secret.as_deref(),
            Some(secret_hex.as_str())
        );
        assert_eq!(parsed.discovery.network_epoch, 7);
        assert_eq!(
            parsed.discovery.admin_pubkey.as_deref(),
            Some(admin_hex.as_str())
        );
        assert_eq!(
            parsed
                .discovery
                .node_cert_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            Some(weird_path)
        );
    }

    #[test]
    fn render_ascii_qr_emits_half_block_matrix_for_enroll_uri() {
        let uri = "zw://e/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let qr = render_ascii_qr(uri).unwrap();
        assert!(!qr.trim().is_empty());
        assert!(qr.contains('█') || qr.contains('▀') || qr.contains('▄'));
        assert!(qr.lines().count() >= 10);
    }
}
