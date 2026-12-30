use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use rand_core::{OsRng, RngCore};
use zeroweft_core::{
    Identity, NodeCert, NodeId, RosterBuilder, RosterEntry, SignedBlocklist, SignedEpochKey,
};

use crate::commands::node::update_discovery_toml;
use crate::commands::{
    write_private_file_new, BlocklistAction, CertAction, EpochAction, RosterAction,
};
use crate::config::{
    decode_key32, load_config, parse_admin_pubkey, parse_identity, parse_network_secret,
    resolve_config_path, set_private_permissions,
};

fn read_secret_key(
    inline: Option<String>,
    key_file: Option<PathBuf>,
    flag_name: &str,
) -> Result<[u8; 32], String> {
    if let Some(path) = key_file {
        let raw = if path == Path::new("-") {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("failed to read --{flag_name}-file from stdin: {e}"))?;
            buf
        } else {
            fs::read_to_string(&path)
                .map_err(|e| format!("failed to read --{flag_name}-file {}: {e}", path.display()))?
        };
        return decode_key32(&raw, &format!("{flag_name}-file"));
    }
    if let Some(hex_key) = inline {
        eprintln!(
            "warning: --{flag_name} exposes key material in argv/ps; prefer --{flag_name}-file"
        );
        return decode_key32(&hex_key, flag_name);
    }
    Err(format!(
        "missing admin key: pass --{flag_name}-file <path> (or `-` for stdin)"
    ))
}

pub fn cmd_blocklist(action: BlocklistAction) -> Result<(), String> {
    match action {
        BlocklistAction::Init { key, key_file, out } => {
            let secret = read_secret_key(key, key_file, "key")?;
            let admin = Identity::from_ed25519_bytes(secret);
            let now = zeroweft_net::unix_now_secs();
            let list = SignedBlocklist::sign(&admin, 1, now, Vec::new());
            fs::write(&out, list.encode())
                .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
            println!(
                "initialized signed blocklist v1 at {} (admin={})",
                out.display(),
                hex::encode(admin.node_id())
            );
            Ok(())
        }
        BlocklistAction::Revoke {
            key,
            key_file,
            input,
            node,
            out,
        } => {
            let secret = read_secret_key(key, key_file, "key")?;
            let admin = Identity::from_ed25519_bytes(secret);
            let node_id: NodeId = decode_key32(&node, "node")?;

            let raw =
                fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let current = SignedBlocklist::decode(&raw)
                .map_err(|e| format!("failed to decode {}: {e}", input.display()))?;
            if !current.verify(&admin.node_id()) {
                return Err("existing blocklist signature does not match --key".to_string());
            }

            let mut revoked = current.revoked_nodes;
            if !revoked.contains(&node_id) {
                revoked.push(node_id);
            }
            let next_version = current.version + 1;
            let updated =
                SignedBlocklist::sign(&admin, next_version, zeroweft_net::unix_now_secs(), revoked);
            let target = out.unwrap_or(input);
            fs::write(&target, updated.encode())
                .map_err(|e| format!("failed to write {}: {e}", target.display()))?;
            println!(
                "revoked {} -> blocklist v{} written to {}",
                hex::encode(node_id),
                updated.version,
                target.display()
            );
            eprintln!(
                "warning: revocation does not erase the revoked peer's knowledge of \
                 network_secret. Run `zw epoch rotate` to replace the secret itself and \
                 distribute the new bundle only to remaining members (never to the \
                 revoked peer); members then run `zw epoch apply <bundle>` and restart."
            );
            Ok(())
        }
        BlocklistAction::Verify { pubkey, input } => {
            let admin_pubkey: NodeId = decode_key32(&pubkey, "pubkey")?;
            let raw =
                fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let list = SignedBlocklist::decode(&raw)
                .map_err(|e| format!("failed to decode {}: {e}", input.display()))?;
            if !list.verify(&admin_pubkey) {
                return Err("invalid blocklist signature".to_string());
            }
            println!(
                "valid: version={} issued_at={}",
                list.version, list.issued_at
            );
            println!("revoked ({}):", list.revoked_nodes.len());
            for node in list.revoked_nodes {
                println!("  - {}", hex::encode(node));
            }
            Ok(())
        }
    }
}

pub fn cmd_epoch(action: EpochAction) -> Result<(), String> {
    match action {
        EpochAction::Rotate {
            config,
            out,
            admin_key_file,
        } => cmd_epoch_rotate(config, out, admin_key_file),
        EpochAction::Apply { bundle, config } => cmd_epoch_apply(bundle, config),
    }
}

fn cmd_epoch_rotate(
    config: Option<PathBuf>,
    out: Option<PathBuf>,
    admin_key_file: Option<PathBuf>,
) -> Result<(), String> {
    let path = resolve_config_path(config)?;
    let cfg = load_config(&path)?;
    let identity = parse_identity(&cfg.interface)?;
    let current_epoch = cfg.discovery.network_epoch;
    let new_epoch = current_epoch
        .checked_add(1)
        .ok_or_else(|| "network_epoch is already u32::MAX; cannot rotate".to_string())?;

    // Signer: the separate admin key when provided, otherwise this node's
    // interface identity (small-network mode, where admin == node).
    let signer = match admin_key_file {
        Some(key_file) => {
            Identity::from_ed25519_bytes(read_secret_key(None, Some(key_file), "admin-key")?)
        }
        None => identity.clone(),
    };
    if let Some(admin_pubkey) = parse_admin_pubkey(&cfg.discovery)? {
        if signer.node_id() != admin_pubkey {
            return Err(
                "configured admin_pubkey is not this node's identity (separate-admin mode): \
                 pass --admin-key-file <path> with the offline admin key to sign the rotation"
                    .to_string(),
            );
        }
    }

    // True rotation: fresh random secret, unrelated to the old one, so
    // holders of the old secret (e.g. a revoked peer) cannot derive it.
    let old_secret = parse_network_secret(&cfg.discovery)?;
    let mut new_key = [0u8; 32];
    loop {
        OsRng.fill_bytes(&mut new_key);
        if old_secret != Some(new_key) {
            break;
        }
    }
    let bundle = SignedEpochKey::sign(&signer, new_epoch, new_key, zeroweft_net::unix_now_secs());

    let bundle_path = out.unwrap_or_else(|| {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|d| d.join(format!("epoch-{new_epoch}.bundle")))
            .unwrap_or_else(|| PathBuf::from(format!("epoch-{new_epoch}.bundle")))
    });
    // Write the bundle first: if this fails, config is untouched. If the
    // config update then fails, `zw epoch apply` on this bundle completes it.
    write_private_file_new(&bundle_path, &bundle.encode_gossip())?;

    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let updated =
        update_discovery_toml(&raw, &hex::encode(new_key), new_epoch, &[]).map_err(|e| {
            format!(
                "{e} (bundle already written to {}; run `zw epoch apply {}` to finish)",
                bundle_path.display(),
                bundle_path.display()
            )
        })?;
    fs::write(&path, updated).map_err(|e| {
        format!(
            "failed to update {}: {e} (bundle already written to {}; run `zw epoch apply {}` to finish)",
            path.display(),
            bundle_path.display(),
            bundle_path.display()
        )
    })?;
    set_private_permissions(&path)?;

    println!(
        "rotated network_secret: epoch {current_epoch} -> {new_epoch} (config {} updated)",
        path.display()
    );
    println!(
        "bundle: {} (mode 0600; contains the new network_secret - treat it as a secret)",
        bundle_path.display()
    );
    println!("next steps:");
    println!(
        "  1. distribute the bundle privately to current members only; do NOT give it to revoked/removed peers"
    );
    println!(
        "  2. each member runs `zw epoch apply <bundle>`, then restarts `zw up` - discovery switches only after restart"
    );
    println!("  3. restart this node (`zw up`) to switch its discovery to the new secret");
    println!(
        "until every member has restarted, discovery is partitioned between old- and new-epoch nodes; established sessions and known endpoints keep working"
    );
    Ok(())
}

fn cmd_epoch_apply(bundle: PathBuf, config: Option<PathBuf>) -> Result<(), String> {
    let path = resolve_config_path(config)?;
    let cfg = load_config(&path)?;
    let identity = parse_identity(&cfg.interface)?;
    // Verify against the configured admin; in small-network mode (no
    // admin_pubkey configured) the admin is this node itself.
    let admin_pubkey = parse_admin_pubkey(&cfg.discovery)?.unwrap_or_else(|| identity.node_id());

    let raw = fs::read(&bundle)
        .map_err(|e| format!("failed to read bundle {}: {e}", bundle.display()))?;
    let epoch_key = SignedEpochKey::decode_gossip(&raw)
        .or_else(|_| SignedEpochKey::decode(&raw))
        .map_err(|e| format!("failed to decode epoch bundle {}: {e}", bundle.display()))?;
    if !epoch_key.verify(&admin_pubkey) {
        return Err(
            "epoch bundle signature does not match the configured admin_pubkey".to_string(),
        );
    }
    if epoch_key.epoch <= cfg.discovery.network_epoch {
        return Err(format!(
            "stale epoch bundle: epoch {} is not greater than current network_epoch {}",
            epoch_key.epoch, cfg.discovery.network_epoch
        ));
    }

    let raw_cfg =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let updated =
        update_discovery_toml(&raw_cfg, &hex::encode(epoch_key.key), epoch_key.epoch, &[])?;
    fs::write(&path, updated).map_err(|e| format!("failed to update {}: {e}", path.display()))?;
    set_private_permissions(&path)?;

    println!(
        "applied epoch {} to {} (network_secret replaced)",
        epoch_key.epoch,
        path.display()
    );
    println!(
        "restart `zw up` to switch discovery to the new secret; until then this node still discovers under the old epoch"
    );
    println!("do not share the bundle with revoked/removed peers");
    Ok(())
}

pub fn cmd_cert(action: CertAction) -> Result<(), String> {
    match action {
        CertAction::Issue {
            admin_key,
            admin_key_file,
            node,
            name,
            days,
            out,
        } => {
            let secret = read_secret_key(admin_key, admin_key_file, "admin-key")?;
            let admin = Identity::from_ed25519_bytes(secret);
            let node_id: NodeId = decode_key32(&node, "node")?;
            let now = zeroweft_net::unix_now_secs();
            let expires_at = now.saturating_add(days.saturating_mul(86_400));
            let cert = NodeCert::sign(&admin, node_id, name, now, expires_at)
                .map_err(|e| format!("failed to issue cert: {e}"))?;
            fs::write(&out, cert.encode())
                .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
            println!(
                "issued cert for {} ({}) valid until {} -> {}",
                cert.name,
                hex::encode(cert.node_id),
                cert.expires_at,
                out.display()
            );
            Ok(())
        }
        CertAction::Verify {
            admin_pubkey,
            input,
        } => {
            let pubkey: NodeId = decode_key32(&admin_pubkey, "admin-pubkey")?;
            let raw =
                fs::read(&input).map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let cert = NodeCert::decode(&raw)
                .map_err(|e| format!("failed to decode {}: {e}", input.display()))?;
            if !cert.verify(&pubkey, zeroweft_net::unix_now_secs()) {
                return Err("invalid or expired node certificate".to_string());
            }
            println!(
                "valid: node_id={} name={} issued_at={} expires_at={}",
                hex::encode(cert.node_id),
                cert.name,
                cert.issued_at,
                cert.expires_at
            );
            Ok(())
        }
    }
}

/// Parses `<node_id_hex>[:<name>][:routes=c1,c2][:acls=r1,r2]` into a [`RosterEntry`].
/// Preserves colons inside IPv6 CIDRs (e.g. `fd7a:1::/48`) and ACL rules (e.g. `tcp:22`).
pub fn parse_roster_peer_spec(spec: &str) -> Result<RosterEntry, String> {
    let (node_hex, rest) = match spec.split_once(':') {
        Some((h, r)) => (h, r),
        None => (spec, ""),
    };
    let node_id: NodeId = decode_key32(node_hex, "peer node_id")?;

    // Locate optional `routes=` and `acls=` tags (at start of rest or preceded by `:`).
    let mut markers: Vec<(usize, usize, &str)> = Vec::new();
    for key in ["routes=", "acls="] {
        let needle_colon = format!(":{key}");
        if rest.starts_with(key) {
            markers.push((0, key.len(), key));
        } else if let Some(pos) = rest.find(&needle_colon) {
            markers.push((pos, pos + needle_colon.len(), key));
        }
    }
    markers.sort_by_key(|m| m.0);

    let name_end = markers.first().map_or(rest.len(), |m| m.0);
    let name = rest[..name_end].to_string();
    let mut advertised_routes = Vec::new();
    let mut acl_rules = Vec::new();

    for (i, &(_, val_start, key)) in markers.iter().enumerate() {
        let val_end = markers.get(i + 1).map_or(rest.len(), |m| m.0);
        let items: Vec<String> = rest[val_start..val_end]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if key == "routes=" {
            advertised_routes = items;
        } else {
            acl_rules = items;
        }
    }
    Ok(RosterEntry {
        node_id,
        name,
        advertised_routes,
        acl_rules,
    })
}

pub fn cmd_roster(action: RosterAction) -> Result<(), String> {
    match action {
        RosterAction::Build {
            key_file,
            version,
            peers,
            out,
        } => {
            let secret = read_secret_key(None, Some(key_file), "key")?;
            let admin = Identity::from_ed25519_bytes(secret);
            let mut entries = Vec::with_capacity(peers.len());
            for spec in &peers {
                entries.push(parse_roster_peer_spec(spec)?);
            }
            let (meta, pages) = RosterBuilder::build_pages(
                version,
                zeroweft_net::unix_now_secs(),
                &entries,
                &admin,
            )
            .map_err(|e| format!("failed to build signed roster: {e}"))?;
            fs::create_dir_all(&out)
                .map_err(|e| format!("failed to create {}: {e}", out.display()))?;
            let meta_path = out.join("meta.bin");
            fs::write(&meta_path, meta.encode())
                .map_err(|e| format!("failed to write {}: {e}", meta_path.display()))?;
            for page in &pages {
                let p = out.join(format!("p{}.bin", page.page_index));
                fs::write(&p, page.encode())
                    .map_err(|e| format!("failed to write {}: {e}", p.display()))?;
            }
            println!(
                "built signed roster v{} ({} page(s), {} peer(s)) -> {}",
                meta.version,
                pages.len(),
                entries.len(),
                out.display()
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_roster_peer_spec_with_routes_and_acls() {
        let id = Identity::generate(&mut rand_core::OsRng);
        let hex_id = hex::encode(id.node_id());
        let spec = format!("{hex_id}:office:routes=10.0.0.0/24,192.168.10.0/24:acls=tcp:22,icmp");
        let entry = parse_roster_peer_spec(&spec).unwrap();
        assert_eq!(entry.node_id, id.node_id());
        assert_eq!(entry.name, "office");
        assert_eq!(
            entry.advertised_routes,
            vec!["10.0.0.0/24", "192.168.10.0/24"]
        );
        assert_eq!(entry.acl_rules, vec!["tcp:22", "icmp"]);
    }
}
