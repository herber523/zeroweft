use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use zeroweft_core::{Identity, NodeCert, NodeId, RosterBuilder, RosterEntry, SignedBlocklist};

use crate::commands::{unix_now, BlocklistAction, CertAction, RosterAction};
use crate::config::decode_key32;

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
            let now = unix_now();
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
            let updated = SignedBlocklist::sign(&admin, next_version, unix_now(), revoked);
            let target = out.unwrap_or(input);
            fs::write(&target, updated.encode())
                .map_err(|e| format!("failed to write {}: {e}", target.display()))?;
            println!(
                "revoked {} -> blocklist v{} written to {}",
                hex::encode(node_id),
                updated.version,
                target.display()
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
            let now = unix_now();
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
            if !cert.verify(&pubkey, unix_now()) {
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
            let (meta, pages) = RosterBuilder::build_pages(version, unix_now(), &entries, &admin)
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
