use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use zeroweft_core::{Identity, NodeCert, NodeId, SignedBlocklist};

use crate::commands::{unix_now, BlocklistAction, CertAction};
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
