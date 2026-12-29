use std::fs;

use zeroweft_core::{Identity, NodeCert, NodeId, SignedBlocklist};

use crate::commands::{unix_now, BlocklistAction, CertAction};
use crate::config::decode_key32;

pub fn cmd_blocklist(action: BlocklistAction) -> Result<(), String> {
    match action {
        BlocklistAction::Init { key, out } => {
            let secret = decode_key32(&key, "key")?;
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
            input,
            node,
            out,
        } => {
            let secret = decode_key32(&key, "key")?;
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
            node,
            name,
            days,
            out,
        } => {
            let secret = decode_key32(&admin_key, "admin-key")?;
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
