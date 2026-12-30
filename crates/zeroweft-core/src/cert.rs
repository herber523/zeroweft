//! Compact Ed25519 admin-signed node identity certificate (`NodeCert`).

use crate::crypto::{verify_bytes, Identity, NodeId};
use crate::CoreError;

/// Current binary format version for [`NodeCert`].
pub const NODE_CERT_VERSION: u8 = 1;

/// Maximum UTF-8 byte length of a node certificate display name.
pub const MAX_CERT_NAME_LEN: usize = 32;

/// Clock-skew allowance applied symmetrically during cert verification:
/// `issued_at` may be up to this far in the future and `expires_at` may be
/// up to this far in the past. Without a trusted time source every check is
/// relative; 300s matches common practice (Kerberos/JWT leeway) and covers
/// unsynced home machines without materially extending credential lifetime.
/// Note this also extends the 15-minute delegation claim window by 300s.
pub const CLOCK_SKEW_ALLOWANCE_SECS: u64 = 300;

/// Back-compat alias: future-`issued_at` bound, now the symmetric allowance.
pub const MAX_CERT_FUTURE_SKEW_SECS: u64 = CLOCK_SKEW_ALLOWANCE_SECS;

/// Maximum lifetime (`expires_at - issued_at`) of a [`NodeCert`]: 90 days.
///
/// Enforced by both [`NodeCert::sign`] (refuses to mint) and
/// [`NodeCert::verify`] (refuses to accept, even with a valid admin
/// signature), so a leaked or mis-issued admin key cannot create
/// effectively permanent node credentials and revocation-by-expiry stays
/// meaningful. Delegated certs are unaffected in practice: they are already
/// capped at [`MAX_DELEGATED_CERT_LIFETIME_SECS`] (7 days).
pub const MAX_NODE_CERT_LIFETIME_SECS: u64 = 90 * 86_400;

const CERT_DOMAIN: &[u8] = b"zeroweft-v1-node-cert";

/// Admin-signed certificate binding a `NodeId` to a short human-readable name and expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCert {
    pub version: u8,
    pub node_id: NodeId,
    pub name: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub admin_sig: [u8; 64],
}

impl NodeCert {
    /// Creates and signs a new certificate with the admin's Ed25519 identity.
    pub fn sign(
        admin: &Identity,
        node_id: NodeId,
        name: String,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, CoreError> {
        if name.len() > MAX_CERT_NAME_LEN {
            return Err(CoreError::InvalidWire("cert name exceeds 32 bytes"));
        }
        if expires_at <= issued_at {
            return Err(CoreError::InvalidWire(
                "cert expires_at must be > issued_at",
            ));
        }
        if expires_at - issued_at > MAX_NODE_CERT_LIFETIME_SECS {
            return Err(CoreError::InvalidWire(
                "cert lifetime exceeds MAX_NODE_CERT_LIFETIME_SECS (90 days)",
            ));
        }
        let unsigned = encode_unsigned(NODE_CERT_VERSION, &node_id, &name, issued_at, expires_at);
        let payload = signing_payload(&unsigned);
        let admin_sig = admin.sign(&payload);
        Ok(Self {
            version: NODE_CERT_VERSION,
            node_id,
            name,
            issued_at,
            expires_at,
            admin_sig,
        })
    }

    /// Verifies the admin signature, expiry, and `issued_at` clock skew bound.
    pub fn verify(&self, admin_pubkey: &NodeId, now_secs: u64) -> bool {
        if self.version != NODE_CERT_VERSION || self.name.len() > MAX_CERT_NAME_LEN {
            return false;
        }
        if self.expires_at <= self.issued_at {
            return false;
        }
        if self.expires_at - self.issued_at > MAX_NODE_CERT_LIFETIME_SECS {
            return false;
        }
        if self.issued_at > now_secs.saturating_add(MAX_CERT_FUTURE_SKEW_SECS) {
            return false;
        }
        if now_secs >= self.expires_at.saturating_add(CLOCK_SKEW_ALLOWANCE_SECS) {
            return false;
        }
        let unsigned = encode_unsigned(
            self.version,
            &self.node_id,
            &self.name,
            self.issued_at,
            self.expires_at,
        );
        let payload = signing_payload(&unsigned);
        verify_bytes(admin_pubkey, &payload, &self.admin_sig)
    }

    /// Encodes the certificate in explicit big-endian binary format.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_unsigned(
            self.version,
            &self.node_id,
            &self.name,
            self.issued_at,
            self.expires_at,
        );
        out.extend_from_slice(&self.admin_sig);
        out
    }

    /// Decodes a certificate from binary format.
    pub fn decode(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.len() < 1 + 32 + 1 + 8 + 8 + 64 {
            return Err(CoreError::InvalidWire("node cert too short"));
        }
        let version = raw[0];
        if version != NODE_CERT_VERSION {
            return Err(CoreError::InvalidWire("unsupported node cert version"));
        }
        let node_id: NodeId = raw[1..33].try_into().unwrap();
        let name_len = raw[33] as usize;
        if name_len > MAX_CERT_NAME_LEN {
            return Err(CoreError::InvalidWire("node cert name exceeds 32 bytes"));
        }
        let expected_len = 34 + name_len + 8 + 8 + 64;
        if raw.len() != expected_len {
            return Err(CoreError::InvalidWire("node cert length mismatch"));
        }
        let name_bytes = &raw[34..34 + name_len];
        let name = core::str::from_utf8(name_bytes)
            .map_err(|_| CoreError::InvalidWire("node cert name is not valid UTF-8"))?
            .to_string();
        let off = 34 + name_len;
        let issued_at = u64::from_be_bytes(raw[off..off + 8].try_into().unwrap());
        let expires_at = u64::from_be_bytes(raw[off + 8..off + 16].try_into().unwrap());
        let admin_sig: [u8; 64] = raw[off + 16..off + 80].try_into().unwrap();
        Ok(Self {
            version,
            node_id,
            name,
            issued_at,
            expires_at,
            admin_sig,
        })
    }
}

fn encode_unsigned(
    version: u8,
    node_id: &NodeId,
    name: &str,
    issued_at: u64,
    expires_at: u64,
) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let mut out = Vec::with_capacity(1 + 32 + 1 + name_bytes.len() + 8 + 8 + 64);
    out.push(version);
    out.extend_from_slice(node_id);
    out.push(name_bytes.len() as u8);
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&issued_at.to_be_bytes());
    out.extend_from_slice(&expires_at.to_be_bytes());
    out
}

fn signing_payload(unsigned: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CERT_DOMAIN.len() + unsigned.len());
    out.extend_from_slice(CERT_DOMAIN);
    out.extend_from_slice(unsigned);
    out
}

/// Admin-signed short-lived delegation authorizing an enrollment key to sign
/// exactly one named NodeCert (first-claim enforced by gossip; see tunnel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationCert {
    pub id: [u8; 16],
    pub enroll_pubkey: NodeId,
    pub name: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub admin_sig: [u8; 64],
}

const DELEGATION_DOMAIN: &[u8] = b"zeroweft-v1-enroll-delegation";
/// Self-signed certs from a delegation may live at most this long.
pub const MAX_DELEGATED_CERT_LIFETIME_SECS: u64 = 7 * 86_400;

impl DelegationCert {
    pub fn sign(
        admin: &Identity,
        id: [u8; 16],
        enroll_pubkey: NodeId,
        name: String,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, CoreError> {
        if name.len() > MAX_CERT_NAME_LEN || expires_at <= issued_at {
            return Err(CoreError::InvalidWire("invalid delegation"));
        }
        let unsigned =
            encode_delegation_unsigned(&id, &enroll_pubkey, &name, issued_at, expires_at);
        let mut payload = DELEGATION_DOMAIN.to_vec();
        payload.extend_from_slice(&unsigned);
        Ok(Self {
            id,
            enroll_pubkey,
            name,
            issued_at,
            expires_at,
            admin_sig: admin.sign(&payload),
        })
    }

    pub fn verify_signature(&self, admin_pubkey: &NodeId) -> bool {
        if self.name.len() > MAX_CERT_NAME_LEN || self.expires_at <= self.issued_at {
            return false;
        }
        let unsigned = encode_delegation_unsigned(
            &self.id,
            &self.enroll_pubkey,
            &self.name,
            self.issued_at,
            self.expires_at,
        );
        let mut payload = DELEGATION_DOMAIN.to_vec();
        payload.extend_from_slice(&unsigned);
        verify_bytes(admin_pubkey, &payload, &self.admin_sig)
    }

    pub fn verify(&self, admin_pubkey: &NodeId, now_secs: u64) -> bool {
        if self.issued_at > now_secs.saturating_add(MAX_CERT_FUTURE_SKEW_SECS)
            || now_secs >= self.expires_at.saturating_add(CLOCK_SKEW_ALLOWANCE_SECS)
        {
            return false;
        }
        self.verify_signature(admin_pubkey)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_delegation_unsigned(
            &self.id,
            &self.enroll_pubkey,
            &self.name,
            self.issued_at,
            self.expires_at,
        );
        out.extend_from_slice(&self.admin_sig);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.len() < 16 + 32 + 1 + 8 + 8 + 64 {
            return Err(CoreError::InvalidWire("delegation too short"));
        }
        let id: [u8; 16] = raw[0..16].try_into().unwrap();
        let enroll_pubkey: NodeId = raw[16..48].try_into().unwrap();
        let name_len = raw[48] as usize;
        if name_len > MAX_CERT_NAME_LEN || raw.len() != 49 + name_len + 16 + 64 {
            return Err(CoreError::InvalidWire("delegation length mismatch"));
        }
        let name = core::str::from_utf8(&raw[49..49 + name_len])
            .map_err(|_| CoreError::InvalidWire("delegation name not UTF-8"))?
            .to_string();
        let off = 49 + name_len;
        Ok(Self {
            id,
            enroll_pubkey,
            name,
            issued_at: u64::from_be_bytes(raw[off..off + 8].try_into().unwrap()),
            expires_at: u64::from_be_bytes(raw[off + 8..off + 16].try_into().unwrap()),
            admin_sig: raw[off + 16..off + 80].try_into().unwrap(),
        })
    }
}

fn encode_delegation_unsigned(
    id: &[u8; 16],
    enroll_pubkey: &NodeId,
    name: &str,
    issued_at: u64,
    expires_at: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(id);
    out.extend_from_slice(enroll_pubkey);
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&issued_at.to_be_bytes());
    out.extend_from_slice(&expires_at.to_be_bytes());
    out
}

impl NodeCert {
    /// Verify admin -> delegation -> this cert chain (name pre-bound, short-lived).
    ///
    /// The delegation window restricts when the NodeCert may be *issued*, while
    /// the resulting NodeCert remains valid up to `MAX_DELEGATED_CERT_LIFETIME_SECS`
    /// past `delegation.issued_at`.
    pub fn verify_delegated(
        &self,
        admin_pubkey: &NodeId,
        delegation: &DelegationCert,
        now_secs: u64,
    ) -> bool {
        delegation.verify_signature(admin_pubkey)
            && self.name == delegation.name
            && self.issued_at.saturating_add(MAX_CERT_FUTURE_SKEW_SECS) >= delegation.issued_at
            && self.issued_at
                <= delegation
                    .expires_at
                    .saturating_add(MAX_CERT_FUTURE_SKEW_SECS)
            && self.expires_at
                <= delegation
                    .issued_at
                    .saturating_add(MAX_DELEGATED_CERT_LIFETIME_SECS)
            && self.verify(&delegation.enroll_pubkey, now_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn node_cert_lifetime_capped_at_90_days() {
        let admin = Identity::generate(&mut OsRng);
        let node = Identity::generate(&mut OsRng).node_id();
        let issued = 1_700_000_000u64;

        // Exactly 90 days: signable and verifiable.
        let ok = NodeCert::sign(
            &admin,
            node,
            "edge".to_string(),
            issued,
            issued + MAX_NODE_CERT_LIFETIME_SECS,
        )
        .unwrap();
        assert!(ok.verify(&admin.node_id(), issued + 60));

        // 90 days + 1s: signing refuses.
        assert!(NodeCert::sign(
            &admin,
            node,
            "edge".to_string(),
            issued,
            issued + MAX_NODE_CERT_LIFETIME_SECS + 1,
        )
        .is_err());

        // A hand-assembled over-long cert with a *valid* admin signature
        // (e.g. minted by an older/misbehaving issuer) still fails verify.
        let mut forged_long = ok.clone();
        forged_long.expires_at = issued + MAX_NODE_CERT_LIFETIME_SECS + 1;
        let unsigned = encode_unsigned(
            forged_long.version,
            &forged_long.node_id,
            &forged_long.name,
            forged_long.issued_at,
            forged_long.expires_at,
        );
        forged_long.admin_sig = admin.sign(&signing_payload(&unsigned));
        assert!(!forged_long.verify(&admin.node_id(), issued + 60));
    }
}
