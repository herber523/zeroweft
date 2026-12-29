use rand_core::OsRng;
use zeroweft_core::{BlocklistError, BlocklistState, Identity, SignedBlocklist};

#[test]
fn signed_blocklist_roundtrip_and_signature() {
    let admin = Identity::generate(&mut OsRng);
    let other = Identity::generate(&mut OsRng);
    let revoked_1 = Identity::generate(&mut OsRng).node_id();
    let revoked_2 = Identity::generate(&mut OsRng).node_id();

    let list = SignedBlocklist::sign(&admin, 1, 1_700_000_000, vec![revoked_1, revoked_2]);
    assert!(list.verify(&admin.node_id()));
    assert!(!list.verify(&other.node_id()));
    assert!(list.is_revoked(&revoked_1));
    assert!(!list.is_revoked(&other.node_id()));

    let encoded = list.encode();
    let decoded = SignedBlocklist::decode(&encoded).unwrap();
    assert_eq!(decoded, list);
    assert!(decoded.verify(&admin.node_id()));

    // Tampering invalidates the signature.
    let mut tampered = decoded.clone();
    tampered.version = 2;
    assert!(!tampered.verify(&admin.node_id()));
}

#[test]
fn signed_blocklist_anti_rollback_enforcement() {
    let admin = Identity::generate(&mut OsRng);
    let wrong_admin = Identity::generate(&mut OsRng);
    let peer = Identity::generate(&mut OsRng).node_id();

    let mut state = BlocklistState::new(admin.node_id());
    assert_eq!(state.current_version(), None);
    assert!(!state.is_revoked(&peer));

    // Reject manifest signed by untrusted key.
    let forged = SignedBlocklist::sign(&wrong_admin, 5, 100, vec![peer]);
    assert_eq!(state.apply(&forged), Err(BlocklistError::InvalidSignature));
    assert!(!state.is_revoked(&peer));

    // Accept v2.
    let v2 = SignedBlocklist::sign(&admin, 2, 200, vec![peer]);
    assert_eq!(state.apply(&v2), Ok(vec![peer]));
    assert_eq!(state.current_version(), Some(2));
    assert!(state.is_revoked(&peer));

    // Reject equal version (v2) and older version (v1).
    assert_eq!(
        state.apply(&v2),
        Err(BlocklistError::StaleVersion {
            current: 2,
            incoming: 2
        })
    );
    let v1 = SignedBlocklist::sign(&admin, 1, 100, vec![]);
    assert_eq!(
        state.apply(&v1),
        Err(BlocklistError::StaleVersion {
            current: 2,
            incoming: 1
        })
    );
    assert!(state.is_revoked(&peer));

    // Accept strictly newer v3 clearing the revocation.
    let v3 = SignedBlocklist::sign(&admin, 3, 300, vec![]);
    assert_eq!(state.apply(&v3), Ok(vec![]));
    assert_eq!(state.current_version(), Some(3));
    assert!(!state.is_revoked(&peer));
}
