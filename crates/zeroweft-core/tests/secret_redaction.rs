use rand_core::OsRng;
use zeroweft_core::crypto::HybridSecrets;
use zeroweft_core::{
    CookieGuard, Identity, SessionKeys, SignedEpochKey, SUITE_X25519_MLKEM768_ED25519,
};

#[test]
fn debug_output_redacts_all_secret_material() {
    let ed_secret = [0x42u8; 32];
    let x_secret = [0x53u8; 32];
    let id = Identity::from_bytes(ed_secret, x_secret);
    let id_dbg = format!("{id:?}");
    assert!(id_dbg.contains("<redacted>"));
    assert!(
        !id_dbg.contains("66, 66, 66"),
        "Identity leaked ed25519 bytes"
    );
    assert!(
        !id_dbg.contains("83, 83, 83"),
        "Identity leaked x25519 bytes"
    );

    let cookie = CookieGuard::new(&mut OsRng, 123);
    let cookie_dbg = format!("{cookie:?}");
    assert!(cookie_dbg.contains("<redacted>"));

    let secrets = HybridSecrets {
        x25519_ephemeral: [0x11u8; 32],
        x25519_static: [0x22u8; 32],
        mlkem_shared: [0x33u8; 32],
    };
    let secrets_dbg = format!("{secrets:?}");
    assert!(secrets_dbg.contains("<redacted>"));
    assert!(!secrets_dbg.contains("17, 17, 17"));
    assert!(!secrets_dbg.contains("34, 34, 34"));
    assert!(!secrets_dbg.contains("51, 51, 51"));

    let keys = SessionKeys::derive(
        SUITE_X25519_MLKEM768_ED25519,
        true,
        1,
        2,
        secrets,
        b"init",
        b"resp",
    );
    let keys_dbg = format!("{keys:?}");
    assert!(keys_dbg.contains("<redacted>"));
    assert!(keys_dbg.contains("send_key"));
    assert!(keys_dbg.contains("recv_key"));

    let admin = Identity::generate(&mut OsRng);
    let epoch_key = SignedEpochKey::sign(&admin, 2, [0x77u8; 32], 1_700_000_000);
    let epoch_dbg = format!("{epoch_key:?}");
    assert!(epoch_dbg.contains("<redacted>"));
    assert!(
        !epoch_dbg.contains("119, 119, 119"),
        "SignedEpochKey leaked secret key bytes"
    );
}
