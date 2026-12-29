use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use k256::schnorr::{Signature, VerifyingKey};
use rand_core::OsRng;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;
use zeroweft_core::Identity;
use zeroweft_net::{
    blinded_d_tag_with_epoch, open_announcement, seal_announcement, Discovery, NostrDiscovery,
    PeerAnnouncement, DEFAULT_NETWORK_EPOCH, MAX_ANNOUNCEMENT_BYTES,
};

#[test]
fn encrypted_peer_announcement_roundtrip_wrong_secret_and_size() {
    let id = Identity::generate(&mut OsRng);
    let secret = [0x42u8; 32];
    let wrong = [0x99u8; 32];

    let mut addrs = Vec::new();
    for i in 0..8u16 {
        addrs.push(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i + 1)),
            51877 + i,
        ));
    }
    let ann = PeerAnnouncement::sign(&id, 1_700_000_000, addrs);
    let sealed = seal_announcement(&ann, &secret).unwrap();

    // Exact worst-case size: 2 (magic) + 12 (nonce) + 226 (ann) + 16 (tag) = 256 B <= 1000 B.
    assert_eq!(sealed.len(), 256);
    assert!(sealed.len() <= MAX_ANNOUNCEMENT_BYTES);
    assert_eq!(&sealed[..2], &[0x5A, 0x57]);

    let opened = open_announcement(&sealed, &secret).unwrap();
    assert_eq!(opened, ann);
    assert!(opened.verify(&id.node_id()));

    // Wrong secret and plaintext must both be rejected.
    assert!(open_announcement(&sealed, &wrong).is_err());
    assert!(open_announcement(&ann.encode(), &secret).is_err());
}

#[tokio::test]
async fn nostr_discovery_blinds_d_tag_and_signs_nip01_bip340() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = listener.local_addr().unwrap();
    let relay_url = format!("ws://{relay_addr}");

    let stored_events: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let store_clone = stored_events.clone();

    let server_task = tokio::spawn(async move {
        // Accept publish connection and lookup connection.
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let store = store_clone.clone();
            tokio::spawn(async move {
                let mut ws = accept_async(stream).await.unwrap();
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Text(text) = msg else {
                        if matches!(msg, Message::Close(_)) {
                            break;
                        }
                        continue;
                    };
                    let arr: Value = serde_json::from_str(&text).unwrap();
                    match arr.get(0).and_then(Value::as_str) {
                        Some("EVENT") => {
                            let ev = arr[1].clone();
                            let id = ev["id"].as_str().unwrap_or("").to_string();
                            store.lock().await.push(ev);
                            let ok = json!(["OK", id, true, ""]);
                            let _ = ws.send(Message::Text(ok.to_string().into())).await;
                        }
                        Some("REQ") => {
                            let sub_id = arr[1].as_str().unwrap();
                            let filter_d = arr[2]["#d"][0].as_str().unwrap();
                            // Verify lookup does NOT require `authors`.
                            assert!(arr[2].get("authors").is_none());
                            let events = store.lock().await;
                            for ev in events.iter() {
                                let d = ev["tags"][0][1].as_str().unwrap_or("");
                                if d == filter_d {
                                    let resp = json!(["EVENT", sub_id, ev]);
                                    let _ = ws.send(Message::Text(resp.to_string().into())).await;
                                }
                            }
                            let eose = json!(["EOSE", sub_id]);
                            let _ = ws.send(Message::Text(eose.to_string().into())).await;
                        }
                        Some("CLOSE") => break,
                        _ => {}
                    }
                }
            });
        }
    });

    let id = Identity::generate(&mut OsRng);
    let secret = [0xABu8; 32];
    let expected_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(34, 80, 1, 2)), 51877);
    let ann = PeerAnnouncement::sign(&id, 1_700_000_123, vec![expected_addr]);

    let nostr = NostrDiscovery::new(vec![relay_url])
        .with_network_secret(secret)
        .with_timeout(Duration::from_secs(2));

    nostr.publish(&id, &ann).await.unwrap();

    // Inspect the raw event JSON sent to the relay.
    let raw_events = stored_events.lock().await;
    assert_eq!(raw_events.len(), 1);
    let ev = &raw_events[0];
    let ev_str = ev.to_string();
    assert!(
        !ev_str.contains("zeroweft-endpoint"),
        "event JSON leaked plaintext d tag: {ev_str}"
    );
    let expected_d = blinded_d_tag_with_epoch(&secret, DEFAULT_NETWORK_EPOCH, &id.node_id());
    assert_eq!(expected_d.len(), 32);
    assert_eq!(ev["tags"][0][1].as_str(), Some(expected_d.as_str()));

    // Verify the outer NIP-01 BIP-340 secp256k1 Schnorr signature is genuinely valid!
    let id_bytes = hex::decode(ev["id"].as_str().unwrap()).unwrap();
    let pk_bytes = hex::decode(ev["pubkey"].as_str().unwrap()).unwrap();
    let sig_bytes = hex::decode(ev["sig"].as_str().unwrap()).unwrap();
    let vk = VerifyingKey::from_bytes(&pk_bytes).unwrap();
    let sig = Signature::try_from(sig_bytes.as_slice()).unwrap();
    vk.verify_raw(&id_bytes, &sig).unwrap();
    drop(raw_events);

    // Lookup decrypts and verifies inner Ed25519 PeerAnnouncement.
    let found = nostr.lookup(&id.node_id()).await.unwrap().unwrap();
    assert_eq!(found, ann);

    server_task.await.unwrap();
}
