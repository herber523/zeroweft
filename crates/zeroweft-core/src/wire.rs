//! Explicit big-endian binary wire format for zeroweft.
//!
//! All multi-byte integers are encoded in network byte order (big-endian).
//!
//! ## Top-Level UDP Datagram Framing
//!
//! Every UDP datagram begins with a 1-byte [`PacketType`]:
//! - `0x01`: [`PacketType::HandshakeChunk`]
//! - `0x02`: [`PacketType::DataFrame`]
//! - `0x03`: [`PacketType::Keepalive`]
//!
//! ## HandshakeChunk (`0x01`)
//!
//! ```text
//! Offset  Size   Field
//! 0       1      packet_type = 0x01
//! 1       2      msg_id (u16 BE)
//! 3       1      idx (u8, 0-based chunk index)
//! 4       1      total (u8, total chunk count)
//! 5       1..=1000  payload (slice of serialized HS_INIT or HS_RESP)
//! ```
//!
//! With `MAX_CHUNK_PAYLOAD = 1000`, `HS_INIT` (1373 B) splits into 2 datagrams
//! (1005 B + 378 B) and `HS_RESP` (1241 B) splits into 2 datagrams (1005 B + 246 B),
//! avoiding IP fragmentation on standard Ethernet and IPv6 minimum MTUs.
//!
//! ## Logical Handshake Messages (reassembled)
//!
//! ### `HS_INIT` (`msg_type = 0x01`, Wire v2, total = 1390 bytes)
//! ```text
//! Offset  Size   Field
//! 0       1      msg_type = 0x01
//! 1       1      suite_id (0x01 = X25519 + ML-KEM-768 + Ed25519; 0x02 reserved for ML-DSA)
//! 2       4      sender_index (u32 BE)
//! 6       32     initiator_node_id (Ed25519 pubkey)
//! 38      32     initiator_static_x25519 (X25519 pubkey)
//! 70      32     ephemeral_x25519 (X25519 pubkey)
//! 102     1184   mlkem_ek (FIPS 203 ML-KEM-768 encapsulation key)
//! 1286    8      timestamp_ns (u64 BE)
//! 1294    64     signature (Ed25519 over domain-separated transcript)
//! 1358    16     mac1 (BLAKE3 keyed MAC using responder static Ed25519 pubkey)
//! 1374    16     mac2 (all-zero or BLAKE3_keyed(cookie, HS_INIT[0..1374])[0..16])
//! ```
//!
//! ### `HS_RESP` (`msg_type = 0x02`, total = 1241 bytes)
//! ```text
//! Offset  Size   Field
//! 0       1      msg_type = 0x02
//! 1       4      sender_index (u32 BE)
//! 5       4      receiver_index (u32 BE)
//! 9       32     responder_node_id (Ed25519 pubkey)
//! 41      32     ephemeral_x25519 (X25519 pubkey)
//! 73      1088   mlkem_ct (FIPS 203 ML-KEM-768 ciphertext)
//! 1161    64     signature (Ed25519 over domain-separated transcript)
//! 1225    16     mac1 (BLAKE3 keyed MAC using initiator static Ed25519 pubkey)
//! ```
//!
//! ## DataFrame (`0x02`)
//!
//! ```text
//! Offset  Size   Field
//! 0       1      packet_type = 0x02
//! 1       4      receiver_index (u32 BE)
//! 5       8      counter (u64 BE)
//! 13      N+16   ChaCha20Poly1305 ciphertext + 16-byte tag (AAD = bytes [0..13])
//! ```
//!
//! ## Keepalive (`0x03`, total = 13 bytes)
//!
//! ```text
//! Offset  Size   Field
//! 0       1      packet_type = 0x03
//! 1       4      receiver_index (u32 BE)
//! 5       8      counter (u64 BE)
//! ```

use crate::crypto::NodeId;
pub use crate::crypto::MAC1_LEN;
use crate::CoreError;

/// Maximum payload carried by a single `HandshakeChunk` UDP datagram.
pub const MAX_CHUNK_PAYLOAD: usize = 1000;

/// Header length of a `HandshakeChunk` packet: `packet_type (1) + msg_id (2) + idx (1) + total (1)`.
pub const CHUNK_HEADER_LEN: usize = 5;

/// Header length of a `DataFrame` packet: `packet_type (1) + receiver_index (4) + counter (8)`.
pub const DATA_HEADER_LEN: usize = 13;

/// Poly1305 authentication tag length appended to every `DataFrame`.
pub const DATA_TAG_LEN: usize = 16;

/// Total wire length of a `Keepalive` packet.
pub const KEEPALIVE_LEN: usize = 13;

/// Length of a stateless DoS-protection cookie in bytes.
pub const COOKIE_LEN: usize = 16;

/// Total wire length of a `CookieReply` packet: `type (1) + receiver_index (4) + cookie (16) + mac2 (16)`.
pub const COOKIE_REPLY_LEN: usize = 1 + 4 + COOKIE_LEN + MAC1_LEN;

/// Length of the session-authenticated BLAKE3 MAC tag on a `PeerRelay` (`0x06`) envelope.
pub const PEER_RELAY_TAG_LEN: usize = MAC1_LEN;

/// Header length of a `PeerRelay` packet: `packet_type (1) + node_id (32) + auth_tag (16)`.
pub const PEER_RELAY_HEADER_LEN: usize = 1 + 32 + PEER_RELAY_TAG_LEN;

/// Maximum plaintext payload bytes allowed in a `BlocklistGossip` (`0x05`) datagram
/// so it fits inside a single safe UDP packet without IP fragmentation.
pub const MAX_GOSSIP_PAYLOAD: usize = 1100;

/// FIPS 203 ML-KEM-768 encapsulation key length in bytes.
pub const MLKEM768_EK_LEN: usize = 1184;

/// FIPS 203 ML-KEM-768 ciphertext length in bytes.
pub const MLKEM768_CT_LEN: usize = 1088;

/// Reassembled `HS_INIT` message type byte.
pub const HS_MSG_INIT: u8 = 0x01;

/// Reassembled `HS_RESP` message type byte.
pub const HS_MSG_RESP: u8 = 0x02;

/// Wire v2 cipher suite: X25519 + ML-KEM-768 + Ed25519 + ChaCha20-Poly1305 + BLAKE3.
/// Suite ID `0x02` is reserved for future ML-DSA migration.
pub const SUITE_X25519_MLKEM768_ED25519: u8 = 0x01;

/// Exact byte length of a serialized Wire v2 `HS_INIT` message (fits in 2 UDP chunks <= 1000 B).
pub const HS_INIT_LEN: usize =
    1 + 1 + 4 + 32 + 32 + 32 + MLKEM768_EK_LEN + 8 + 64 + MAC1_LEN + MAC1_LEN;

/// Exact byte length of a serialized `HS_RESP` message.
pub const HS_RESP_LEN: usize = 1 + 4 + 4 + 32 + 32 + MLKEM768_CT_LEN + 64 + MAC1_LEN;

/// Top-level UDP packet discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    HandshakeChunk = 0x01,
    DataFrame = 0x02,
    Keepalive = 0x03,
    CookieReply = 0x04,
    BlocklistGossip = 0x05,
    PeerRelay = 0x06,
    /// Admin-signed NodeCert presentation preceding a handshake (0x07).
    CertPresent = 0x07,
}

impl PacketType {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::HandshakeChunk),
            0x02 => Some(Self::DataFrame),
            0x03 => Some(Self::Keepalive),
            0x04 => Some(Self::CookieReply),
            0x05 => Some(Self::BlocklistGossip),
            0x06 => Some(Self::PeerRelay),
            0x07 => Some(Self::CertPresent),
            _ => None,
        }
    }
}

/// Decoded view of a `HandshakeChunk` UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeChunk<'a> {
    pub msg_id: u16,
    pub idx: u8,
    pub total: u8,
    pub payload: &'a [u8],
}

impl<'a> HandshakeChunk<'a> {
    pub fn decode(packet: &'a [u8]) -> Result<Self, CoreError> {
        if packet.len() < CHUNK_HEADER_LEN + 1 {
            return Err(CoreError::InvalidWire("handshake chunk too short"));
        }
        if packet[0] != PacketType::HandshakeChunk as u8 {
            return Err(CoreError::InvalidWire("unexpected packet type for chunk"));
        }
        let msg_id = u16::from_be_bytes([packet[1], packet[2]]);
        let idx = packet[3];
        let total = packet[4];
        let payload = &packet[CHUNK_HEADER_LEN..];
        if total == 0 || idx >= total {
            return Err(CoreError::InvalidWire("invalid chunk index/total"));
        }
        if payload.len() > MAX_CHUNK_PAYLOAD {
            return Err(CoreError::InvalidWire("chunk payload exceeds maximum"));
        }
        Ok(Self {
            msg_id,
            idx,
            total,
            payload,
        })
    }
}

/// Splits a serialized handshake message into `HandshakeChunk` datagrams of at most
/// `MAX_CHUNK_PAYLOAD` payload bytes each.
pub fn chunk_message(msg_id: u16, msg: &[u8]) -> Vec<Vec<u8>> {
    let slices: Vec<&[u8]> = msg.chunks(MAX_CHUNK_PAYLOAD).collect();
    let total = slices.len();
    debug_assert!(total > 0 && total <= u8::MAX as usize);

    slices
        .into_iter()
        .enumerate()
        .map(|(idx, payload)| {
            let mut pkt = Vec::with_capacity(CHUNK_HEADER_LEN + payload.len());
            pkt.push(PacketType::HandshakeChunk as u8);
            pkt.extend_from_slice(&msg_id.to_be_bytes());
            pkt.push(idx as u8);
            pkt.push(total as u8);
            pkt.extend_from_slice(payload);
            pkt
        })
        .collect()
}

/// Parsed Wire v2 `HS_INIT` handshake message.
#[derive(Debug, Clone)]
pub struct HsInit {
    pub suite_id: u8,
    pub sender_index: u32,
    pub initiator_node_id: NodeId,
    pub initiator_static_x25519: [u8; 32],
    pub ephemeral_x25519: [u8; 32],
    pub mlkem_ek: [u8; MLKEM768_EK_LEN],
    pub timestamp_ms: u64,
    pub signature: [u8; 64],
    pub mac1: [u8; MAC1_LEN],
    pub mac2: [u8; MAC1_LEN],
}

impl HsInit {
    /// Serializes the unsigned portion of `HS_INIT` (everything before signature, mac1, mac2).
    pub fn encode_unsigned(
        suite_id: u8,
        sender_index: u32,
        initiator_node_id: &NodeId,
        initiator_static_x25519: &[u8; 32],
        ephemeral_x25519: &[u8; 32],
        mlkem_ek: &[u8; MLKEM768_EK_LEN],
        timestamp_ms: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HS_INIT_LEN - 64 - MAC1_LEN - MAC1_LEN);
        buf.push(HS_MSG_INIT);
        buf.push(suite_id);
        buf.extend_from_slice(&sender_index.to_be_bytes());
        buf.extend_from_slice(initiator_node_id);
        buf.extend_from_slice(initiator_static_x25519);
        buf.extend_from_slice(ephemeral_x25519);
        buf.extend_from_slice(mlkem_ek);
        buf.extend_from_slice(&timestamp_ms.to_be_bytes());
        buf
    }

    pub fn decode(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.len() != HS_INIT_LEN {
            return Err(CoreError::InvalidWire("HS_INIT length mismatch"));
        }
        if raw[0] != HS_MSG_INIT {
            return Err(CoreError::InvalidWire("HS_INIT msg_type mismatch"));
        }
        let mut off = 1;
        let suite_id = raw[off];
        off += 1;
        if suite_id != SUITE_X25519_MLKEM768_ED25519 {
            return Err(CoreError::InvalidWire("unsupported HS_INIT suite_id"));
        }
        let sender_index = u32::from_be_bytes(read_array::<4>(raw, &mut off));
        let initiator_node_id = read_array::<32>(raw, &mut off);
        let initiator_static_x25519 = read_array::<32>(raw, &mut off);
        let ephemeral_x25519 = read_array::<32>(raw, &mut off);
        let mlkem_ek = read_array::<MLKEM768_EK_LEN>(raw, &mut off);
        let timestamp_ms = u64::from_be_bytes(read_array::<8>(raw, &mut off));
        let signature = read_array::<64>(raw, &mut off);
        let mac1 = read_array::<MAC1_LEN>(raw, &mut off);
        let mac2 = read_array::<MAC1_LEN>(raw, &mut off);
        Ok(Self {
            suite_id,
            sender_index,
            initiator_node_id,
            initiator_static_x25519,
            ephemeral_x25519,
            mlkem_ek,
            timestamp_ms,
            signature,
            mac1,
            mac2,
        })
    }

    /// Slices for signature, MAC1, and MAC2 verification inside the raw `HS_INIT` buffer.
    ///
    /// Returns `(unsigned, mac1_body, sig, mac1, mac2_body, mac2)`.
    /// Note that `mac2_body` is `HS_INIT[0..HS_INIT_LEN - 16]` (up to and including `mac1`),
    /// which is also the `init_body` bound into `HS_RESP` signature and the session KDF.
    #[allow(clippy::type_complexity)]
    pub fn split_raw(
        raw: &[u8],
    ) -> (
        &[u8],
        &[u8],
        &[u8; 64],
        &[u8; MAC1_LEN],
        &[u8],
        &[u8; MAC1_LEN],
    ) {
        let mac2_start = HS_INIT_LEN - MAC1_LEN;
        let mac1_start = mac2_start - MAC1_LEN;
        let sig_start = mac1_start - 64;
        let unsigned = &raw[..sig_start];
        let mac1_body = &raw[..mac1_start];
        let sig: &[u8; 64] = raw[sig_start..mac1_start].try_into().unwrap();
        let mac1: &[u8; MAC1_LEN] = raw[mac1_start..mac2_start].try_into().unwrap();
        let mac2_body = &raw[..mac2_start];
        let mac2: &[u8; MAC1_LEN] = raw[mac2_start..HS_INIT_LEN].try_into().unwrap();
        (unsigned, mac1_body, sig, mac1, mac2_body, mac2)
    }
}

/// Parsed `HS_RESP` handshake message.
#[derive(Debug, Clone)]
pub struct HsResp {
    pub sender_index: u32,
    pub receiver_index: u32,
    pub responder_node_id: NodeId,
    pub ephemeral_x25519: [u8; 32],
    pub mlkem_ct: [u8; MLKEM768_CT_LEN],
    pub signature: [u8; 64],
    pub mac1: [u8; MAC1_LEN],
}

impl HsResp {
    /// Serializes the unsigned portion of `HS_RESP` (everything before signature and mac1).
    pub fn encode_unsigned(
        sender_index: u32,
        receiver_index: u32,
        responder_node_id: &NodeId,
        ephemeral_x25519: &[u8; 32],
        mlkem_ct: &[u8; MLKEM768_CT_LEN],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HS_RESP_LEN - 64 - MAC1_LEN);
        buf.push(HS_MSG_RESP);
        buf.extend_from_slice(&sender_index.to_be_bytes());
        buf.extend_from_slice(&receiver_index.to_be_bytes());
        buf.extend_from_slice(responder_node_id);
        buf.extend_from_slice(ephemeral_x25519);
        buf.extend_from_slice(mlkem_ct);
        buf
    }

    pub fn decode(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.len() != HS_RESP_LEN {
            return Err(CoreError::InvalidWire("HS_RESP length mismatch"));
        }
        if raw[0] != HS_MSG_RESP {
            return Err(CoreError::InvalidWire("HS_RESP msg_type mismatch"));
        }
        let mut off = 1;
        let sender_index = u32::from_be_bytes(read_array::<4>(raw, &mut off));
        let receiver_index = u32::from_be_bytes(read_array::<4>(raw, &mut off));
        let responder_node_id = read_array::<32>(raw, &mut off);
        let ephemeral_x25519 = read_array::<32>(raw, &mut off);
        let mlkem_ct = read_array::<MLKEM768_CT_LEN>(raw, &mut off);
        let signature = read_array::<64>(raw, &mut off);
        let mac1 = read_array::<MAC1_LEN>(raw, &mut off);
        Ok(Self {
            sender_index,
            receiver_index,
            responder_node_id,
            ephemeral_x25519,
            mlkem_ct,
            signature,
            mac1,
        })
    }

    /// Slices for signature and MAC1 verification inside the raw `HS_RESP` buffer.
    pub fn split_raw(raw: &[u8]) -> (&[u8], &[u8], &[u8; 64], &[u8; MAC1_LEN]) {
        let mac_start = HS_RESP_LEN - MAC1_LEN;
        let sig_start = mac_start - 64;
        let body = &raw[..mac_start];
        let unsigned = &raw[..sig_start];
        let sig: &[u8; 64] = raw[sig_start..mac_start].try_into().unwrap();
        let mac1: &[u8; MAC1_LEN] = raw[mac_start..HS_RESP_LEN].try_into().unwrap();
        (unsigned, body, sig, mac1)
    }
}

/// Decoded header of a `DataFrame` packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataFrameHeader {
    pub receiver_index: u32,
    pub counter: u64,
}

impl DataFrameHeader {
    pub fn encode(receiver_index: u32, counter: u64) -> [u8; DATA_HEADER_LEN] {
        Self::encode_with_type(PacketType::DataFrame, receiver_index, counter)
    }

    pub fn encode_with_type(
        pkt_type: PacketType,
        receiver_index: u32,
        counter: u64,
    ) -> [u8; DATA_HEADER_LEN] {
        let mut buf = [0u8; DATA_HEADER_LEN];
        buf[0] = pkt_type as u8;
        buf[1..5].copy_from_slice(&receiver_index.to_be_bytes());
        buf[5..13].copy_from_slice(&counter.to_be_bytes());
        buf
    }

    pub fn decode(packet: &[u8]) -> Result<(Self, &[u8], &[u8]), CoreError> {
        if packet.len() < DATA_HEADER_LEN + DATA_TAG_LEN {
            return Err(CoreError::InvalidWire("data frame too short"));
        }
        if packet[0] != PacketType::DataFrame as u8
            && packet[0] != PacketType::BlocklistGossip as u8
            && packet[0] != PacketType::Keepalive as u8
        {
            return Err(CoreError::InvalidWire(
                "unexpected packet type for data frame",
            ));
        }
        let receiver_index = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
        let counter = u64::from_be_bytes(packet[5..13].try_into().unwrap());
        let aad = &packet[..DATA_HEADER_LEN];
        let ciphertext = &packet[DATA_HEADER_LEN..];
        Ok((
            Self {
                receiver_index,
                counter,
            },
            aad,
            ciphertext,
        ))
    }
}

/// Keepalive packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keepalive {
    pub receiver_index: u32,
    pub counter: u64,
}

impl Keepalive {
    pub fn encode(&self) -> [u8; KEEPALIVE_LEN] {
        let mut buf = [0u8; KEEPALIVE_LEN];
        buf[0] = PacketType::Keepalive as u8;
        buf[1..5].copy_from_slice(&self.receiver_index.to_be_bytes());
        buf[5..13].copy_from_slice(&self.counter.to_be_bytes());
        buf
    }

    pub fn decode(packet: &[u8]) -> Result<Self, CoreError> {
        if packet.len() != KEEPALIVE_LEN {
            return Err(CoreError::InvalidWire("keepalive length mismatch"));
        }
        if packet[0] != PacketType::Keepalive as u8 {
            return Err(CoreError::InvalidWire(
                "unexpected packet type for keepalive",
            ));
        }
        let receiver_index = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
        let counter = u64::from_be_bytes(packet[5..13].try_into().unwrap());
        Ok(Self {
            receiver_index,
            counter,
        })
    }
}

/// Stateless WireGuard-style cookie challenge sent under load (`0x04`, 37 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieReply {
    pub receiver_index: u32,
    pub cookie: [u8; COOKIE_LEN],
    pub mac2: [u8; MAC1_LEN],
}

impl CookieReply {
    pub fn encode(&self) -> [u8; COOKIE_REPLY_LEN] {
        let mut buf = [0u8; COOKIE_REPLY_LEN];
        buf[0] = PacketType::CookieReply as u8;
        buf[1..5].copy_from_slice(&self.receiver_index.to_be_bytes());
        buf[5..21].copy_from_slice(&self.cookie);
        buf[21..37].copy_from_slice(&self.mac2);
        buf
    }

    pub fn decode(packet: &[u8]) -> Result<Self, CoreError> {
        if packet.len() != COOKIE_REPLY_LEN {
            return Err(CoreError::InvalidWire("cookie reply length mismatch"));
        }
        if packet[0] != PacketType::CookieReply as u8 {
            return Err(CoreError::InvalidWire(
                "unexpected packet type for cookie reply",
            ));
        }
        let receiver_index = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
        let cookie: [u8; COOKIE_LEN] = packet[5..21].try_into().unwrap();
        let mac2: [u8; MAC1_LEN] = packet[21..37].try_into().unwrap();
        Ok(Self {
            receiver_index,
            cookie,
            mac2,
        })
    }
}

fn read_array<const N: usize>(src: &[u8], off: &mut usize) -> [u8; N] {
    let end = *off + N;
    let out: [u8; N] = src[*off..end].try_into().unwrap();
    *off = end;
    out
}
