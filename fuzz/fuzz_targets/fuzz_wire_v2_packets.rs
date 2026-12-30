#![no_main]

use libfuzzer_sys::fuzz_target;
use zeroweft_core::reassembler::ChunkReassembler;
use zeroweft_core::{
    CookieReply, DataFrameHeader, HandshakeChunk, HsInit, HsResp, Keepalive, PacketType,
    PEER_RELAY_HEADER_LEN,
};

fuzz_target!(|data: &[u8]| {
    let _ = HsInit::decode(data);
    let _ = HsResp::decode(data);
    let _ = CookieReply::decode(data);
    let _ = Keepalive::decode(data);
    let _ = DataFrameHeader::decode(data);

    // Exercise PacketType dispatch and 0x06 PeerRelay header slicing.
    if let Some(&first) = data.first() {
        let _ = PacketType::from_byte(first);
    }
    if data.len() > PEER_RELAY_HEADER_LEN && data[0] == PacketType::PeerRelay as u8 {
        let _peer_id = <[u8; 32]>::try_from(&data[1..33]);
        let _tag = <[u8; 16]>::try_from(&data[33..PEER_RELAY_HEADER_LEN]);
        let inner = &data[PEER_RELAY_HEADER_LEN..];
        let _ = DataFrameHeader::decode(inner);
        let _ = HandshakeChunk::decode(inner);
    }

    // Feed arbitrary chunk sequences into ChunkReassembler without panicking.
    let mut reasm = ChunkReassembler::default();
    let mut offset = 0usize;
    let mut now_ms = 1u64;
    while offset < data.len() {
        let len = (data[offset] as usize).max(1);
        offset += 1;
        let end = offset.saturating_add(len).min(data.len());
        if let Ok(chunk) = HandshakeChunk::decode(&data[offset..end]) {
            let _ = reasm.insert(chunk, now_ms);
        }
        reasm.evict_stale(now_ms);
        now_ms = now_ms.saturating_add(1_000);
        offset = end;
    }
});
