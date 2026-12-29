#![no_main]

use libfuzzer_sys::fuzz_target;
use zeroweft_core::{CookieReply, DataFrameHeader, HandshakeChunk, HsInit, HsResp, Keepalive};

fuzz_target!(|data: &[u8]| {
    let _ = HandshakeChunk::decode(data);
    let _ = HsInit::decode(data);
    let _ = HsResp::decode(data);
    let _ = DataFrameHeader::decode(data);
    let _ = Keepalive::decode(data);
    let _ = CookieReply::decode(data);
});
