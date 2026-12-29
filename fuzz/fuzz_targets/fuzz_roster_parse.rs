#![no_main]

use libfuzzer_sys::fuzz_target;
use zeroweft_core::{
    RosterGossipReassembler, RosterMeta, RosterPage, ROSTER_META_GOSSIP_MAGIC,
    ROSTER_PAGE_GOSSIP_MAGIC,
};

fuzz_target!(|data: &[u8]| {
    let _ = RosterMeta::decode(data);
    let _ = RosterPage::decode(data);
    // Exercise the gossip reassembler with attacker-controlled payloads,
    // including correctly-prefixed frames.
    let mut reassembler = RosterGossipReassembler::default();
    let _ = reassembler.insert(data);
    if data.len() > 8 {
        let mut meta_frame = ROSTER_META_GOSSIP_MAGIC.to_vec();
        meta_frame.extend_from_slice(&data[8..]);
        let _ = reassembler.insert(&meta_frame);
        let mut page_frame = ROSTER_PAGE_GOSSIP_MAGIC.to_vec();
        page_frame.extend_from_slice(&data[8..]);
        let _ = reassembler.insert(&page_frame);
    }
});
