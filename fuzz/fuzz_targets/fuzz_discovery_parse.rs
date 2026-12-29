#![no_main]

use libfuzzer_sys::fuzz_target;
use zeroweft_net::{open_announcement, PeerAnnouncement};

fuzz_target!(|data: &[u8]| {
    let _ = PeerAnnouncement::decode(data);
    let secret = [0x42u8; 32];
    let _ = open_announcement(data, &secret);
});
