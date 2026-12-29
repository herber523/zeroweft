#![no_main]

use libfuzzer_sys::fuzz_target;
use zeroweft_core::SignedBlocklist;

fuzz_target!(|data: &[u8]| {
    let _ = SignedBlocklist::decode(data);
});
