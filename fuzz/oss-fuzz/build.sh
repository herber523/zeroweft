#!/bin/bash -eu
# Official OSS-Fuzz build script for zeroweft.

cd "$SRC/zeroweft/fuzz"
cargo fuzz build -O

TARGETS=(
    fuzz_wire_parse
    fuzz_discovery_parse
    fuzz_blocklist_parse
    fuzz_cert_parse
    fuzz_roster_parse
    fuzz_wire_v2_packets
    fuzz_acl_packet
    fuzz_enroll_uri
)

for target in "${TARGETS[@]}"; do
    cp "target/x86_64-unknown-linux-gnu/release/${target}" "$OUT/${target}"
done
