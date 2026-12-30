#![no_main]

use libfuzzer_sys::fuzz_target;
use zeroweft_net::acl::{allow_packet, inspect_l3_packet, parse_acl_rule, AclProto, AclRule};

fuzz_target!(|data: &[u8]| {
    let _ = inspect_l3_packet(data);

    let rules = [
        AclRule {
            proto: AclProto::Tcp,
            port: Some(22),
            allow: true,
        },
        AclRule {
            proto: AclProto::Udp,
            port: Some(53),
            allow: true,
        },
        AclRule {
            proto: AclProto::Icmp,
            port: None,
            allow: true,
        },
        AclRule {
            proto: AclProto::Any,
            port: None,
            allow: false,
        },
    ];
    let _ = allow_packet(&rules, data);

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_acl_rule(s);
    }
});
