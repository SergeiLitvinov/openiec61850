#![no_main]

use libfuzzer_sys::fuzz_target;
use openiec61850_ber::{DecodeLimits, DecodePolicy, TlvStream, decode_tlv_with_limits, encode_tlv};

fuzz_target!(|data: &[u8]| {
    let policy = if data.first().is_some_and(|value| value & 1 != 0) {
        DecodePolicy::Permissive
    } else {
        DecodePolicy::Strict
    };
    let limits = DecodeLimits {
        max_depth: data.first().map_or(4, |value| usize::from(value & 0x0f)),
        max_value_len: 64 * 1024,
    };

    if let Ok((tlv, _)) = decode_tlv_with_limits(data, policy, limits) {
        let mut canonical = Vec::new();
        encode_tlv(tlv.tag, tlv.value, &mut canonical);
        let (decoded, remainder) = decode_tlv_with_limits(
            &canonical,
            DecodePolicy::Strict,
            DecodeLimits {
                max_depth: limits.max_depth,
                max_value_len: limits.max_value_len,
            },
        )
        .expect("canonicalized accepted value must decode");
        assert_eq!(decoded.tag, tlv.tag);
        assert_eq!(decoded.value, tlv.value);
        assert!(remainder.is_empty());
    }

    for item in TlvStream::new(data, policy, limits) {
        if item.is_err() {
            break;
        }
    }
});
