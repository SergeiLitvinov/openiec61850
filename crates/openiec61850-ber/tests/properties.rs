//! Deterministic generated-value properties for BER codecs.

use openiec61850_ber::{
    Class, DecodeLimits, DecodePolicy, Tag, TlvStream, decode_identifier, decode_length,
    decode_tlv_with_limits, encode_identifier_into, encode_length_into, encode_tlv_into,
};

#[cfg(feature = "alloc")]
use openiec61850_ber::{decode_i64, encode_i64};

// Miri interprets each generated case. Keep the full explicit boundary tables
// and use a smaller deterministic sample beside them under the interpreter.
fn generated_cases(native: usize, interpreted: usize) -> usize {
    if cfg!(miri) { interpreted } else { native }
}

fn next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

#[test]
fn identifiers_round_trip_across_classes_and_boundaries() {
    let mut numbers = vec![0, 1, 30, 31, 32, 127, 128, 16_383, 16_384, u32::MAX];
    let mut state = 0x9506_6185_0bad_f00d;
    for _ in 0..generated_cases(10_000, 128) {
        numbers.push(u32::try_from(next(&mut state) & u64::from(u32::MAX)).expect("masked u32"));
    }

    for class in [
        Class::Universal,
        Class::Application,
        Class::ContextSpecific,
        Class::Private,
    ] {
        for constructed in [false, true] {
            for &number in &numbers {
                let expected = Tag::new(class, constructed, number);
                let mut encoded = [0; 6];
                let size = encode_identifier_into(expected, &mut encoded).unwrap();
                assert_eq!(decode_identifier(&encoded[..size]), Ok((expected, size)));
                #[cfg(feature = "alloc")]
                {
                    let mut owned = Vec::new();
                    openiec61850_ber::encode_identifier(expected, &mut owned);
                    assert_eq!(owned, encoded[..size]);
                }
            }
        }
    }
}

#[test]
fn lengths_round_trip_across_short_long_and_generated_values() {
    let mut lengths = vec![0, 1, 127, 128, 255, 256, 65_535, 65_536, usize::MAX];
    let mut state = 0x6900_2021_0000_0001;
    for _ in 0..generated_cases(10_000, 128) {
        lengths.push(usize::from(
            u16::try_from(next(&mut state) & u64::from(u16::MAX)).expect("masked u16"),
        ));
    }

    for length in lengths {
        let mut encoded = [0; 1 + core::mem::size_of::<usize>()];
        let size = encode_length_into(length, &mut encoded).unwrap();
        assert_eq!(decode_length(&encoded[..size]), Ok((length, size)));
        #[cfg(feature = "alloc")]
        {
            let mut owned = Vec::new();
            openiec61850_ber::encode_length(length, &mut owned);
            assert_eq!(owned, encoded[..size]);
        }
    }
}

#[test]
#[cfg(feature = "alloc")]
fn signed_integers_round_trip_for_generated_bit_patterns() {
    let mut state = 0x1234_5678_9abc_def0;
    for _ in 0..generated_cases(50_000, 512) {
        let value = i64::from_ne_bytes(next(&mut state).to_ne_bytes());
        let mut encoded = Vec::new();
        encode_i64(value, &mut encoded);
        assert_eq!(decode_i64(&encoded), Ok(value));
    }
}

#[test]
fn encoded_tlv_stream_round_trips_generated_values() {
    let mut state = 0x0ddc_0ffe_e15e_beef;
    let mut encoded = Vec::new();
    let mut expected = Vec::new();
    for index in 0..512_u32 {
        let length = usize::try_from(next(&mut state) % 257).expect("length below 257");
        let mut value = vec![0; length];
        for octet in &mut value {
            *octet = u8::try_from(next(&mut state) & u64::from(u8::MAX)).expect("masked u8");
        }
        let tag = Tag::new(Class::ContextSpecific, false, index);
        let mut buffer = [0; 270];
        let size = encode_tlv_into(tag, &value, &mut buffer).unwrap();
        encoded.extend_from_slice(&buffer[..size]);
        #[cfg(feature = "alloc")]
        {
            let mut owned = Vec::new();
            openiec61850_ber::encode_tlv(tag, &value, &mut owned);
            assert_eq!(owned, buffer[..size]);
        }
        expected.push((tag, value));
    }

    let mut stream = TlvStream::new(
        &encoded,
        DecodePolicy::Strict,
        DecodeLimits {
            max_depth: 0,
            max_value_len: 256,
        },
    );
    for (tag, value) in expected {
        let actual = stream
            .next()
            .expect("one stream item per generated TLV")
            .expect("generated TLV must decode");
        assert_eq!(actual.tag, tag);
        assert_eq!(actual.value, value);
    }
    assert!(stream.next().is_none());

    let (first, _) = decode_tlv_with_limits(
        &encoded,
        DecodePolicy::Strict,
        DecodeLimits {
            max_depth: 0,
            max_value_len: 256,
        },
    )
    .expect("first generated TLV must decode");
    assert_eq!(first.tag, Tag::new(Class::ContextSpecific, false, 0));
}
