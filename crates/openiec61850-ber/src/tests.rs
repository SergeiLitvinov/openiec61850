use super::*;
use alloc::string::ToString;

#[test]
fn decodes_short_primitive_tlv_and_remainder() {
    let input = [0x01, 0x01, 0xff, 0xaa];
    let (tlv, remainder) = decode_tlv(&input).expect("valid boolean TLV");

    assert_eq!(tlv.tag, Tag::new(Class::Universal, false, 1));
    assert_eq!(tlv.value, [0xff]);
    assert_eq!(tlv.encoded_len, 3);
    assert_eq!(remainder, [0xaa]);
}

#[test]
fn round_trips_high_tag_number_and_long_length() {
    let tag = Tag::new(Class::ContextSpecific, true, 129);
    let value = vec![0x5a; 128];
    let mut encoded = Vec::new();
    encode_tlv(tag, &value, &mut encoded);

    assert_eq!(&encoded[..5], &[0xbf, 0x81, 0x01, 0x81, 0x80]);
    let (decoded, remainder) = decode_tlv(&encoded).expect("encoded TLV must decode");
    assert_eq!(decoded.tag, tag);
    assert_eq!(decoded.value, value);
    assert_eq!(remainder, []);
}

#[test]
fn rejects_truncated_value() {
    assert_eq!(
        decode_tlv(&[0x04, 0x02, 0xaa]),
        Err(DecodeError::UnexpectedEof)
    );
}

#[test]
fn rejects_indefinite_length_until_bounded_traversal_exists() {
    assert_eq!(
        decode_tlv(&[0x30, 0x80, 0x00, 0x00]),
        Err(DecodeError::IndefiniteLengthUnsupported)
    );
}

#[test]
fn bounded_decoder_handles_nested_indefinite_values() {
    let input = [
        0x30, 0x80, // indefinite SEQUENCE
        0x02, 0x01, 0x2a, // INTEGER 42
        0x24, 0x80, // indefinite constructed OCTET STRING
        0x04, 0x01, 0xaa, 0x00, 0x00, // child and inner EOC
        0x00, 0x00, // outer EOC
        0xff, // remainder
    ];
    let (tlv, remainder) = decode_tlv_with_limits(
        &input,
        DecodePolicy::Strict,
        DecodeLimits {
            max_depth: 2,
            max_value_len: 64,
        },
    )
    .expect("bounded indefinite value must decode");
    assert_eq!(tlv.tag, Tag::new(Class::Universal, true, 16));
    assert_eq!(tlv.value, &input[2..12]);
    assert_eq!(tlv.encoded_len, 14);
    assert_eq!(remainder, [0xff]);
}

#[test]
fn bounded_decoder_validates_definite_children() {
    let valid = [0x30, 3, 0x02, 1, 7];
    assert!(decode_tlv_with_limits(&valid, DecodePolicy::Strict, DecodeLimits::default()).is_ok());
    assert_eq!(
        decode_tlv_with_limits(
            &[0x30, 2, 0x02, 1],
            DecodePolicy::Strict,
            DecodeLimits::default(),
        ),
        Err(DecodeError::UnexpectedEof)
    );
}

#[test]
fn bounded_decoder_enforces_structure_and_limits() {
    let limits = DecodeLimits {
        max_depth: 1,
        max_value_len: 4,
    };
    assert_eq!(
        decode_tlv_with_limits(
            &[0x30, 5, 0x30, 3, 0x02, 1, 0],
            DecodePolicy::Strict,
            limits,
        ),
        Err(DecodeError::ValueLengthLimitExceeded)
    );
    assert_eq!(
        decode_tlv_with_limits(
            &[0x30, 5, 0x30, 3, 0x02, 1, 0],
            DecodePolicy::Strict,
            DecodeLimits {
                max_depth: 1,
                max_value_len: 8,
            },
        ),
        Err(DecodeError::NestingLimitExceeded)
    );
    assert_eq!(
        decode_tlv_with_limits(
            &[0x04, 0x80, 0, 0],
            DecodePolicy::Strict,
            DecodeLimits::default(),
        ),
        Err(DecodeError::IndefinitePrimitive)
    );
    assert_eq!(
        decode_tlv_with_limits(&[0, 0], DecodePolicy::Strict, DecodeLimits::default(),),
        Err(DecodeError::UnexpectedEndOfContents)
    );
    assert_eq!(
        decode_tlv_with_limits(
            &[0x30, 0x80, 0x02, 1, 0],
            DecodePolicy::Strict,
            DecodeLimits::default(),
        ),
        Err(DecodeError::UnexpectedEof)
    );
}

#[test]
fn streams_consecutive_values_without_copying() {
    let input = [0x02, 1, 42, 0x30, 3, 0x01, 1, 0xff];
    let mut stream = TlvStream::new(&input, DecodePolicy::Strict, DecodeLimits::default());

    let integer = stream.next().expect("first item").expect("valid integer");
    assert_eq!(integer.tag, Tag::new(Class::Universal, false, 2));
    assert_eq!(integer.value.as_ptr(), input[2..].as_ptr());
    assert_eq!(stream.consumed_len(), 3);

    let sequence = stream.next().expect("second item").expect("valid sequence");
    assert_eq!(sequence.tag, Tag::new(Class::Universal, true, 16));
    assert_eq!(sequence.value, [0x01, 1, 0xff]);
    assert_eq!(stream.consumed_len(), input.len());
    assert_eq!(stream.remaining(), []);
    assert!(stream.next().is_none());
}

#[test]
fn stream_retains_truncated_tail_and_fuses_after_error() {
    let input = [0x05, 0, 0x04, 2, 0xaa];
    let mut stream = TlvStream::new(&input, DecodePolicy::Strict, DecodeLimits::default());

    assert!(stream.next().expect("NULL item").is_ok());
    assert_eq!(stream.consumed_len(), 2);
    assert_eq!(stream.next(), Some(Err(DecodeError::UnexpectedEof)));
    assert_eq!(stream.remaining(), &input[2..]);
    assert!(stream.next().is_none());
    assert_eq!(stream.remaining(), &input[2..]);
}

#[test]
fn rejects_non_minimal_tag_and_length() {
    assert_eq!(
        decode_identifier(&[0x1f, 0x1e]),
        Err(DecodeError::NonMinimalEncoding)
    );
    assert_eq!(
        decode_length(&[0x81, 0x7f]),
        Err(DecodeError::NonMinimalEncoding)
    );
    assert_eq!(
        decode_length(&[0x82, 0x00, 0x80]),
        Err(DecodeError::NonMinimalEncoding)
    );
}

#[test]
fn permissive_policy_accepts_non_minimal_definite_framing() {
    let input = [0x1f, 0x80, 0x04, 0x82, 0, 1, 0xaa, 0xbb];
    assert_eq!(decode_tlv(&input), Err(DecodeError::NonMinimalEncoding));

    let (tlv, remainder) = decode_tlv_with_policy(&input, DecodePolicy::Permissive)
        .expect("compatible definite framing must decode");
    assert_eq!(tlv.tag, Tag::new(Class::Universal, false, 4));
    assert_eq!(tlv.value, [0xaa]);
    assert_eq!(tlv.encoded_len, 7);
    assert_eq!(remainder, [0xbb]);
}

#[test]
fn permissive_policy_preserves_safety_checks() {
    assert_eq!(
        decode_length_with_policy(&[0x80], DecodePolicy::Permissive),
        Err(DecodeError::IndefiniteLengthUnsupported)
    );
    assert_eq!(
        decode_identifier_with_policy(
            &[0x1f, 0xff, 0xff, 0xff, 0xff, 0x7f],
            DecodePolicy::Permissive,
        ),
        Err(DecodeError::TagNumberOverflow)
    );
    assert_eq!(
        decode_tlv_with_policy(&[0x04, 0x82, 0, 2, 0xaa], DecodePolicy::Permissive),
        Err(DecodeError::UnexpectedEof)
    );
}

#[test]
fn rejects_overflowing_tag_number() {
    assert_eq!(
        decode_identifier(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0x7f]),
        Err(DecodeError::TagNumberOverflow)
    );
}

#[test]
fn round_trips_signed_integers() {
    for value in [i64::MIN, -129, -128, -1, 0, 127, 128, 256, i64::MAX] {
        let mut encoded = Vec::new();
        encode_i64(value, &mut encoded);
        assert_eq!(decode_i64(&encoded), Ok(value));
    }
    assert_eq!(decode_i64(&[0, 0x7f]), Err(DecodeError::InvalidInteger));
    assert_eq!(decode_i64(&[0xff, 0x80]), Err(DecodeError::InvalidInteger));
}

#[test]
fn round_trips_enumerated_contents_and_octet_string_tlv() {
    let mut enumerated = Vec::new();
    encode_i64(7, &mut enumerated);
    assert_eq!(decode_i64(&enumerated), Ok(7));

    let tag = Tag::new(Class::Universal, false, 4);
    let mut octet_string = Vec::new();
    encode_tlv(tag, &[0, 0x7f, 0x80, 0xff], &mut octet_string);
    let (decoded, remainder) = decode_tlv(&octet_string).expect("OCTET STRING TLV");
    assert_eq!(decoded.tag, tag);
    assert_eq!(decoded.value, [0, 0x7f, 0x80, 0xff]);
    assert_eq!(remainder, []);
}

#[test]
fn decodes_and_encodes_boolean_vectors() {
    assert_eq!(decode_bool(&[0]), Ok(false));
    assert_eq!(decode_bool(&[1]), Ok(true));
    assert_eq!(decode_bool(&[0xff]), Ok(true));
    assert_eq!(decode_bool(&[]), Err(DecodeError::InvalidBoolean));
    assert_eq!(decode_bool(&[0, 0]), Err(DecodeError::InvalidBoolean));

    let mut encoded = Vec::new();
    encode_bool(false, &mut encoded);
    encode_bool(true, &mut encoded);
    assert_eq!(encoded, [0, 0xff]);
}

#[test]
fn decodes_and_encodes_bit_string_vectors() {
    assert_eq!(
        decode_bit_string(&[3, 0b1010_1000]),
        Ok(BitString {
            unused_bits: 3,
            bytes: &[0b1010_1000]
        })
    );
    assert_eq!(
        decode_bit_string(&[0]),
        Ok(BitString {
            unused_bits: 0,
            bytes: &[]
        })
    );
    for invalid in [&[][..], &[8, 0][..], &[1][..], &[3, 0b1010_1011][..]] {
        assert_eq!(
            decode_bit_string(invalid),
            Err(DecodeError::InvalidBitString)
        );
    }

    let mut encoded = Vec::new();
    encode_bit_string(
        BitString {
            unused_bits: 4,
            bytes: &[0xa0],
        },
        &mut encoded,
    )
    .expect("valid bit string");
    assert_eq!(encoded, [4, 0xa0]);
}

#[test]
fn validates_null_vectors() {
    assert_eq!(decode_null(&[]), Ok(()));
    assert_eq!(decode_null(&[0]), Err(DecodeError::InvalidNull));
}

#[test]
fn round_trips_object_identifier_with_multioctet_arcs() {
    let oid = ObjectIdentifier::new(vec![1, 0, 9506, 2, 3]).expect("valid MMS-related OID");
    let mut encoded = Vec::new();
    oid.encode_ber_contents(&mut encoded)
        .expect("OID must encode");
    assert_eq!(encoded, [40, 0xca, 0x22, 2, 3]);
    assert_eq!(
        ObjectIdentifier::from_ber_contents(&encoded),
        Ok(oid.clone())
    );
    assert_eq!(oid.to_string(), "1.0.9506.2.3");
}

#[test]
fn rejects_invalid_object_identifiers() {
    assert_eq!(
        ObjectIdentifier::new(vec![1, 40]),
        Err(EncodeError::InvalidObjectIdentifier)
    );
    assert_eq!(
        ObjectIdentifier::from_ber_contents(&[]),
        Err(DecodeError::InvalidObjectIdentifier)
    );
    assert_eq!(
        ObjectIdentifier::from_ber_contents(&[0x80, 0]),
        Err(DecodeError::InvalidObjectIdentifier)
    );
    assert_eq!(
        ObjectIdentifier::from_ber_contents(&[0x81]),
        Err(DecodeError::InvalidObjectIdentifier)
    );
}
