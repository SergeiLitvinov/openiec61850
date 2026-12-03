//! Original arc/wire vectors and strict caller-capacity regressions.
use openiec61850_ber::*;
#[test]
fn borrowed_oid_matches_canonical_vectors_across_sources_and_capacity_retry() {
    for (arcs, expected) in [
        (&[0, 0][..], &[0][..]),
        (&[0, 39], &[39]),
        (&[1, 39], &[79]),
        (&[2, 0], &[80]),
        (&[2, 48], &[0x81, 0]),
        (&[1, 0, 9506, 2, 1], &[40, 0xca, 0x22, 2, 1]),
        (
            &[2, u32::MAX - 80, u32::MAX],
            &[0x8f, 0xff, 0xff, 0xff, 0x7f, 0x8f, 0xff, 0xff, 0xff, 0x7f],
        ),
    ] {
        let oid = ObjectIdentifierRef::from_arcs(arcs).unwrap();
        let wire = ObjectIdentifierRef::from_ber_contents(expected).unwrap();
        assert_eq!(oid, wire);
        assert_eq!(wire.arcs().collect::<Vec<_>>(), arcs);
        assert_eq!(oid.encoded_contents_len(), expected.len());
        assert_eq!(wire.encoded_contents_len(), expected.len());
        for view in [oid, wire] {
            for capacity in 0..expected.len() {
                let mut output = [0xa5; 16];
                assert_eq!(
                    view.encode_ber_contents_into(&mut output[..capacity]),
                    Err(SliceEncodeError::BufferTooSmall {
                        required: expected.len()
                    })
                );
                assert_eq!(output, [0xa5; 16]);
            }
            let mut output = [0xa5; 16];
            let length = view.encode_ber_contents_into(&mut output).unwrap();
            assert_eq!(&output[..length], expected);
            assert!(output[length..].iter().all(|byte| *byte == 0xa5));
            let mut iterator = view.arcs();
            assert_eq!(iterator.len(), arcs.len());
            assert_eq!(iterator.next(), Some(arcs[0]));
            let copy = iterator.clone();
            assert_eq!(copy.collect::<Vec<_>>(), arcs[1..]);
            while iterator.next().is_some() {}
            assert_eq!(iterator.len(), 0);
            assert_eq!(iterator.next(), None);
        }
    }
}
#[test]
fn borrowed_oid_rejects_nonminimal_truncated_overflowing_and_invalid_arcs() {
    for wire in [
        &[][..],
        &[0x80, 0],
        &[0x81],
        &[40, 0x80, 0],
        &[40, 0x81],
        &[0x90, 0x80, 0x80, 0x80, 0],
        &[40, 0x90, 0x80, 0x80, 0x80, 0],
    ] {
        assert_eq!(
            ObjectIdentifierRef::from_ber_contents(wire),
            Err(DecodeError::InvalidObjectIdentifier)
        );
    }
    for arcs in [&[][..], &[1], &[3, 0], &[0, 40], &[1, 40]] {
        assert_eq!(
            ObjectIdentifierRef::from_arcs(arcs),
            Err(EncodeError::InvalidObjectIdentifier)
        );
    }
    assert_eq!(
        ObjectIdentifierRef::from_arcs(&[2, u32::MAX]),
        Err(EncodeError::ObjectIdentifierOverflow)
    );
}
#[test]
fn integer_caller_bytes_are_minimal_and_match_exact_capacity_at_signed_boundaries() {
    for value in [
        i64::MIN,
        -65536,
        -32769,
        -32768,
        -129,
        -128,
        -1,
        0,
        1,
        127,
        128,
        255,
        256,
        32767,
        32768,
        i64::MAX,
    ] {
        let required = encoded_i64_len(value);
        let mut bytes = [0xa5; 16];
        for capacity in 0..required {
            assert_eq!(
                encode_i64_into(value, &mut bytes[..capacity]),
                Err(SliceEncodeError::BufferTooSmall { required })
            );
            assert_eq!(bytes, [0xa5; 16]);
        }
        let length = encode_i64_into(value, &mut bytes).unwrap();
        assert_eq!(length, required);
        assert_eq!(decode_i64(&bytes[..length]), Ok(value));
        assert!(bytes[length..].iter().all(|byte| *byte == 0xa5));
    }
}
#[cfg(feature = "alloc")]
#[test]
fn borrowed_and_owned_oid_integer_and_append_behavior_share_validation_and_wire() {
    let arcs = [1, 0, 9506, 2, 1];
    let oid = ObjectIdentifier::new(arcs.to_vec()).unwrap();
    let view = oid.as_borrowed();
    assert_eq!(view.to_owned(), oid);
    let mut bytes = [0; 32];
    let length = view.encode_ber_contents_into(&mut bytes).unwrap();
    let decoded = ObjectIdentifier::from_ber_contents(&bytes[..length]).unwrap();
    assert_eq!(decoded, oid);
    let mut owned = vec![0xaa];
    oid.encode_ber_contents(&mut owned).unwrap();
    assert_eq!(&owned[1..], &bytes[..length]);
    for value in [i64::MIN, -129, -128, 0, 127, 128, i64::MAX] {
        owned.truncate(1);
        encode_i64(value, &mut owned);
        let length = encode_i64_into(value, &mut bytes).unwrap();
        assert_eq!(&owned[1..], &bytes[..length]);
    }
}
