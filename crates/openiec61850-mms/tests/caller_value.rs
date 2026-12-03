//! Model-value memory ownership, schema validation and atomic replacement.
use openiec61850_mms::{data::*, server::*, variable_access::type_description::*};
#[test]
fn attachment_failure_returns_original_unchanged_buffer() {
    let node = BorrowedTypeDescription::Boolean;
    for (bytes, length, schema) in [
        ([0x55; 8], 9, None),
        ([0x55; 8], 3, None),
        (
            [0x85, 1, 7, 0x55, 0x55, 0x55, 0x55, 0x55],
            3,
            Some(BorrowedType::from_node(&node)),
        ),
    ] {
        let mut storage = bytes;
        let pointer = storage.as_ptr();
        let failure = CallerMmsValue::attach(
            &mut storage,
            length,
            schema,
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap_err();
        if schema.is_some() {
            assert_eq!(failure.error(), &CallerMmsValueError::TypeMismatch);
        }
        let (storage, _) = failure.into_parts();
        assert_eq!(storage.as_ptr(), pointer);
        assert_eq!(storage, bytes);
    }
}
#[test]
fn typed_and_encoded_replacement_preserve_tail_and_schema() {
    let mut storage = [0x55; 16];
    storage[..3].copy_from_slice(&[0x85, 1, 7]);
    let pointer = storage.as_ptr();
    let node = BorrowedTypeDescription::Integer(16);
    let mut value = CallerMmsValue::attach(
        &mut storage,
        3,
        Some(BorrowedType::from_node(&node)),
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    assert_eq!(value.capacity(), 16);
    assert_eq!(value.schema(), Some(BorrowedType::from_node(&node)));
    assert_eq!(value.value().unwrap(), BorrowedData::Integer(7));
    assert_eq!(
        value.set(BorrowedData::Boolean(true)),
        Err(CallerMmsValueError::TypeMismatch)
    );
    assert_eq!(value.encoded(), &[0x85, 1, 7]);
    assert_eq!(
        value.set(BorrowedData::Integer(32_768)),
        Err(CallerMmsValueError::TypeMismatch)
    );
    value.set(BorrowedData::Integer(128)).unwrap();
    assert_eq!(value.encoded(), &[0x85, 2, 0, 128]);
    value.set_encoded(&[0x85, 1, 2]).unwrap();
    assert_eq!(value.value().unwrap(), BorrowedData::Integer(2));
    assert!(value.set_encoded(&[0x85, 2, 1]).is_err());
    assert_eq!(value.encoded(), &[0x85, 1, 2]);
    let (storage, length) = value.into_storage();
    assert_eq!(length, 3);
    assert_eq!(storage.as_ptr(), pointer);
    assert_eq!(storage[3], 128);
    assert_eq!(&storage[4..], &[0x55; 12]);
}
#[test]
fn oversized_and_late_invalid_values_do_not_change_any_storage() {
    let mut storage = [0x83, 1, 1, 0x55, 0x55];
    let before = storage;
    let mut value = CallerMmsValue::attach(
        &mut storage,
        3,
        None,
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    assert!(value.set(BorrowedData::OctetString(b"too long")).is_err());
    assert_eq!(value.encoded(), &[0x83, 1, 1]);
    assert!(value.set_encoded(b"\x89\x05hello").is_err());
    let children = [BorrowedData::Boolean(true), BorrowedData::UtcTime(&[0; 7])];
    assert!(
        value
            .set(BorrowedData::Structure(BorrowedDataValues::from_slice(
                &children
            )))
            .is_err()
    );
    let (storage, length) = value.into_storage();
    assert_eq!(length, 3);
    assert_eq!(storage, before);
}
#[test]
fn quotas_and_wire_boolean_bytes_are_preserved() {
    let mut storage = [0x83, 1, 1, 0x55, 0x55, 0x55, 0x55, 0x55];
    let limits = DataLimits {
        max_values: 1,
        ..DataLimits::default()
    };
    let mut value =
        CallerMmsValue::attach(&mut storage, 3, None, limits, TypeLimits::default()).unwrap();
    value.set_encoded(&[0x83, 1, 0x7f]).unwrap();
    assert_eq!(value.encoded(), &[0x83, 1, 0x7f]);
    assert_eq!(value.value().unwrap(), BorrowedData::Boolean(true));
    let children = [BorrowedData::Boolean(false)];
    assert!(
        value
            .set(BorrowedData::Array(BorrowedDataValues::from_slice(
                &children
            )))
            .is_err()
    );
    assert_eq!(value.encoded(), &[0x83, 1, 0x7f]);
    value.set(BorrowedData::Boolean(true)).unwrap();
    assert_eq!(value.encoded(), &[0x83, 1, 0xff]);
}
