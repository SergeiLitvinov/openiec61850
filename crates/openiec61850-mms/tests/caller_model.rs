//! Caller-memory names, registration recovery and explicit application atomic batches.
use openiec61850_mms::{
    data::*,
    server::*,
    variable_access::{ObjectName, type_description::*},
};
fn value(bytes: &mut [u8]) -> CallerMmsValue<'static, '_> {
    CallerMmsValue::attach(bytes, 3, None, DataLimits::default(), TypeLimits::default()).unwrap()
}
#[test]
fn lookup_preserves_name_scope_and_application_order() {
    let (mut a, mut b, mut c) = ([0x85, 1, 1, 0x55], [0x85, 1, 2, 0x55], [0x85, 1, 3, 0x55]);
    let names = [
        ObjectName::AssociationSpecific(b"x"),
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"x",
        },
        ObjectName::VmdSpecific(b"x"),
    ];
    let mut rows = [
        CallerMmsVariable::new(names[0], value(&mut a), true),
        CallerMmsVariable::new(names[1], value(&mut b), false),
        CallerMmsVariable::new(names[2], value(&mut c), true),
    ];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    assert_eq!(model.len(), 3);
    assert!(!model.is_empty());
    for (index, name) in names.into_iter().enumerate() {
        assert_eq!(model.name_at(index), Some(name));
        assert_eq!(
            model.get(name).unwrap().value().unwrap(),
            BorrowedData::Integer(i64::try_from(index + 1).unwrap())
        );
    }
    assert_eq!(model.name_at(3), None);
    assert_eq!(model.writable(names[1]), Some(false));
    assert!(model.get(ObjectName::VmdSpecific(b"missing")).is_none());
    let _ = model.into_rows();
    for row in rows {
        let (_, value, _) = row.into_parts();
        let (bytes, len) = value.into_storage();
        assert_eq!(len, 3);
        assert_eq!(bytes[3], 0x55);
    }
}
#[test]
fn failed_registration_preserves_rows_and_value_buffers() {
    for case in 0..3 {
        let (mut a, mut b) = ([0x85, 1, 1, 0x55], [0x85, 1, 2, 0x55]);
        let names = [
            ObjectName::VmdSpecific(b"x"),
            ObjectName::VmdSpecific(if case == 0 {
                b"x"
            } else if case == 1 {
                b"bad\n"
            } else {
                b"y"
            }),
        ];
        let mut rows = [
            CallerMmsVariable::new(names[0], value(&mut a), true),
            CallerMmsVariable::new(names[1], value(&mut b), true),
        ];
        let pointer = rows.as_ptr();
        let failure = CallerMmsModel::attach(
            &mut rows,
            CallerMmsModelLimits {
                max_variables: if case == 2 { 1 } else { 2 },
                ..CallerMmsModelLimits::default()
            },
        )
        .unwrap_err();
        if case == 0 {
            assert_eq!(
                failure.error(),
                &CallerMmsModelError::Duplicate {
                    first: 0,
                    second: 1
                }
            );
        }
        let (recovered, _) = failure.into_parts();
        assert_eq!(recovered.as_ptr(), pointer);
        assert_eq!(recovered.len(), 2);
        for (index, row) in rows.into_iter().enumerate() {
            let (name, value, writable) = row.into_parts();
            assert_eq!(name, names[index]);
            assert!(writable);
            let (bytes, length) = value.into_storage();
            assert_eq!(length, 3);
            assert_eq!(bytes, &[0x85, 1, u8::try_from(index + 1).unwrap(), 0x55]);
        }
    }
}
#[test]
fn late_failure_never_partially_commits_batch() {
    let schema = BorrowedTypeDescription::Integer(8);
    let name = ObjectName::VmdSpecific;
    let (mut a, mut b, mut c) = ([0x85, 1, 1, 0x55], [0x85, 1, 2, 0x55], [0x85, 1, 3, 0x55]);
    let typed = CallerMmsValue::attach(
        &mut b,
        3,
        Some(BorrowedType::from_node(&schema)),
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let mut rows = [
        CallerMmsVariable::new(name(b"a"), value(&mut a), true),
        CallerMmsVariable::new(name(b"b"), typed, true),
        CallerMmsVariable::new(name(b"c"), value(&mut c), false),
    ];
    let mut model = CallerMmsModel::attach(
        &mut rows,
        CallerMmsModelLimits {
            max_write_items: 2,
            ..CallerMmsModelLimits::default()
        },
    )
    .unwrap();
    let first = CallerMmsWrite {
        name: name(b"a"),
        value: BorrowedData::Integer(7),
    };
    for second in [
        CallerMmsWrite {
            name: name(b"b"),
            value: BorrowedData::Integer(128),
        },
        CallerMmsWrite {
            name: name(b"b"),
            value: BorrowedData::Boolean(true),
        },
        CallerMmsWrite {
            name: name(b"missing"),
            value: BorrowedData::Integer(8),
        },
        CallerMmsWrite {
            name: name(b"c"),
            value: BorrowedData::Integer(8),
        },
        first,
        CallerMmsWrite {
            name: name(b"b"),
            value: BorrowedData::UtcTime(&[0; 7]),
        },
    ] {
        assert!(model.write_atomic(&[first, second]).is_err());
        for (index, name) in [name(b"a"), name(b"b"), name(b"c")].into_iter().enumerate() {
            assert_eq!(
                model.get(name).unwrap().encoded(),
                &[0x85, 1, u8::try_from(index + 1).unwrap()]
            );
        }
    }
    assert!(matches!(
        model.write_atomic(&[first; 3]),
        Err(CallerMmsModelError::Limit { .. })
    ));
    let _ = model.into_rows();
    for (index, row) in rows.into_iter().enumerate() {
        let (_, value, _) = row.into_parts();
        let (bytes, length) = value.into_storage();
        assert_eq!(length, 3);
        assert_eq!(bytes, &[0x85, 1, u8::try_from(index + 1).unwrap(), 0x55]);
    }
}
#[test]
fn batch_capacity_preflight_and_success_preserve_tails() {
    let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
    let (mut a, mut b) = ([0x85, 1, 1, 0x55, 0x55, 0x55], [0x85, 1, 2, 0x55]);
    let mut rows = [
        CallerMmsVariable::new(names[0], value(&mut a), true),
        CallerMmsVariable::new(names[1], value(&mut b), true),
    ];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let first = CallerMmsWrite {
        name: names[0],
        value: BorrowedData::Integer(128),
    };
    assert!(
        model
            .write_atomic(&[
                first,
                CallerMmsWrite {
                    name: names[1],
                    value: BorrowedData::OctetString(b"large")
                }
            ])
            .is_err()
    );
    assert_eq!(model.get(names[0]).unwrap().encoded(), &[0x85, 1, 1]);
    let writes = [
        first,
        CallerMmsWrite {
            name: names[1],
            value: BorrowedData::Integer(7),
        },
    ];
    model.validate_writes(&writes).unwrap();
    assert_eq!(model.get(names[0]).unwrap().encoded(), &[0x85, 1, 1]);
    model.write_atomic(&writes).unwrap();
    assert_eq!(model.get(names[0]).unwrap().encoded(), &[0x85, 2, 0, 128]);
    assert_eq!(model.get(names[1]).unwrap().encoded(), &[0x85, 1, 7]);
    model.write_atomic(&[]).unwrap();
    let _ = model.into_rows();
    let [a, b] = rows;
    let (_, a, _) = a.into_parts();
    let (_, b, _) = b.into_parts();
    assert_eq!(a.into_storage().0, &[0x85, 2, 0, 128, 0x55, 0x55]);
    assert_eq!(b.into_storage().0, &[0x85, 1, 7, 0x55]);
}

#[test]
fn process_sample_is_atomic_and_does_not_enable_peer_writes() {
    let names = [
        b"GGIO1$ST$Ind1$stVal".as_slice(),
        b"GGIO1$ST$Ind1$q".as_slice(),
        b"GGIO1$ST$Ind1$t".as_slice(),
    ]
    .map(|item_id| ObjectName::DomainSpecific {
        domain_id: b"IEDLD0",
        item_id,
    });
    let schemas = [
        BorrowedTypeDescription::Boolean,
        BorrowedTypeDescription::BitString(13),
        BorrowedTypeDescription::UtcTime,
    ];
    let mut state = [0x83, 1, 0, 0x55];
    let mut quality = [0x84, 3, 3, 0, 0, 0x55];
    let mut time = [0x91, 8, 0, 0, 0, 0, 0, 0, 0, 0x7f, 0x55];
    let mut rows = [
        (names[0], &mut state[..], 3, &schemas[0]),
        (names[1], &mut quality[..], 5, &schemas[1]),
        (names[2], &mut time[..], 10, &schemas[2]),
    ]
    .map(|(name, storage, length, schema)| {
        let retained = CallerMmsValue::attach(
            storage,
            length,
            Some(BorrowedType::from_node(schema)),
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        CallerMmsVariable::new(name, retained, false)
    });
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let timestamp = [1, 2, 3, 4, 5, 6, 7, 0x7f];
    let updates = [
        CallerMmsWrite {
            name: names[0],
            value: BorrowedData::Boolean(true),
        },
        CallerMmsWrite {
            name: names[1],
            value: BorrowedData::BitString(openiec61850_mms::BitString {
                unused_bits: 3,
                bytes: &[0x08, 0],
            }),
        },
        CallerMmsWrite {
            name: names[2],
            value: BorrowedData::UtcTime(&timestamp),
        },
    ];
    model.validate_process_updates(&updates).unwrap();
    assert_eq!(
        model.get(names[0]).unwrap().value().unwrap(),
        BorrowedData::Boolean(false)
    );
    let mut invalid = updates;
    invalid[2].value = BorrowedData::UtcTime(&timestamp[..7]);
    assert!(matches!(
        model.update_process_atomic(&invalid),
        Err(CallerMmsModelError::Value { index: 2, .. })
    ));
    assert_eq!(
        model.get(names[0]).unwrap().value().unwrap(),
        BorrowedData::Boolean(false)
    );
    assert_eq!(model.get(names[1]).unwrap().encoded(), &[0x84, 3, 3, 0, 0]);
    model.update_process_atomic(&updates).unwrap();
    for update in updates {
        assert_eq!(
            model.get(update.name).unwrap().value().unwrap(),
            update.value
        );
        assert_eq!(model.writable(update.name), Some(false));
    }
    assert_eq!(
        model.write_atomic(&updates),
        Err(CallerMmsModelError::ReadOnly(0))
    );
    model.update_process_atomic(&[]).unwrap();
    let _ = model.into_rows();
    for row in rows {
        let (_, retained, writable) = row.into_parts();
        assert!(!writable);
        let (storage, used) = retained.into_storage();
        assert_eq!(storage[used], 0x55);
    }
}

#[test]
fn process_updates_keep_capacity_schema_duplicate_and_quota_guards() {
    let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
    let schema = BorrowedTypeDescription::Integer(8);
    let (mut a, mut b) = ([0x85, 1, 1], [0x85, 1, 2]);
    let mut rows = [
        CallerMmsVariable::new(names[0], value(&mut a), false),
        CallerMmsVariable::new(
            names[1],
            CallerMmsValue::attach(
                &mut b,
                3,
                Some(BorrowedType::from_node(&schema)),
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            false,
        ),
    ];
    let mut model = CallerMmsModel::attach(
        &mut rows,
        CallerMmsModelLimits {
            max_write_items: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let first = CallerMmsWrite {
        name: names[0],
        value: BorrowedData::Integer(7),
    };
    for last in [
        first,
        CallerMmsWrite {
            name: ObjectName::VmdSpecific(b"missing"),
            ..first
        },
        CallerMmsWrite {
            name: names[1],
            value: BorrowedData::Boolean(true),
        },
        CallerMmsWrite {
            name: names[1],
            value: BorrowedData::Integer(128),
        },
        CallerMmsWrite {
            name: names[1],
            value: BorrowedData::OctetString(b"too long"),
        },
    ] {
        assert!(model.update_process_atomic(&[first, last]).is_err());
        assert_eq!(model.get(names[0]).unwrap().encoded(), &[0x85, 1, 1]);
        assert_eq!(model.get(names[1]).unwrap().encoded(), &[0x85, 1, 2]);
    }
    assert!(matches!(
        model.update_process_atomic(&[first; 3]),
        Err(CallerMmsModelError::Limit { .. })
    ));
    assert!(matches!(
        model.update_process_atomic(&[CallerMmsWrite {
            value: BorrowedData::Integer(128),
            ..first
        }]),
        Err(CallerMmsModelError::Value { index: 0, .. })
    ));
}
