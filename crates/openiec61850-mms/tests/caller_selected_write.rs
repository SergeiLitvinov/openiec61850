//! Atomic local selected writes stage complete independently owned candidates.
use openiec61850_mms::{
    data::*,
    server::*,
    variable_access::{type_description::*, *},
};
#[path = "caller_selected_write/process.rs"]
mod process;
const NAMES: [ObjectName<'static>; 3] = [
    ObjectName::VmdSpecific(b"a"),
    ObjectName::VmdSpecific(b"b"),
    ObjectName::VmdSpecific(b"readOnly"),
];
fn fixture(test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>)) {
    let integer = BorrowedTypeDescription::Integer(16);
    let components = [BorrowedTypeComponent {
        name: Some(b"sample"),
        description: BorrowedType::from_node(&integer),
    }];
    let structure =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let schema = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&structure),
    };
    let (a, b) = ([BorrowedData::Integer(1)], [BorrowedData::Integer(2)]);
    let values = [
        BorrowedData::Structure(BorrowedDataValues::from_slice(&a)),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&b)),
    ];
    let mut bytes = [[0x55; 64]; 3];
    let mut index = 0;
    let mut rows = bytes.each_mut().map(|bytes| {
        let length = encode_data_into(
            BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
            bytes,
        )
        .unwrap();
        let value = CallerMmsValue::attach(
            bytes,
            length,
            Some(BorrowedType::from_node(&schema)),
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let row = CallerMmsVariable::new(NAMES[index], value, index != 2);
        index += 1;
        row
    });
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    test(&mut model);
    let _ = model.into_rows();
    for row in rows {
        let (_, value, _) = row.into_parts();
        let (bytes, used) = value.into_storage();
        assert!(bytes[used..].iter().all(|byte| *byte == 0x55));
    }
}
fn member<'a>(
    name: ObjectName<'a>,
    steps: &'a [AlternateAccessStep<'a>],
) -> BorrowedVariableSpecification<'a> {
    BorrowedVariableSpecification {
        name,
        alternate_access: Some(BorrowedAlternateAccess::Path(
            BorrowedAccessPath::from_slice(steps),
        )),
    }
}
fn sample(
    model: &CallerMmsModel<'_, '_, '_, '_>,
    name: ObjectName<'_>,
    index: u32,
) -> BorrowedData<'static> {
    let path = [
        AlternateAccessStep::Index(index),
        AlternateAccessStep::Component(b"sample"),
    ];
    let variables = [member(name, &path)];
    let mut results = [BorrowedAccessResult::Failure(3)];
    model
        .read_into(BorrowedVariables::from_slice(&variables), &mut results)
        .unwrap();
    let BorrowedAccessResult::Success(BorrowedData::Integer(value)) = results[0] else {
        panic!()
    };
    BorrowedData::Integer(value)
}
#[test]
fn named_selected_write_commits_all_candidates_and_preserves_siblings_and_scratch_tails() {
    fixture(|model| {
        let a = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"sample"),
        ];
        let b = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"sample"),
        ];
        let members = [member(NAMES[0], &a), member(NAMES[1], &b)];
        let mut list_bytes = [0x55; 256];
        let mut list_slots = [CallerNamedListSlot::new(&mut list_bytes)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut list_slots, CallerNamedListLimits::default())
                .unwrap();
        let list = ObjectName::AssociationSpecific(b"selected");
        registry
            .define_bound(
                model,
                BorrowedNamedVariableList {
                    name: list,
                    variables: BorrowedVariables::from_slice(&members),
                },
                Some(7),
                true,
            )
            .unwrap();
        let proposed = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut bytes = [[0x55; 64]; 3];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        assert_eq!(
            registry.write_named_selected_atomic(
                model,
                list,
                8,
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut scratch
            ),
            Err(CallerNamedListError::NotFound)
        );
        assert!(scratch.iter().all(|slot| slot.prepared().is_none()));
        registry
            .write_named_selected_atomic(
                model,
                list,
                7,
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut scratch,
            )
            .unwrap();
        assert_eq!(sample(model, NAMES[0], 0), BorrowedData::Integer(1));
        assert_eq!(sample(model, NAMES[0], 1), proposed[0]);
        assert_eq!(sample(model, NAMES[1], 0), proposed[1]);
        assert_eq!(sample(model, NAMES[1], 1), BorrowedData::Integer(2));
        for (index, slot) in scratch.into_iter().enumerate() {
            let (bytes, length) = slot.into_storage();
            if index < 2 {
                assert_eq!(&bytes[..length], model.get(NAMES[index]).unwrap().encoded());
            } else {
                assert_eq!(length, 0);
            }
            assert!(bytes[length..].iter().all(|byte| *byte == 0x55));
        }
    });
}
#[test]
fn late_schema_and_data_failures_leave_every_model_value_unchanged() {
    fixture(|model| {
        let path = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"sample"),
        ];
        let members = [member(NAMES[0], &path), member(NAMES[1], &path)];
        let original = NAMES.map(|name| {
            let encoded = model.get(name).unwrap().encoded();
            let mut bytes = [0; 64];
            bytes[..encoded.len()].copy_from_slice(encoded);
            (bytes, encoded.len())
        });
        for proposed in [
            [BorrowedData::Integer(128), BorrowedData::Boolean(true)],
            [BorrowedData::Integer(128), BorrowedData::Integer(32_768)],
            [BorrowedData::Integer(128), BorrowedData::UtcTime(&[0; 7])],
        ] {
            let mut bytes = [[0x55; 64]; 2];
            let mut scratch = bytes
                .each_mut()
                .map(|bytes| CallerMmsWriteBuffer::new(bytes));
            assert!(
                model
                    .write_selected_atomic(
                        BorrowedVariables::from_slice(&members),
                        BorrowedDataValues::from_slice(&proposed),
                        CallerMmsWriteLimits::default(),
                        &mut scratch
                    )
                    .is_err()
            );
            assert!(scratch[0].prepared().is_some());
            for (name, (bytes, length)) in NAMES.into_iter().zip(original) {
                assert_eq!(model.get(name).unwrap().encoded(), &bytes[..length]);
            }
        }
    });
}
#[test]
fn count_slots_duplicates_permissions_and_budgets_are_checked_before_commit() {
    fixture(|model| {
        let path = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"sample"),
        ];
        let members = [member(NAMES[0], &path), member(NAMES[1], &path)];
        let proposed = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut bytes = [[0x55; 64]; 2];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        assert_eq!(
            model.write_selected_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut scratch[..1]
            ),
            Err(CallerMmsModelError::WriteStorage { required: 2 })
        );
        assert!(
            model
                .write_selected_atomic(
                    BorrowedVariables::from_slice(&members),
                    BorrowedDataValues::from_slice(&proposed[..1]),
                    CallerMmsWriteLimits::default(),
                    &mut scratch
                )
                .is_err()
        );
        for name in [NAMES[0], NAMES[2], ObjectName::VmdSpecific(b"missing")] {
            let members = [members[0], member(name, &path)];
            assert!(
                model
                    .write_selected_atomic(
                        BorrowedVariables::from_slice(&members),
                        BorrowedDataValues::from_slice(&proposed),
                        CallerMmsWriteLimits::default(),
                        &mut scratch
                    )
                    .is_err()
            );
        }
        for limits in [
            CallerMmsWriteLimits {
                max_candidate_bytes: 1,
                ..Default::default()
            },
            CallerMmsWriteLimits {
                max_projection_work: 0,
                ..Default::default()
            },
            CallerMmsWriteLimits {
                data: DataLimits {
                    max_values: 0,
                    ..Default::default()
                },
                ..Default::default()
            },
        ] {
            assert!(
                model
                    .write_selected_atomic(
                        BorrowedVariables::from_slice(&members),
                        BorrowedDataValues::from_slice(&proposed),
                        limits,
                        &mut scratch
                    )
                    .is_err()
            );
        }
        assert_eq!(sample(model, NAMES[0], 0), BorrowedData::Integer(1));
        assert_eq!(sample(model, NAMES[1], 0), BorrowedData::Integer(1));
    });
}
#[test]
fn candidate_scratch_and_retained_capacity_failures_preserve_model_then_retry_succeeds() {
    let element = BorrowedTypeDescription::OctetString(-64);
    let schema = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&element),
    };
    let values = [
        BorrowedData::OctetString(b"a"),
        BorrowedData::OctetString(b"b"),
    ];
    let mut bytes = [0x55; 16];
    let length = encode_data_into(
        BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
        &mut bytes,
    )
    .unwrap();
    let original = bytes;
    let value = CallerMmsValue::attach(
        &mut bytes,
        length,
        Some(BorrowedType::from_node(&schema)),
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let mut rows = [CallerMmsVariable::new(NAMES[0], value, true)];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let variables = [BorrowedVariableSpecification {
        name: NAMES[0],
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(1),
        )),
    }];
    let large = [BorrowedData::OctetString(&[0; 32])];
    let mut short = [0x55; 2];
    let mut scratch = [CallerMmsWriteBuffer::new(&mut short)];
    assert!(
        model
            .write_selected_atomic(
                BorrowedVariables::from_slice(&variables),
                BorrowedDataValues::from_slice(&large),
                CallerMmsWriteLimits::default(),
                &mut scratch
            )
            .is_err()
    );
    assert!(scratch[0].prepared().is_none());
    assert_eq!(model.get(NAMES[0]).unwrap().encoded(), &original[..length]);
    let [slot] = scratch;
    assert_eq!(slot.into_storage().0, &[0x55; 2]);
    let mut temporary = [0x55; 64];
    let mut scratch = [CallerMmsWriteBuffer::new(&mut temporary)];
    assert!(matches!(
        model.write_selected_atomic(
            BorrowedVariables::from_slice(&variables),
            BorrowedDataValues::from_slice(&large),
            CallerMmsWriteLimits::default(),
            &mut scratch
        ),
        Err(CallerMmsModelError::Value { index: 0, .. })
    ));
    assert_eq!(model.get(NAMES[0]).unwrap().encoded(), &original[..length]);
    let proposed = [BorrowedData::OctetString(b"long")];
    model
        .write_selected_atomic(
            BorrowedVariables::from_slice(&variables),
            BorrowedDataValues::from_slice(&proposed),
            CallerMmsWriteLimits::default(),
            &mut scratch,
        )
        .unwrap();
    let expected = [values[0], proposed[0]];
    assert_eq!(
        model.get(NAMES[0]).unwrap().value().unwrap(),
        BorrowedData::Array(BorrowedDataValues::from_slice(&expected))
    );
}

#[test]
fn repeated_disjoint_parent_composes_interleaved_writes_and_final_candidates() {
    fixture(|model| {
        let first = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"sample"),
        ];
        let second = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"sample"),
        ];
        let members = [
            member(NAMES[0], &first),
            member(NAMES[1], &first),
            member(NAMES[0], &second),
        ];
        let values = [
            BorrowedData::Integer(128),
            BorrowedData::Integer(129),
            BorrowedData::Integer(130),
        ];
        let mut bytes = [[0x55; 64]; 3];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        assert_eq!(
            model.write_selected_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&values),
                CallerMmsWriteLimits::default(),
                &mut scratch
            ),
            Err(CallerMmsModelError::Duplicate {
                first: 0,
                second: 2
            })
        );
        model
            .write_selected_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&values),
                CallerMmsWriteLimits {
                    allow_repeated_parent: true,
                    ..Default::default()
                },
                &mut scratch,
            )
            .unwrap();
        assert_eq!(sample(model, NAMES[0], 0), values[0]);
        assert_eq!(sample(model, NAMES[0], 1), values[2]);
        assert_eq!(sample(model, NAMES[1], 0), values[1]);
        assert_eq!(scratch[0].prepared(), scratch[2].prepared());
        assert_eq!(
            scratch[0].prepared().unwrap(),
            model.get(NAMES[0]).unwrap().encoded()
        );
    });
}

#[test]
fn repeated_overlap_and_late_invalid_value_preserve_all_parents() {
    fixture(|model| {
        let first = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"sample"),
        ];
        let second = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"sample"),
        ];
        let ancestor = BorrowedVariableSpecification {
            name: NAMES[0],
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Index(0),
            )),
        };
        let whole = BorrowedVariableSpecification {
            name: NAMES[0],
            alternate_access: None,
        };
        let limits = CallerMmsWriteLimits {
            allow_repeated_parent: true,
            ..Default::default()
        };
        for overlapping in [member(NAMES[0], &first), ancestor, whole] {
            let members = [member(NAMES[0], &first), overlapping];
            let values = [BorrowedData::Integer(5), BorrowedData::Integer(6)];
            let mut bytes = [[0; 64]; 2];
            let mut scratch = bytes
                .each_mut()
                .map(|bytes| CallerMmsWriteBuffer::new(bytes));
            assert_eq!(
                model.write_selected_atomic(
                    BorrowedVariables::from_slice(&members),
                    BorrowedDataValues::from_slice(&values),
                    limits,
                    &mut scratch
                ),
                Err(CallerMmsModelError::Duplicate {
                    first: 0,
                    second: 1
                })
            );
        }
        let members = [
            member(NAMES[0], &first),
            member(NAMES[1], &first),
            member(NAMES[0], &second),
        ];
        let values = [
            BorrowedData::Integer(5),
            BorrowedData::Integer(6),
            BorrowedData::Integer(32768),
        ];
        let mut bytes = [[0; 64]; 3];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        assert!(
            model
                .write_selected_atomic(
                    BorrowedVariables::from_slice(&members),
                    BorrowedDataValues::from_slice(&values),
                    limits,
                    &mut scratch
                )
                .is_err()
        );
        for name in [NAMES[0], NAMES[1]] {
            assert_eq!(sample(model, name, 0), BorrowedData::Integer(1));
            assert_eq!(sample(model, name, 1), BorrowedData::Integer(2));
        }
    });
}

#[test]
fn repeated_final_candidate_capacity_and_shared_work_fail_before_commit() {
    fixture(|model| {
        let first = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"sample"),
        ];
        let second = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"sample"),
        ];
        let members = [member(NAMES[0], &first), member(NAMES[0], &second)];
        let values = [BorrowedData::Integer(1), BorrowedData::Integer(128)];
        let limits = CallerMmsWriteLimits {
            allow_repeated_parent: true,
            ..Default::default()
        };
        let original_length = model.get(NAMES[0]).unwrap().encoded().len();
        let mut small = [0; 64];
        let mut large = [0; 64];
        let mut scratch = [
            CallerMmsWriteBuffer::new(&mut small[..original_length]),
            CallerMmsWriteBuffer::new(&mut large),
        ];
        assert_eq!(
            model.write_selected_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&values),
                limits,
                &mut scratch
            ),
            Err(CallerMmsModelError::BranchStorage {
                index: 0,
                required: original_length + 1
            })
        );
        let mut bytes = [[0; 64]; 2];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        assert!(matches!(
            model.write_selected_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&values),
                CallerMmsWriteLimits {
                    max_projection_work: 1,
                    ..limits
                },
                &mut scratch
            ),
            Err(CallerMmsModelError::Limit { .. })
        ));
        assert_eq!(sample(model, NAMES[0], 0), BorrowedData::Integer(1));
        assert_eq!(sample(model, NAMES[0], 1), BorrowedData::Integer(2));
    });
}

#[test]
fn repeated_policy_sees_original_current_and_final_parent_before_late_denial() {
    struct Policy {
        calls: usize,
    }
    impl CallerMmsAccessPolicy for Policy {
        fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
            true
        }
        fn authorize_member(&mut self, request: CallerMmsAccessRequest<'_>) -> bool {
            fn values(value: BorrowedData<'_>) -> [i64; 2] {
                let BorrowedData::Array(rows) = value else {
                    panic!()
                };
                core::array::from_fn(|index| {
                    let BorrowedData::Structure(fields) = rows.iter().nth(index).unwrap() else {
                        panic!()
                    };
                    let BorrowedData::Integer(value) = fields.iter().next().unwrap() else {
                        panic!()
                    };
                    value
                })
            }
            assert_eq!(values(request.current), [1, 2]);
            assert_eq!(values(request.candidate.unwrap()), [128, 129]);
            assert_eq!(
                request.proposed,
                Some(BorrowedData::Integer(
                    128 + i64::try_from(request.index).unwrap()
                ))
            );
            self.calls += 1;
            request.index == 0
        }
    }
    fixture(|model| {
        let first = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"sample"),
        ];
        let second = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"sample"),
        ];
        let members = [member(NAMES[0], &first), member(NAMES[0], &second)];
        let values = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut bytes = [[0; 64]; 2];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        let mut policy = Policy { calls: 0 };
        assert_eq!(
            model.write_selected_authorized_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&values),
                CallerMmsWriteLimits {
                    allow_repeated_parent: true,
                    ..Default::default()
                },
                &mut scratch,
                &mut policy
            ),
            Err(CallerMmsModelError::AccessDenied { index: Some(1) })
        );
        assert_eq!(policy.calls, 2);
        assert_eq!(sample(model, NAMES[0], 0), BorrowedData::Integer(1));
        assert_eq!(sample(model, NAMES[0], 1), BorrowedData::Integer(2));
    });
}
