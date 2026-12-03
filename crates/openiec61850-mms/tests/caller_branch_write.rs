//! Experimental branch overlays preserve complete model values on every failure.
use openiec61850_mms::{
    data::*,
    server::*,
    variable_access::{type_description::*, *},
};
const NAME: ObjectName<'static> = ObjectName::VmdSpecific(b"samples");
fn fixture(test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>)) {
    let integer = BorrowedTypeDescription::Integer(16);
    let fields = [
        BorrowedTypeComponent {
            name: Some(b"a"),
            description: BorrowedType::from_node(&integer),
        },
        BorrowedTypeComponent {
            name: Some(b"b"),
            description: BorrowedType::from_node(&integer),
        },
    ];
    let structure = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
    let schema = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&structure),
    };
    let fields = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let values = [BorrowedData::Structure(BorrowedDataValues::from_slice(&fields)); 2];
    let mut bytes = [0x55; 64];
    let length = encode_data_into(
        BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
        &mut bytes,
    )
    .unwrap();
    let value = CallerMmsValue::attach(
        &mut bytes,
        length,
        Some(BorrowedType::from_node(&schema)),
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let mut rows = [CallerMmsVariable::new(NAME, value, true)];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    test(&mut model);
}
fn branches<'a>(
    left: &'a [AlternateAccessStep<'a>],
    right: &'a [AlternateAccessStep<'a>],
) -> [BorrowedAccessBranch<'a>; 2] {
    [
        BorrowedAccessBranch {
            component_name: Some(b"left"),
            path: BorrowedAccessPath::from_slice(left),
        },
        BorrowedAccessBranch {
            component_name: Some(b"right"),
            path: BorrowedAccessPath::from_slice(right),
        },
    ]
}
fn variables<'a>(
    branches: &'a [BorrowedAccessBranch<'a>],
) -> [BorrowedVariableSpecification<'a>; 1] {
    [BorrowedVariableSpecification {
        name: NAME,
        alternate_access: Some(BorrowedAlternateAccess::Branches(
            BorrowedAccessBranches::from_slice(branches),
        )),
    }]
}
fn limits() -> CallerMmsWriteLimits {
    CallerMmsWriteLimits {
        allow_branch_structure: true,
        ..Default::default()
    }
}

#[test]
fn read_projection_maps_values_in_requested_branch_order() {
    fixture(|model| {
        let left = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"a"),
        ];
        let right = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"b"),
        ];
        let mut selected = branches(&left, &right);
        selected.swap(0, 1);
        let members = variables(&selected);
        let mut response = [0x55; 16];
        let used = model
            .get(NAME)
            .unwrap()
            .encode_projection_into(
                members[0].alternate_access,
                CallerMmsReadLimits {
                    allow_branch_structure: true,
                    ..Default::default()
                },
                &mut response,
            )
            .unwrap();
        assert_eq!(&response[..used], &[0xa2, 6, 0x85, 1, 2, 0x85, 1, 1]);
        assert_eq!(&response[used..], &[0x55; 8]);
    });
}

#[test]
fn empty_branch_lists_cannot_read_or_prepare_a_write() {
    fixture(|model| {
        let access = BorrowedAlternateAccess::Branches(BorrowedAccessBranches::from_slice(&[]));
        let members = variables(&[]);
        let mut response = [0x55; 128];
        assert!(matches!(
            model.get(NAME).unwrap().encode_projection_into(
                Some(access),
                CallerMmsReadLimits {
                    allow_branch_structure: true,
                    ..Default::default()
                },
                &mut response,
            ),
            Err(CallerMmsModelError::UnsupportedSelection(0))
        ));
        assert_eq!(response, [0x55; 128]);

        let retained = model.get(NAME).unwrap();
        let mut primary = [0x55; 64];
        let mut secondary = [0x66; 64];
        let mut scratch = CallerMmsWriteBuffer::with_branch_scratch(&mut primary, &mut secondary);
        let empty = BorrowedData::Structure(BorrowedDataValues::from_slice(&[]));
        assert!(matches!(
            scratch.prepare_value(retained, Some(access), empty, limits()),
            Err(CallerMmsModelError::UnsupportedSelection(0))
        ));
        assert!(scratch.prepared().is_none());
        assert!(matches!(
            model.write_selected_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&[empty]),
                limits(),
                &mut [scratch],
            ),
            Err(CallerMmsModelError::Specification(
                VariableAccessError::InvalidAlternateAccess
            ))
        ));
    });
}

#[test]
fn branch_labels_payload_shape_and_count_are_checked_before_publication() {
    fixture(|model| {
        let before = model.get(NAME).unwrap().encoded().to_vec();
        let left = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"a"),
        ];
        let right = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"b"),
        ];
        let mut branches = branches(&left, &right);
        let fields = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut primary = [0x55; 64];
        let mut secondary = [0x66; 64];
        let mut scratch = [CallerMmsWriteBuffer::with_branch_scratch(
            &mut primary,
            &mut secondary,
        )];
        for proposed in [
            BorrowedData::Integer(1),
            BorrowedData::Structure(BorrowedDataValues::from_slice(&fields[..1])),
        ] {
            let members = variables(&branches);
            assert!(
                model
                    .write_selected_atomic(
                        BorrowedVariables::from_slice(&members),
                        BorrowedDataValues::from_slice(&[proposed]),
                        limits(),
                        &mut scratch
                    )
                    .is_err()
            );
            assert!(scratch[0].prepared().is_none());
            assert_eq!(model.get(NAME).unwrap().encoded(), before);
        }
        branches[1].component_name = branches[0].component_name;
        let members = variables(&branches);
        let proposed = [BorrowedData::Structure(BorrowedDataValues::from_slice(
            &fields,
        ))];
        assert_eq!(
            model.write_selected_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&proposed),
                limits(),
                &mut scratch
            ),
            Err(CallerMmsModelError::DuplicateBranchName {
                index: 0,
                first: 0,
                second: 1
            })
        );
        assert_eq!(model.get(NAME).unwrap().encoded(), before);
        assert_eq!(primary, [0x55; 64]);
        assert_eq!(secondary, [0x66; 64]);
    });
}
#[test]
fn disjoint_fields_under_the_same_range_use_caller_buffers_and_named_lists() {
    fixture(|model| {
        let left = [
            AlternateAccessStep::AllElements,
            AlternateAccessStep::Component(b"a"),
        ];
        let right = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"b"),
        ];
        let branches = branches(&left, &right);
        let members = variables(&branches);
        let values = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let fields = [
            BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
            BorrowedData::Integer(130),
        ];
        let proposed = [BorrowedData::Structure(BorrowedDataValues::from_slice(
            &fields,
        ))];
        let mut list_bytes = [0x55; 256];
        let mut slots = [CallerNamedListSlot::new(&mut list_bytes)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        let name = ObjectName::AssociationSpecific(b"branches");
        registry
            .define_projected_bound(
                model,
                BorrowedNamedVariableList {
                    name,
                    variables: BorrowedVariables::from_slice(&members),
                },
                Some(42),
                true,
                CallerMmsReadLimits {
                    allow_branch_structure: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut primary = [0x55; 64];
        let mut secondary = [0x66; 64];
        let mut scratch = [CallerMmsWriteBuffer::with_branch_scratch(
            &mut primary,
            &mut secondary,
        )];
        registry
            .write_named_selected_atomic(
                model,
                name,
                42,
                BorrowedDataValues::from_slice(&proposed),
                limits(),
                &mut scratch,
            )
            .unwrap();
        let expected_fields = [
            [BorrowedData::Integer(128), BorrowedData::Integer(130)],
            [BorrowedData::Integer(129), BorrowedData::Integer(2)],
        ];
        let expected = expected_fields
            .each_ref()
            .map(|fields| BorrowedData::Structure(BorrowedDataValues::from_slice(fields)));
        let mut encoded = [0; 64];
        let length = encode_data_into(
            BorrowedData::Array(BorrowedDataValues::from_slice(&expected)),
            &mut encoded,
        )
        .unwrap();
        assert_eq!(model.get(NAME).unwrap().encoded(), &encoded[..length]);
        let [buffer] = scratch;
        let (primary, secondary, prepared) = buffer.into_buffers();
        assert_eq!(prepared, length);
        assert_eq!(primary[length..], [0x55; 64][length..]);
        assert!(secondary.unwrap().ends_with(&[0x66; 16]));
    });
}
#[test]
fn exact_ancestor_range_and_all_element_overlap_are_rejected_before_staging() {
    fixture(|model| {
        let before = model.get(NAME).unwrap().encoded().to_vec();
        let exact = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"a"),
        ];
        let parent = [AlternateAccessStep::Index(0)];
        let range = [
            AlternateAccessStep::IndexRange {
                low_index: 0,
                number_of_elements: 1,
            },
            AlternateAccessStep::Component(b"a"),
        ];
        let all = [
            AlternateAccessStep::AllElements,
            AlternateAccessStep::Component(b"a"),
        ];
        let fields = [BorrowedData::Integer(3); 2];
        let proposed = [BorrowedData::Structure(BorrowedDataValues::from_slice(
            &fields,
        ))];
        for other in [&exact[..], &parent[..], &range[..], &all[..]] {
            let branches = branches(&exact, other);
            let variables = variables(&branches);
            let mut primary = [0x55; 64];
            let mut secondary = [0x66; 64];
            let mut scratch = [CallerMmsWriteBuffer::with_branch_scratch(
                &mut primary,
                &mut secondary,
            )];
            assert_eq!(
                model.write_selected_atomic(
                    BorrowedVariables::from_slice(&variables),
                    BorrowedDataValues::from_slice(&proposed),
                    limits(),
                    &mut scratch
                ),
                Err(CallerMmsModelError::OverlappingBranches {
                    index: 0,
                    first: 0,
                    second: 1
                })
            );
            assert!(scratch[0].prepared().is_none());
            assert_eq!(model.get(NAME).unwrap().encoded(), before);
            assert_eq!(primary, [0x55; 64]);
            assert_eq!(secondary, [0x66; 64]);
        }
    });
}
#[test]
fn late_schema_failure_missing_scratch_and_policy_limits_preserve_the_model() {
    fixture(|model| {
        let before = model.get(NAME).unwrap().encoded().to_vec();
        let left = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"a"),
        ];
        let right = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"b"),
        ];
        let branches = branches(&left, &right);
        let variables = variables(&branches);
        let fields = [BorrowedData::Integer(128), BorrowedData::Boolean(true)];
        let proposed = [BorrowedData::Structure(BorrowedDataValues::from_slice(
            &fields,
        ))];
        let mut primary = [0x55; 64];
        let mut secondary = [0x66; 64];
        let mut scratch = [CallerMmsWriteBuffer::with_branch_scratch(
            &mut primary,
            &mut secondary,
        )];
        for configuration in [
            CallerMmsWriteLimits::default(),
            CallerMmsWriteLimits {
                max_projection_work: 0,
                ..limits()
            },
            limits(),
        ] {
            assert!(
                model
                    .write_selected_atomic(
                        BorrowedVariables::from_slice(&variables),
                        BorrowedDataValues::from_slice(&proposed),
                        configuration,
                        &mut scratch
                    )
                    .is_err()
            );
            assert!(scratch[0].prepared().is_none());
            assert_eq!(model.get(NAME).unwrap().encoded(), before);
        }
        let fields = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let proposed = [BorrowedData::Structure(BorrowedDataValues::from_slice(
            &fields,
        ))];
        let mut bytes = [0; 64];
        let mut tiny = [0; 1];
        for mut buffer in [
            CallerMmsWriteBuffer::new(&mut primary),
            CallerMmsWriteBuffer::with_branch_scratch(&mut bytes, &mut tiny),
        ] {
            assert!(matches!(
                model.write_selected_atomic(
                    BorrowedVariables::from_slice(&variables),
                    BorrowedDataValues::from_slice(&proposed),
                    limits(),
                    core::slice::from_mut(&mut buffer)
                ),
                Err(CallerMmsModelError::BranchStorage { index: 0, .. })
            ));
            assert!(buffer.prepared().is_none());
            assert_eq!(model.get(NAME).unwrap().encoded(), before);
        }
    });
}

#[test]
fn repeated_ranges_with_common_array_and_disjoint_components_compose() {
    fixture(|model| {
        let left = [
            AlternateAccessStep::AllElements,
            AlternateAccessStep::Component(b"a"),
        ];
        let right = [
            AlternateAccessStep::IndexRange {
                low_index: 0,
                number_of_elements: 2,
            },
            AlternateAccessStep::Component(b"b"),
        ];
        let members =
            [left.as_slice(), right.as_slice()].map(|path| BorrowedVariableSpecification {
                name: NAME,
                alternate_access: Some(BorrowedAlternateAccess::Path(
                    BorrowedAccessPath::from_slice(path),
                )),
            });
        let a = [BorrowedData::Integer(10), BorrowedData::Integer(11)];
        let b = [BorrowedData::Integer(20), BorrowedData::Integer(21)];
        let values = [
            BorrowedData::Array(BorrowedDataValues::from_slice(&a)),
            BorrowedData::Array(BorrowedDataValues::from_slice(&b)),
        ];
        let mut bytes = [[0; 64]; 2];
        let mut scratch = bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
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
        let BorrowedData::Array(rows) = model.get(NAME).unwrap().value().unwrap() else {
            panic!()
        };
        for (index, row) in rows.iter().enumerate() {
            let BorrowedData::Structure(fields) = row else {
                panic!()
            };
            assert_eq!(fields.iter().collect::<Vec<_>>(), [a[index], b[index]]);
        }
        assert_eq!(scratch[0].prepared(), scratch[1].prepared());
    });
}

#[test]
fn repeated_branch_and_ordinary_members_compose_in_either_order() {
    for reverse in [false, true] {
        fixture(|model| {
            let a0 = [
                AlternateAccessStep::Index(0),
                AlternateAccessStep::Component(b"a"),
            ];
            let a1 = [
                AlternateAccessStep::Index(1),
                AlternateAccessStep::Component(b"a"),
            ];
            let branch_paths = branches(&a0, &a1);
            let branch_member = variables(&branch_paths)[0];
            let b = [
                AlternateAccessStep::AllElements,
                AlternateAccessStep::Component(b"b"),
            ];
            let ordinary = BorrowedVariableSpecification {
                name: NAME,
                alternate_access: Some(BorrowedAlternateAccess::Path(
                    BorrowedAccessPath::from_slice(&b),
                )),
            };
            let a_values = [BorrowedData::Integer(10), BorrowedData::Integer(11)];
            let b_values = [BorrowedData::Integer(20), BorrowedData::Integer(21)];
            let mut members = [branch_member, ordinary];
            let mut values = [
                BorrowedData::Structure(BorrowedDataValues::from_slice(&a_values)),
                BorrowedData::Array(BorrowedDataValues::from_slice(&b_values)),
            ];
            if reverse {
                members.reverse();
                values.reverse();
            }
            let mut bytes = [[0; 64]; 2];
            let mut alternate = [[0; 64]; 2];
            let mut scratch = bytes
                .each_mut()
                .into_iter()
                .zip(alternate.each_mut())
                .map(|(bytes, alternate)| {
                    CallerMmsWriteBuffer::with_branch_scratch(bytes, alternate)
                })
                .collect::<Vec<_>>();
            model
                .write_selected_atomic(
                    BorrowedVariables::from_slice(&members),
                    BorrowedDataValues::from_slice(&values),
                    CallerMmsWriteLimits {
                        allow_repeated_parent: true,
                        ..limits()
                    },
                    &mut scratch,
                )
                .unwrap();
            let BorrowedData::Array(rows) = model.get(NAME).unwrap().value().unwrap() else {
                panic!()
            };
            for (index, row) in rows.iter().enumerate() {
                let BorrowedData::Structure(fields) = row else {
                    panic!()
                };
                assert_eq!(
                    fields.iter().collect::<Vec<_>>(),
                    [a_values[index], b_values[index]]
                );
            }
            assert_eq!(scratch[0].prepared(), scratch[1].prepared());
        });
    }
}

#[test]
fn repeated_branch_sets_check_cross_member_overlap_and_share_budget() {
    fixture(|model| {
        let a0 = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"a"),
        ];
        let a1 = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"a"),
        ];
        let b0 = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"b"),
        ];
        let b1 = [
            AlternateAccessStep::Index(1),
            AlternateAccessStep::Component(b"b"),
        ];
        let a = branches(&a0, &a1);
        let b = branches(&b0, &b1);
        let overlap = branches(&b0, &a1);
        let values = [BorrowedData::Integer(10), BorrowedData::Integer(11)];
        let proposed = [BorrowedData::Structure(BorrowedDataValues::from_slice(&values)); 2];
        let mut first = [0; 64];
        let mut second = [0; 64];
        let mut alt_first = [0; 64];
        let mut alt_second = [0; 64];
        let mut scratch = [
            CallerMmsWriteBuffer::with_branch_scratch(&mut first, &mut alt_first),
            CallerMmsWriteBuffer::with_branch_scratch(&mut second, &mut alt_second),
        ];
        let before = model.get(NAME).unwrap().encoded().to_vec();
        let opt_in = CallerMmsWriteLimits {
            allow_repeated_parent: true,
            ..limits()
        };
        let members = [variables(&a)[0], variables(&overlap)[0]];
        assert_eq!(
            model.write_selected_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&proposed),
                opt_in,
                &mut scratch
            ),
            Err(CallerMmsModelError::Duplicate {
                first: 0,
                second: 1
            })
        );
        let members = [variables(&a)[0], variables(&b)[0]];
        assert!(matches!(
            model.write_selected_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits {
                    max_projection_work: 1,
                    ..opt_in
                },
                &mut scratch
            ),
            Err(CallerMmsModelError::Limit { .. })
        ));
        assert_eq!(model.get(NAME).unwrap().encoded(), before);
        let invalid = [BorrowedData::Integer(12), BorrowedData::Integer(32768)];
        let late_invalid = [
            proposed[0],
            BorrowedData::Structure(BorrowedDataValues::from_slice(&invalid)),
        ];
        assert!(
            model
                .write_selected_atomic(
                    BorrowedVariables::from_slice(&members),
                    BorrowedDataValues::from_slice(&late_invalid),
                    opt_in,
                    &mut scratch
                )
                .is_err()
        );
        assert_eq!(model.get(NAME).unwrap().encoded(), before);
        model
            .write_selected_atomic(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&proposed),
                opt_in,
                &mut scratch,
            )
            .unwrap();
        assert_eq!(scratch[0].prepared(), scratch[1].prepared());
        let BorrowedData::Array(rows) = model.get(NAME).unwrap().value().unwrap() else {
            panic!()
        };
        for (index, row) in rows.iter().enumerate() {
            let BorrowedData::Structure(fields) = row else {
                panic!()
            };
            assert_eq!(fields.iter().collect::<Vec<_>>(), [values[index]; 2]);
        }
    });
}
