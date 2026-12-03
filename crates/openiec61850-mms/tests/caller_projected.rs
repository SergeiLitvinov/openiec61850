//! Projected caller-memory Read output, opt-in branches and complete failure preflight.
use openiec61850_mms::{
    data::*,
    server::*,
    variable_access::{type_description::*, *},
};
const NAME: ObjectName<'static> = ObjectName::VmdSpecific(b"samples");
fn fixture(test: impl FnOnce(&CallerMmsModel<'_, '_, '_, '_>)) {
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
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    test(&model);
}
fn variable(access: BorrowedAlternateAccess<'_>) -> BorrowedVariableSpecification<'_> {
    BorrowedVariableSpecification {
        name: NAME,
        alternate_access: Some(access),
    }
}
fn read_value(bytes: &[u8]) -> BorrowedData<'_> {
    let (id, results) = decode_read_response_borrowed(bytes).unwrap();
    assert_eq!(id, 7);
    assert_eq!(results.len(), 1);
    let BorrowedAccessResult::Success(value) = results.iter().next().unwrap() else {
        panic!()
    };
    value
}
fn minimum_work(
    model: &CallerMmsModel<'_, '_, '_, '_>,
    variables: BorrowedVariables<'_>,
    limits: CallerMmsReadLimits,
) -> usize {
    let (mut low, mut high) = (0, limits.max_projection_work);
    assert!(model.measure_read_response(7, variables, limits).is_ok());
    while low < high {
        let middle = low + (high - low) / 2;
        if model
            .measure_read_response(
                7,
                variables,
                CallerMmsReadLimits {
                    max_projection_work: middle,
                    ..limits
                },
            )
            .is_ok()
        {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    low
}
#[test]
fn empty_array_continuations_require_schema_resolution_for_read_and_write() {
    let scalar = BorrowedTypeDescription::Integer(16);
    let fields = [BorrowedTypeComponent {
        name: Some(b"sample"),
        description: BorrowedType::from_node(&scalar),
    }];
    let element = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
    let schema = BorrowedTypeDescription::Array {
        count: 0,
        element: BorrowedType::from_node(&element),
    };
    let empty = BorrowedData::Array(BorrowedDataValues::from_slice(&[]));
    for schema in [Some(BorrowedType::from_node(&schema)), None] {
        let mut bytes = [0; 16];
        let length = encode_data_into(empty, &mut bytes).unwrap();
        let value = CallerMmsValue::attach(
            &mut bytes,
            length,
            schema,
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let mut rows = [CallerMmsVariable::new(NAME, value, true)];
        let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
        for (suffix, accepted) in [
            (None, true),
            (Some(&b"sample"[..]), schema.is_some()),
            (Some(&b"missing"[..]), false),
        ] {
            let path = [
                AlternateAccessStep::AllElements,
                AlternateAccessStep::Component(suffix.unwrap_or_default()),
            ];
            let access = if suffix.is_some() {
                BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&path))
            } else {
                BorrowedAlternateAccess::Selection(path[0])
            };
            let members = [variable(access)];
            let variables = BorrowedVariables::from_slice(&members);
            let mut response = [0x55; 64];
            let read = model.encode_read_response_into(
                7,
                variables,
                CallerMmsReadLimits::default(),
                &mut response,
            );
            if accepted {
                assert_eq!(read_value(&response[..read.unwrap()]), empty);
            } else {
                assert!(matches!(
                    read,
                    Err(CallerMmsModelError::UnsupportedSelection(0))
                ));
                assert_eq!(response, [0x55; 64]);
            }
            let mut candidate = [0; 16];
            let write = model.write_selected_atomic(
                variables,
                BorrowedDataValues::from_slice(&[empty]),
                CallerMmsWriteLimits::default(),
                &mut [CallerMmsWriteBuffer::new(&mut candidate)],
            );
            if accepted {
                write.unwrap();
            } else {
                assert!(matches!(
                    write,
                    Err(CallerMmsModelError::UnsupportedSelection(0))
                ));
            }
            assert_eq!(model.get(NAME).unwrap().value().unwrap(), empty);
        }
    }
}

#[test]
fn range_continuations_apply_to_each_source_element_and_named_lists_retain_them() {
    fixture(|model| {
        let samples = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
        for first in [
            AlternateAccessStep::AllElements,
            AlternateAccessStep::IndexRange {
                low_index: 0,
                number_of_elements: 2,
            },
        ] {
            let steps = [first, AlternateAccessStep::Component(b"sample")];
            let variables = [variable(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&steps),
            ))];
            let limits = CallerMmsReadLimits::default();
            let required = model
                .measure_read_response(7, BorrowedVariables::from_slice(&variables), limits)
                .unwrap();
            let mut response = [0x55; 128];
            let length = model
                .encode_read_response_into(
                    7,
                    BorrowedVariables::from_slice(&variables),
                    limits,
                    &mut response,
                )
                .unwrap();
            assert_eq!(length, required);
            assert_eq!(
                read_value(&response[..length]),
                BorrowedData::Array(BorrowedDataValues::from_slice(&samples))
            );
            assert!(response[length..].iter().all(|byte| *byte == 0x55));
            for capacity in 0..required {
                let mut output = [0x55; 128];
                assert!(
                    model
                        .encode_read_response_into(
                            7,
                            BorrowedVariables::from_slice(&variables),
                            limits,
                            &mut output[..capacity]
                        )
                        .is_err()
                );
                assert_eq!(output, [0x55; 128]);
            }
            let mut storage = [0x55; 256];
            let mut slots = [CallerNamedListSlot::new(&mut storage)];
            let mut registry =
                CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default())
                    .unwrap();
            let list = ObjectName::AssociationSpecific(b"projected");
            registry
                .define_projected_bound(
                    model,
                    BorrowedNamedVariableList {
                        name: list,
                        variables: BorrowedVariables::from_slice(&variables),
                    },
                    Some(42),
                    true,
                    limits,
                )
                .unwrap();
            let mut output = [0x55; 128];
            assert_eq!(
                registry.encode_named_read_response_into(model, list, 43, 7, limits, &mut output),
                Err(CallerNamedListError::NotFound)
            );
            assert_eq!(output, [0x55; 128]);
            let length = registry
                .encode_named_read_response_into(model, list, 42, 7, limits, &mut output)
                .unwrap();
            assert_eq!(output, response);
            assert_eq!(
                read_value(&output[..length]),
                BorrowedData::Array(BorrowedDataValues::from_slice(&samples))
            );
        }
    });
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One branch fixture checks opt-in, output shape and all amplification budgets before publication"
)]
fn branch_structure_is_explicit_and_amplification_budgets_are_atomic() {
    fixture(|model| {
        let first = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"sample"),
        ];
        let all = [
            AlternateAccessStep::AllElements,
            AlternateAccessStep::Component(b"sample"),
        ];
        let branches = [
            BorrowedAccessBranch {
                component_name: Some(b"first"),
                path: BorrowedAccessPath::from_slice(&first),
            },
            BorrowedAccessBranch {
                component_name: Some(b"all"),
                path: BorrowedAccessPath::from_slice(&all),
            },
        ];
        let variables = [variable(BorrowedAlternateAccess::Branches(
            BorrowedAccessBranches::from_slice(&branches),
        ))];
        let variables = BorrowedVariables::from_slice(&variables);
        let limits = CallerMmsReadLimits {
            allow_branch_structure: true,
            ..Default::default()
        };
        let mut response = [0x55; 128];
        assert_eq!(
            model.encode_read_response_into(
                7,
                variables,
                CallerMmsReadLimits::default(),
                &mut response
            ),
            Err(CallerMmsModelError::UnsupportedSelection(0))
        );
        assert_eq!(response, [0x55; 128]);
        let length = model
            .encode_read_response_into(7, variables, limits, &mut response)
            .unwrap();
        let work = minimum_work(model, variables, limits);
        assert!(work > 0);
        let mut exact = [0x55; 128];
        assert_eq!(
            model
                .encode_read_response_into(
                    7,
                    variables,
                    CallerMmsReadLimits {
                        max_projection_work: work,
                        ..limits
                    },
                    &mut exact
                )
                .unwrap(),
            length
        );
        assert_eq!(exact, response);
        let mut short_work = [0x55; 128];
        assert!(
            model
                .encode_read_response_into(
                    7,
                    variables,
                    CallerMmsReadLimits {
                        max_projection_work: work - 1,
                        ..limits
                    },
                    &mut short_work
                )
                .is_err()
        );
        assert_eq!(short_work, [0x55; 128]);
        let samples = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
        let expected = [
            BorrowedData::Integer(1),
            BorrowedData::Array(BorrowedDataValues::from_slice(&samples)),
        ];
        assert_eq!(
            read_value(&response[..length]),
            BorrowedData::Structure(BorrowedDataValues::from_slice(&expected))
        );
        for limited in [
            CallerMmsReadLimits {
                max_response_bytes: length - 1,
                ..limits
            },
            CallerMmsReadLimits {
                max_projection_work: 0,
                ..limits
            },
            CallerMmsReadLimits {
                data: DataLimits {
                    max_values: 4,
                    ..limits.data
                },
                ..limits
            },
            CallerMmsReadLimits {
                data: DataLimits {
                    max_depth: 1,
                    ..limits.data
                },
                ..limits
            },
            CallerMmsReadLimits {
                data: DataLimits {
                    max_encoded_size: 1,
                    ..limits.data
                },
                ..limits
            },
        ] {
            let mut output = [0x55; 128];
            assert!(
                model
                    .encode_read_response_into(7, variables, limited, &mut output)
                    .is_err()
            );
            assert_eq!(output, [0x55; 128]);
        }
        let duplicates = [branches[0], branches[0]];
        let variables = [variable(BorrowedAlternateAccess::Branches(
            BorrowedAccessBranches::from_slice(&duplicates),
        ))];
        let mut output = [0x55; 128];
        assert_eq!(
            model.encode_read_response_into(
                7,
                BorrowedVariables::from_slice(&variables),
                limits,
                &mut output
            ),
            Err(CallerMmsModelError::DuplicateBranchName {
                index: 0,
                first: 0,
                second: 1
            })
        );
        assert_eq!(output, [0x55; 128]);
    });
}
#[test]
fn late_projected_failure_does_not_publish_earlier_successful_members() {
    fixture(|model| {
        let good = [
            AlternateAccessStep::Index(0),
            AlternateAccessStep::Component(b"sample"),
        ];
        let bad = [
            AlternateAccessStep::AllElements,
            AlternateAccessStep::Component(b"missing"),
        ];
        let variables = [
            variable(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&good),
            )),
            variable(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&bad),
            )),
        ];
        let mut output = [0x55; 128];
        assert_eq!(
            model.encode_read_response_into(
                7,
                BorrowedVariables::from_slice(&variables),
                CallerMmsReadLimits::default(),
                &mut output
            ),
            Err(CallerMmsModelError::Selection {
                index: 1,
                step: 1,
                reason: CallerMmsSelectionFailure::UnknownComponent
            })
        );
        assert_eq!(output, [0x55; 128]);
        let mut storage = [0x55; 256];
        let mut slots = [CallerNamedListSlot::new(&mut storage)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        assert!(
            registry
                .define_projected_bound(
                    model,
                    BorrowedNamedVariableList {
                        name: ObjectName::AssociationSpecific(b"bad"),
                        variables: BorrowedVariables::from_slice(&variables)
                    },
                    Some(7),
                    true,
                    CallerMmsReadLimits::default()
                )
                .is_err()
        );
        assert!(registry.is_empty());
        let _ = registry.into_slots();
        let [slot] = slots;
        assert_eq!(slot.into_storage().0, &[0x55; 256]);
    });
}
