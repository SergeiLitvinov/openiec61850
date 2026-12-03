//! Selected LG source/final-leaf policy, wire specification and atomic configuration tests.
use super::*;
fn spec<'a>(
    item: &'a [u8],
    selection: BorrowedAlternateAccess<'a>,
) -> BorrowedVariableSpecification<'a> {
    BorrowedVariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: item,
        },
        alternate_access: Some(selection),
    }
}
fn read<'a>(variables: &'a [BorrowedVariableSpecification<'a>]) -> BorrowedServerRequest<'a> {
    BorrowedServerRequest {
        invoke_id: u32::MAX,
        value: BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: true,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                variables,
            )),
        }),
    }
}
#[test]
fn selected_read_preserves_original_specification_and_checks_only_the_selected_leaves() {
    for roots in [false, true] {
        service_fixture_profile(
            true,
            None,
            false,
            ServiceOptions {
                roots,
                deny_leaf: Some(A::NewTime),
                ..ServiceOptions::default()
            },
            |service, calls| {
                let path = [
                    AlternateAccessStep::Component(b"events"),
                    AlternateAccessStep::Component(b"OldEntrTm"),
                ];
                let variables = [
                    spec(
                        b"LLN0$LG$events",
                        BorrowedAlternateAccess::Selection(AlternateAccessStep::Component(
                            b"LogEna",
                        )),
                    ),
                    spec(
                        b"LLN0$LG",
                        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&path)),
                    ),
                    spec(
                        b"LLN0$LG$events",
                        BorrowedAlternateAccess::Selection(AlternateAccessStep::Component(
                            b"TrgOps",
                        )),
                    ),
                ];
                let request = read(&variables);
                let mut output = [0xa5; 1024];
                assert!(service.handle_service(request, &mut output[..1]).is_err());
                assert_eq!(calls.get(), 0);
                let n = service.handle_service(request, &mut output).unwrap();
                let (id, response) = decode_read_response_with_specification_borrowed(
                    &output[..n],
                    VariableAccessLimits::default(),
                )
                .unwrap();
                assert_eq!(id, u32::MAX);
                assert_eq!(
                    response.variables,
                    Some(BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_slice(&variables)
                    ))
                );
                assert_eq!(
                    response.results.iter().collect::<Vec<_>>(),
                    [
                        BorrowedAccessResult::Success(BorrowedData::Boolean(false)),
                        BorrowedAccessResult::Success(BorrowedData::BinaryTime(&[0, 0, 0, 1])),
                        BorrowedAccessResult::Success(BorrowedData::BitString(BitString {
                            unused_bits: 2,
                            bytes: &[0x40]
                        })),
                    ]
                );
                assert_eq!(calls.get(), 7); // Batch + three selections + three leaves, no whole-root gate.
                assert!(output[n..].iter().all(|v| *v == 0xa5));
                assert_eq!(service.control().last_now(), None);
            },
        );
    }
}
#[test]
fn selected_whole_control_matches_its_group_schema_projection() {
    service_fixture(true, None, true, |service, _| {
        service
            .configure_metadata(Some(CallerMmsLcbMetadata {
                maximum_entry_id: 16,
                includes_date: false,
            }))
            .unwrap();
        let selection =
            BorrowedAlternateAccess::Selection(AlternateAccessStep::Component(b"events"));
        let variables = [spec(b"LLN0$LG", selection)];
        let mut output = [0; 1024];
        let n = service
            .handle_service(read(&variables), &mut output)
            .unwrap();
        let (_, response) = decode_read_response_with_specification_borrowed(
            &output[..n],
            VariableAccessLimits::default(),
        )
        .unwrap();
        let BorrowedAccessResult::Success(value) = response.results.iter().next().unwrap() else {
            panic!("selected value");
        };
        let mut metadata = [0; 1024];
        let n = service
            .handle_service(
                BorrowedServerRequest {
                    invoke_id: 1,
                    value: BorrowedMmsRequest::GetVariableAccessAttributes {
                        name: variables[0].name,
                        limits: TypeLimits::default(),
                    },
                },
                &mut metadata,
            )
            .unwrap();
        let (_, schema) = decode_response_borrowed(&metadata[..n], TypeLimits::default()).unwrap();
        assert!(
            schema
                .description
                .check_selected_value(
                    Some(selection),
                    value,
                    TypeLimits::default(),
                    DataLimits::default(),
                    VariableAccessLimits::default()
                )
                .unwrap()
        );
    });
}
#[test]
fn invalid_or_denied_component_reads_publish_nothing_and_do_not_observe_time() {
    for selection in [
        BorrowedAlternateAccess::Selection(AlternateAccessStep::Component(b"missing")),
        BorrowedAlternateAccess::Selection(AlternateAccessStep::Index(0)),
        BorrowedAlternateAccess::Selection(AlternateAccessStep::IndexRange {
            low_index: 0,
            number_of_elements: 1,
        }),
        BorrowedAlternateAccess::Selection(AlternateAccessStep::AllElements),
        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&[])),
    ] {
        service_fixture(true, None, true, |service, calls| {
            let variables = [spec(b"LLN0$LG$events", selection)];
            let mut output = [0xa5; 1024];
            assert!(
                service
                    .handle_service(read(&variables), &mut output)
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            assert_eq!(output, [0xa5; 1024]);
            assert_eq!(service.control().last_now(), None);
        });
    }
    for (options, callbacks) in [
        (
            ServiceOptions {
                components: false,
                ..ServiceOptions::default()
            },
            0,
        ),
        (
            ServiceOptions {
                selections: false,
                ..ServiceOptions::default()
            },
            2,
        ),
        (
            ServiceOptions {
                deny_leaf: Some(A::Enabled),
                ..ServiceOptions::default()
            },
            3,
        ),
        (
            ServiceOptions {
                access_depth: 1,
                ..ServiceOptions::default()
            },
            0,
        ),
    ] {
        service_fixture_profile(true, None, true, options, |service, calls| {
            let path = [
                AlternateAccessStep::Component(b"events"),
                AlternateAccessStep::Component(b"LogEna"),
            ];
            let variables = [spec(
                b"LLN0$LG",
                BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&path)),
            )];
            let mut output = [0xa5; 1024];
            assert!(
                service
                    .handle_service(read(&variables), &mut output)
                    .is_err()
            );
            assert_eq!(calls.get(), callbacks);
            assert_eq!(output, [0xa5; 1024]);
            assert_eq!(service.control().last_now(), None);
        });
    }
}
fn commands<'a>(path: &'a [AlternateAccessStep<'a>]) -> [BorrowedVariableSpecification<'a>; 4] {
    [
        spec(
            b"LLN0$LG$events",
            BorrowedAlternateAccess::Selection(AlternateAccessStep::Component(b"LogEna")),
        ),
        spec(
            b"LLN0$LG",
            BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(path)),
        ),
        spec(
            b"LLN0$LG$events",
            BorrowedAlternateAccess::Selection(AlternateAccessStep::Component(b"TrgOps")),
        ),
        spec(
            b"LLN0$LG$events",
            BorrowedAlternateAccess::Selection(AlternateAccessStep::Component(b"LogEna")),
        ),
    ]
}
fn write<'a>(
    variables: &'a [BorrowedVariableSpecification<'a>],
    values: &'a [BorrowedData<'a>],
) -> BorrowedServerRequest<'a> {
    BorrowedServerRequest {
        invoke_id: 127,
        value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                variables,
            )),
            values: BorrowedDataValues::from_slice(values),
        }),
    }
}
#[test]
fn selected_configuration_writes_share_ordered_atomic_commands_and_configuration_lease() {
    let path = [
        AlternateAccessStep::Component(b"events"),
        AlternateAccessStep::Component(b"IntgPd"),
    ];
    let variables = commands(&path);
    let values = [
        BorrowedData::Boolean(false),
        BorrowedData::Unsigned(7),
        BorrowedData::BitString(BitString {
            unused_bits: 2,
            bytes: &[0x48],
        }),
        BorrowedData::Boolean(true),
    ];
    service_fixture(true, None, true, |service, calls| {
        let mut output = [0xa5; 128];
        assert!(
            service
                .handle_service(write(&variables, &values), &mut output[..1])
                .is_err()
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(service.control().last_now(), None);
        let n = service
            .handle_service(write(&variables, &values), &mut output)
            .unwrap();
        let (id, results) = decode_write_response_borrowed(&output[..n]).unwrap();
        assert_eq!(id, 127);
        assert_eq!(
            results.iter().collect::<Vec<_>>(),
            [WriteResult::Success; 4]
        );
        assert_eq!(calls.get(), 10);
        assert!(service.control().enabled());
        assert_eq!(service.control().integrity_period(), Some(7));
        assert_eq!(service.control().integrity_at(), Some(8));
        assert_eq!(service.control().last_now(), Some(1));
        let before = calls.get();
        let mut invalid = values;
        invalid[3] = BorrowedData::Unsigned(u64::MAX);
        output.fill(0xa5);
        assert!(
            service
                .handle_service(write(&variables, &invalid), &mut output)
                .is_err()
        );
        assert_eq!(calls.get(), before);
        assert_eq!(output, [0xa5; 128]);
        assert!(service.control().enabled());
        assert_eq!(service.control().integrity_at(), Some(8));
    });
    for (deny, lease, selections) in [
        (Some(3), true, true),
        (None, false, true),
        (None, true, false),
    ] {
        service_fixture_profile(
            true,
            deny,
            lease,
            ServiceOptions {
                selections,
                ..ServiceOptions::default()
            },
            |service, _| {
                let mut output = [0xa5; 128];
                assert!(
                    service
                        .handle_service(write(&variables, &values), &mut output)
                        .is_err()
                );
                assert_eq!(output, [0xa5; 128]);
                assert!(!service.control().enabled());
                assert_eq!(service.control().last_now(), None);
                assert_eq!(service.control().integrity_period(), None);
                assert_eq!(service.control().entries(), 0);
            },
        );
    }
}
