//! Actual retained-list ownership, exact wire specification and atomic selected LG writes.
use super::*;
#[test]
fn retained_lg_list_read_checks_visibility_and_preserves_named_specification() {
    for allow in [false, true] {
        service_fixture(false, None, allow, |service, calls| {
            let mut bytes = [[0; 512]; 2];
            let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
            let mut lists =
                CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default())
                    .unwrap();
            let name = ObjectName::AssociationSpecific(b"logging");
            let variables = [ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$LG$events$LogEna",
            }];
            lists
                .define(
                    BorrowedNamedVariableList {
                        name,
                        variables: BorrowedVariables::from_names(&variables),
                    },
                    Some(2),
                    true,
                )
                .unwrap();
            let request = BorrowedServerRequest {
                invoke_id: 300,
                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                    specification_with_result: true,
                    variables: BorrowedVariableAccess::VariableListName(name),
                }),
            };
            let mut output = [0xa5; 1024];
            assert!(
                service
                    .handle_service_with_lists(request, &lists, &mut output)
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            lists
                .define(
                    BorrowedNamedVariableList {
                        name,
                        variables: BorrowedVariables::from_names(&variables),
                    },
                    Some(1),
                    true,
                )
                .unwrap();
            assert!(
                service
                    .handle_service_with_lists(request, &lists, &mut output[..1])
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            let result = service.handle_service_with_lists(request, &lists, &mut output);
            assert_eq!(result.is_ok(), allow);
            if let Ok(used) = result {
                let (id, response) = decode_read_response_with_specification_borrowed(
                    &output[..used],
                    VariableAccessLimits::default(),
                )
                .unwrap();
                assert_eq!(id, 300);
                assert_eq!(
                    response.variables,
                    Some(BorrowedVariableAccess::VariableListName(name))
                );
                assert_eq!(
                    response.results.iter().collect::<Vec<_>>(),
                    [BorrowedAccessResult::Success(BorrowedData::Boolean(false))]
                );
            } else {
                assert_eq!(output, [0xa5; 1024]);
            }
            assert_eq!(service.control().last_now(), None);
            assert_eq!(lists.clear_association(1), 1);
            assert!(
                service
                    .handle_service_with_lists(request, &lists, &mut output)
                    .is_err()
            );
        });
    }
}
#[test]
fn named_selected_configuration_is_atomic_and_foreign_members_never_fall_back() {
    service_fixture(false, None, true, |service, calls| {
        let mut bytes = [[0; 512]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut lists =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        let name = ObjectName::AssociationSpecific(b"configure");
        let variables = [b"LogEna".as_slice(), b"IntgPd", b"LogEna"].map(|field| {
            BorrowedVariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$LG$events",
                },
                alternate_access: Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::Component(field),
                )),
            }
        });
        lists
            .define(
                BorrowedNamedVariableList {
                    name,
                    variables: BorrowedVariables::from_slice(&variables),
                },
                Some(1),
                true,
            )
            .unwrap();
        let values = [
            BorrowedData::Boolean(false),
            BorrowedData::Unsigned(9),
            BorrowedData::Boolean(true),
        ];
        let request = BorrowedServerRequest {
            invoke_id: 300,
            value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::VariableListName(name),
                values: BorrowedDataValues::from_slice(&values),
            }),
        };
        let mut output = [0xa5; 1024];
        assert!(
            service
                .handle_service_with_lists(request, &lists, &mut output[..1])
                .is_err()
        );
        assert_eq!(calls.get(), 0);
        service
            .handle_service_with_lists(request, &lists, &mut output)
            .unwrap();
        assert!(service.control().enabled());
        assert_eq!(service.control().integrity_period(), Some(9));
        let bad = ObjectName::AssociationSpecific(b"foreign");
        let members = [
            variables[0],
            BorrowedVariableSpecification {
                name: ObjectName::VmdSpecific(b"process"),
                alternate_access: None,
            },
        ];
        lists
            .define(
                BorrowedNamedVariableList {
                    name: bad,
                    variables: BorrowedVariables::from_slice(&members),
                },
                Some(1),
                true,
            )
            .unwrap();
        let calls_before = calls.get();
        output.fill(0xa5);
        let request = BorrowedServerRequest {
            invoke_id: 301,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::VariableListName(bad),
            }),
        };
        assert!(
            service
                .handle_service_with_lists(request, &lists, &mut output)
                .is_err()
        );
        assert_eq!(calls.get(), calls_before);
        assert_eq!(output, [0xa5; 1024]);
        assert!(service.control().enabled());
    });
}
