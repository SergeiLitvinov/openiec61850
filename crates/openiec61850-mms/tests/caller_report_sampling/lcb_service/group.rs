//! Two original controls/journals with one whole-LG Read and atomic cross-control configuration.
use super::*;
#[test]
fn multi_lcb_group_read_and_named_configuration_keep_late_denial_atomic() {
    for deny_second in [false, true] {
        let mut journal_bytes = [[[0; 128]; 1]; 2];
        let mut journal_slots = journal_bytes
            .each_mut()
            .map(|row| row.each_mut().map(|b| CallerJournalRecordSlot::new(b)));
        let journal_names = [b"first".as_slice(), b"second"];
        let journals: Vec<_> = journal_slots
            .iter_mut()
            .zip(journal_names)
            .map(|(slots, item)| {
                CallerJournalStore::attach(
                    ObjectName::DomainSpecific {
                        domain_id: b"LD",
                        item_id: item,
                    },
                    slots,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap()
            })
            .collect();
        let mut controls = core::array::from_fn::<_, 2, _>(|_| {
            CallerMmsLogControl::new(2, TriggerOptions::default())
        });
        let calls = [Cell::new(0), Cell::new(0)];
        let mut policies = [false, deny_second]
            .into_iter()
            .zip(&calls)
            .map(|(deny, calls)| Policy {
                calls,
                deny: deny.then_some(1),
                configuration: true,
                deny_leaf: None,
                selections: true,
            })
            .collect::<Vec<_>>();
        let mut attributes = [[A::Enabled; 0]; 2];
        let mut commands = [[CallerMmsLogCommand::Enable(false); 0]; 2];
        let mut results = [[WriteResult::Success; 0]; 2];
        let mut roots = [[CallerMmsLcbReadTarget::Control; 0]; 2];
        let mut endpoints: Vec<_> = controls
            .iter_mut()
            .zip(&journals)
            .zip(policies.iter_mut())
            .zip(attributes.iter_mut())
            .zip(commands.iter_mut())
            .zip(results.iter_mut())
            .zip(roots.iter_mut())
            .enumerate()
            .map(
                |(
                    index,
                    ((((((control, journal), policy), attributes), commands), results), roots),
                )| {
                    CallerMmsLcbService::new(
                        control,
                        journal,
                        CallerMmsLcbBinding {
                            name: if index == 0 { "first" } else { "second" },
                            log_reference: if index == 0 { "LD/first" } else { "LD/second" },
                            ..binding()
                        },
                        CallerMmsLcbServiceContext {
                            association: CallerMmsReportAssociation {
                                id: 1,
                                generation: 2,
                            },
                            now: 1,
                        },
                        CallerMmsLcbServiceWorkspace {
                            attributes,
                            commands,
                            results,
                        },
                        policy,
                        ServerServiceLimits::default(),
                    )
                    .unwrap()
                    .with_read_targets(roots)
                    .with_component_access()
                    .with_metadata(CallerMmsLcbMetadata {
                        maximum_entry_id: if index == 0 { 8 } else { 16 },
                        includes_date: index != 0,
                    })
                    .unwrap()
                },
            )
            .collect();
        let mut targets = [CallerMmsLcbGroupTarget {
            endpoint: 0,
            target: CallerMmsLcbReadTarget::Group,
        }; 4];
        let mut read_bytes = [[0; 1024]; 4];
        let mut values = read_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut candidates = core::array::from_fn::<_, 2, _>(|_| {
            CallerMmsLogControl::new(0, TriggerOptions::default())
        });
        let mut results = [WriteResult::Success; 4];
        let mut group = CallerMmsLcbGroupService {
            endpoints: &mut endpoints,
            workspace: CallerMmsLcbGroupWorkspace {
                targets: &mut targets,
                values: &mut values,
                candidates: &mut candidates,
                results: &mut results,
            },
        };
        let names = [b"LLN0$LG$first$LogEna".as_slice(), b"LLN0$LG$second$IntgPd"].map(|item_id| {
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id,
            }
        });
        let proposed = [BorrowedData::Boolean(true), BorrowedData::Unsigned(13)];
        let mut output = [0xa5; 2048];
        assert!(
            group
                .handle_service(write(&names, &proposed), &mut output[..1])
                .is_err()
        );
        assert_eq!(calls[0].get(), 0);
        assert_eq!(calls[1].get(), 0);
        assert!(
            group
                .handle_service(
                    write(
                        &names,
                        &[
                            BorrowedData::Boolean(true),
                            BorrowedData::Unsigned(u64::MAX)
                        ]
                    ),
                    &mut output
                )
                .is_err()
        );
        assert_eq!(calls[0].get(), 0);
        assert_eq!(calls[1].get(), 0);
        assert!(!group.endpoints[0].control().enabled());
        assert_eq!(output, [0xa5; 2048]);

        let mut storage = [0; 512];
        let mut slots = [CallerNamedListSlot::new(&mut storage)];
        let mut lists =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        let list = ObjectName::AssociationSpecific(b"controls");
        lists
            .define(
                BorrowedNamedVariableList {
                    name: list,
                    variables: BorrowedVariables::from_names(&names),
                },
                Some(1),
                true,
            )
            .unwrap();
        let request = BorrowedServerRequest {
            invoke_id: 301,
            value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::VariableListName(list),
                values: BorrowedDataValues::from_slice(&proposed),
            }),
        };
        assert_eq!(
            group
                .handle_service_with_lists(request, &lists, &mut output)
                .is_ok(),
            !deny_second
        );
        assert_eq!(group.endpoints[0].control().enabled(), !deny_second);
        assert_eq!(
            group.endpoints[0].control().last_now(),
            (!deny_second).then_some(1)
        );
        assert_eq!(
            group.endpoints[1].control().integrity_period(),
            (!deny_second).then_some(13)
        );
        if deny_second {
            assert_eq!(output, [0xa5; 2048]);
        }
        let roots = [ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$LG",
        }];
        let request = BorrowedServerRequest {
            invoke_id: 302,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: true,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &roots,
                )),
            }),
        };
        let used = group.handle_service(request, &mut output).unwrap();
        let (_, response) = decode_read_response_with_specification_borrowed(
            &output[..used],
            VariableAccessLimits::default(),
        )
        .unwrap();
        let BorrowedAccessResult::Success(BorrowedData::Structure(controls)) =
            response.results.iter().next().unwrap()
        else {
            panic!("LG structure")
        };
        assert_eq!(controls.len(), 2);
        let schema_request = BorrowedServerRequest {
            invoke_id: 304,
            value: BorrowedMmsRequest::GetVariableAccessAttributes {
                name: roots[0],
                limits: TypeLimits::default(),
            },
        };
        let mut schema_output = [0xa5; 2048];
        let before = calls.iter().map(Cell::get).collect::<Vec<_>>();
        assert!(
            group
                .handle_service(schema_request, &mut schema_output[..1])
                .is_err()
        );
        assert_eq!(calls.iter().map(Cell::get).collect::<Vec<_>>(), before);
        let used = group
            .handle_service(schema_request, &mut schema_output)
            .unwrap();
        let (_, schema) =
            decode_response_borrowed(&schema_output[..used], TypeLimits::default()).unwrap();
        assert!(
            schema
                .description
                .accepts_value(BorrowedData::Structure(controls))
        );

        let before = calls.iter().map(Cell::get).collect::<Vec<_>>();
        schema_output.fill(0xa5);
        for limits in [
            TypeLimits {
                max_nodes: 10,
                ..Default::default()
            },
            TypeLimits {
                max_pdu_size: used - 1,
                ..Default::default()
            },
        ] {
            let limited = BorrowedServerRequest {
                invoke_id: 304,
                value: BorrowedMmsRequest::GetVariableAccessAttributes {
                    name: roots[0],
                    limits,
                },
            };
            assert!(group.handle_service(limited, &mut schema_output).is_err());
            assert_eq!(schema_output, [0xa5; 2048]);
            assert_eq!(calls.iter().map(Cell::get).collect::<Vec<_>>(), before);
        }
        for control in controls.iter() {
            let BorrowedData::Structure(fields) = control else {
                panic!("LCB structure")
            };
            assert_eq!(fields.len(), 9);
        }
        // One member denied in the second control refuses the complete explicit batch too.
        let request = BorrowedServerRequest {
            invoke_id: 303,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
            }),
        };
        output.fill(0xa5);
        assert_eq!(
            group.handle_service(request, &mut output).is_ok(),
            !deny_second
        );
        if deny_second {
            assert_eq!(output, [0xa5; 2048]);
        }
    }
}
