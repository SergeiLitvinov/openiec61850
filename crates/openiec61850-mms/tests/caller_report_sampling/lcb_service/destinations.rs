//! Real protected wire reconfiguration: original histories, producer selection and rollback.
use super::*;

fn catalog_fixture(
    denied: Option<usize>,
    lease: bool,
    test: impl FnOnce(&mut CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Policy<'_>>, &Cell<usize>),
) {
    fixture(true, |model| {
        let mut bytes = [[[0; 256]; 1]; 2];
        let mut slots = bytes
            .each_mut()
            .map(|row| row.each_mut().map(|b| CallerJournalRecordSlot::new(b)));
        let mut journals = slots
            .iter_mut()
            .zip([b"LLN0$log".as_slice(), b"other"])
            .map(|(slots, item_id)| {
                CallerJournalStore::attach(
                    ObjectName::DomainSpecific {
                        domain_id: b"LD",
                        item_id,
                    },
                    slots,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        for (index, journal) in journals.iter_mut().enumerate() {
            changes::with_write(model, [10, 20], |prepared| {
                prepared.commit_logged(
                    journal,
                    CallerMmsJournalRecord {
                        entry_id: if index == 0 { b"old" } else { b"new" },
                        time: &[0, 0, 0, 1, 0, 1],
                        ..changes::record()
                    },
                )
            })
            .unwrap();
        }
        let mut ds = String::from("LD/alternate");
        let catalog = [
            CallerMmsLcbDestination::new("LD/set", "LD/LLN0$log", &journals[0], 2, None).unwrap(),
            CallerMmsLcbDestination::new(&ds, "LD/other", &journals[1], 4, None).unwrap(),
        ];
        // The catalog owns its copy; neither construction input nor MMS buffers are retained.
        ds.clear();
        let mut selected = 0;
        let mut control = CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x48).unwrap());
        control.configure_period(1, Some(9)).unwrap();
        let calls = Cell::new(0);
        let mut policy = Policy {
            calls: &calls,
            deny: denied,
            configuration: lease,
            deny_leaf: None,
            selections: true,
        };
        let mut attributes = [A::Enabled; 8];
        let mut commands = [CallerMmsLogCommand::Enable(false); 8];
        let mut results = [WriteResult::Success; 8];
        {
            let mut service = CallerMmsLcbService::new(
                &mut control,
                &journals[0],
                binding(),
                CallerMmsLcbServiceContext {
                    association: CallerMmsReportAssociation {
                        id: 1,
                        generation: 1,
                    },
                    now: 2,
                },
                CallerMmsLcbServiceWorkspace {
                    attributes: &mut attributes,
                    commands: &mut commands,
                    results: &mut results,
                },
                &mut policy,
                ServerServiceLimits::default(),
            )
            .unwrap()
            .with_component_access()
            .with_destinations(&catalog, &mut selected)
            .unwrap();
            test(&mut service, &calls);
            assert_eq!(service.control().entries(), 0);
            assert_eq!(journals[0].len(), 1);
            assert_eq!(journals[1].len(), 1);
        }
        // Recreate a service after disconnect using the published index and original store.
        let current = catalog[selected].binding(binding()).unwrap();
        let service = CallerMmsLcbService::new(
            &mut control,
            &journals[selected],
            current,
            CallerMmsLcbServiceContext {
                association: CallerMmsReportAssociation {
                    id: 2,
                    generation: 2,
                },
                now: 3,
            },
            CallerMmsLcbServiceWorkspace {
                attributes: &mut attributes,
                commands: &mut commands,
                results: &mut results,
            },
            &mut policy,
            ServerServiceLimits::default(),
        )
        .unwrap()
        .with_destinations(&catalog, &mut selected)
        .unwrap();
        assert!(service.selected_destination().is_some());
    });
}

#[test]
fn lcb_catalog_wire_pair_changes_original_history_view_member_bound_and_producer_index() {
    catalog_fixture(None, true, |service, calls| {
        let mut storage = [[0; 64]; 4];
        let names = names(
            [A::Enabled, A::DataSet, A::LogReference, A::Enabled],
            &mut storage,
        );
        let mut output = [0xa5; 512];
        service
            .handle_service(
                write(
                    &names,
                    &[
                        BorrowedData::Boolean(false),
                        BorrowedData::VisibleString(b"LD/alternate"),
                        BorrowedData::VisibleString(b"LD/other"),
                        BorrowedData::Boolean(true),
                    ],
                ),
                &mut output,
            )
            .unwrap();
        assert_eq!(calls.get(), 6);
        assert_eq!(service.selected_destination(), Some(1));
        assert_eq!(service.control().members(), 4);
        assert!(service.control().enabled());
        assert_eq!(service.control().integrity_at(), Some(11));
        let mut storage = [[0; 64]; 3];
        let names = names_for_read(&mut storage);
        let used = service
            .handle_service(
                BorrowedServerRequest {
                    invoke_id: 12,
                    value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                        specification_with_result: false,
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(&names),
                        ),
                    }),
                },
                &mut output,
            )
            .unwrap();
        let (_, response) = decode_read_response_with_specification_borrowed(
            &output[..used],
            VariableAccessLimits::default(),
        )
        .unwrap();
        assert_eq!(
            response.results.iter().collect::<Vec<_>>(),
            vec![
                BorrowedAccessResult::Success(BorrowedData::VisibleString(b"LD/alternate")),
                BorrowedAccessResult::Success(BorrowedData::VisibleString(b"LD/other")),
                BorrowedAccessResult::Success(BorrowedData::OctetString(b"new")),
            ]
        );
        let before = calls.get();
        let mut storage = [[0; 64]; 1];
        let names = super::names([A::DataSet], &mut storage);
        assert!(
            service
                .handle_service(
                    write(&names, &[BorrowedData::VisibleString(b"LD/alternate")]),
                    &mut output
                )
                .is_err()
        );
        assert_eq!(calls.get(), before);
        assert_eq!(service.selected_destination(), Some(1));
    });
}

#[test]
fn lcb_catalog_retained_component_list_uses_original_membership_and_selection_gates() {
    catalog_fixture(None, true, |service, calls| {
        let mut bytes = [[0; 512]; 1];
        let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut lists =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        let list_name = ObjectName::AssociationSpecific(b"rebind");
        let variables =
            [b"DatSet".as_slice(), b"LogRef"].map(|field| BorrowedVariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$LG$events",
                },
                alternate_access: Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::Component(field),
                )),
            });
        lists
            .define(
                BorrowedNamedVariableList {
                    name: list_name,
                    variables: BorrowedVariables::from_slice(&variables),
                },
                Some(1),
                true,
            )
            .unwrap();
        let values = [
            BorrowedData::VisibleString(b"LD/alternate"),
            BorrowedData::VisibleString(b"LD/other"),
        ];
        let request = BorrowedServerRequest {
            invoke_id: 20,
            value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::VariableListName(list_name),
                values: BorrowedDataValues::from_slice(&values),
            }),
        };
        let mut output = [0xa5; 128];
        service
            .handle_service_with_lists(request, &lists, &mut output)
            .unwrap();
        assert_eq!(calls.get(), 7);
        assert_eq!(service.selected_destination(), Some(1));
        assert_eq!(service.control().members(), 4);
        assert!(!service.control().enabled());
        assert_eq!(lists.clear_association(1), 1);
        let before = calls.get();
        assert!(
            service
                .handle_service_with_lists(request, &lists, &mut output)
                .is_err()
        );
        assert_eq!(calls.get(), before);
        assert_eq!(service.selected_destination(), Some(1));
    });
}

#[test]
fn lcb_catalog_unknown_pair_and_engineering_bypass_are_refused_before_policy() {
    catalog_fixture(None, true, |service, calls| {
        let mut storage = [[0; 64]; 1];
        let names = names([A::DataSet], &mut storage);
        let mut output = [0xa5; 128];
        assert!(
            service
                .handle_service(
                    write(&names, &[BorrowedData::VisibleString(b"LD/unknown")]),
                    &mut output
                )
                .is_err()
        );
        assert!(
            service
                .configure_metadata(Some(CallerMmsLcbMetadata {
                    maximum_entry_id: 8,
                    includes_date: true
                }))
                .is_err()
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(output, [0xa5; 128]);
        assert_eq!(service.selected_destination(), Some(0));
        assert_eq!(service.control().last_now(), Some(1));
    });
}
fn names_for_read(bytes: &mut [[u8; 64]; 3]) -> [ObjectName<'_>; 3] {
    names([A::DataSet, A::LogReference, A::OldEntry], bytes)
}

#[test]
fn lcb_catalog_late_policy_lease_and_short_reply_preserve_all_original_owners() {
    for (denied, lease, short) in [
        (Some(1), true, false),
        (None, false, false),
        (None, true, true),
    ] {
        catalog_fixture(denied, lease, |service, calls| {
            let mut storage = [[0; 64]; 2];
            let names = names([A::DataSet, A::LogReference], &mut storage);
            let values = [
                BorrowedData::VisibleString(b"LD/alternate"),
                BorrowedData::VisibleString(b"LD/other"),
            ];
            let mut output = [0xa5; 128];
            let length = if short { 1 } else { output.len() };
            assert!(
                service
                    .handle_service(write(&names, &values), &mut output[..length])
                    .is_err()
            );
            assert_eq!(output, [0xa5; 128]);
            assert_eq!(service.selected_destination(), Some(0));
            assert_eq!(service.control().members(), 2);
            assert_eq!(service.control().last_now(), Some(1));
            if short {
                assert_eq!(calls.get(), 0);
            }
        });
    }
}

#[test]
fn lcb_catalog_refuses_unresolved_enable_late_scalar_and_regressing_clock_atomically() {
    for case in 0..4 {
        catalog_fixture(None, true, |service, calls| {
            if case == 3 {
                service.set_context(CallerMmsLcbServiceContext {
                    association: CallerMmsReportAssociation {
                        id: 1,
                        generation: 1,
                    },
                    now: 0,
                });
            }
            let mut storage = [[0; 64]; 3];
            let names = names(
                [
                    A::DataSet,
                    if case == 0 {
                        A::Enabled
                    } else {
                        A::LogReference
                    },
                    A::Period,
                ],
                &mut storage,
            );
            let values = [
                BorrowedData::VisibleString(if case == 2 { b"bad\0" } else { b"LD/alternate" }),
                if case == 0 {
                    BorrowedData::Boolean(true)
                } else {
                    BorrowedData::VisibleString(b"LD/other")
                },
                BorrowedData::VisibleString(b"bad-period"),
            ];
            let mut output = [0xa5; 128];
            assert!(
                service
                    .handle_service(write(&names, &values), &mut output)
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            assert_eq!(output, [0xa5; 128]);
            assert_eq!(service.selected_destination(), Some(0));
            assert_eq!(service.control().members(), 2);
        });
    }
}
