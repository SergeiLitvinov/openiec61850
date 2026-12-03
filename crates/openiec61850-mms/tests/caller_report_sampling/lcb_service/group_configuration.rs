//! Two original controls exchange journal views/profile/member bounds in one protected batch.
use super::*;

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    Explicit,
    NamedSelection,
    Denied,
    Lease,
    Unknown,
    ShortReply,
    ShortScratch,
    Single,
}

#[test]
fn grouped_catalog_rebind_preserves_every_owner_on_late_refusal_and_switches_both_on_success() {
    for scenario in [
        Scenario::Explicit,
        Scenario::NamedSelection,
        Scenario::Denied,
        Scenario::Lease,
        Scenario::Unknown,
        Scenario::ShortReply,
        Scenario::ShortScratch,
        Scenario::Single,
    ] {
        fixture(true, |model| exercise(model, scenario));
    }
}

fn exercise(model: &mut CallerMmsModel<'_, '_, '_, '_>, scenario: Scenario) {
    let mut bytes = [[[0; 256]; 1]; 2];
    let mut slots = bytes
        .each_mut()
        .map(|row| row.each_mut().map(|b| CallerJournalRecordSlot::new(b)));
    let mut journals = slots
        .iter_mut()
        .zip([b"first".as_slice(), b"second"])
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
                    entry_id: if index == 0 { b"one" } else { b"two" },
                    time: if index == 0 {
                        &[0, 0, 0, 1]
                    } else {
                        &[0, 0, 0, 2, 0, 1]
                    },
                    ..changes::record()
                },
            )
        })
        .unwrap();
    }
    let profiles = [
        CallerMmsLcbMetadata {
            maximum_entry_id: 8,
            includes_date: false,
        },
        CallerMmsLcbMetadata {
            maximum_entry_id: 16,
            includes_date: true,
        },
    ];
    let catalogs = [
        [
            CallerMmsLcbDestination::new("LD/set", "LD/first", &journals[0], 2, Some(profiles[0]))
                .unwrap(),
            CallerMmsLcbDestination::new(
                "LD/alternate",
                "LD/second",
                &journals[1],
                4,
                Some(profiles[1]),
            )
            .unwrap(),
        ],
        [
            CallerMmsLcbDestination::new("LD/set", "LD/second", &journals[1], 2, Some(profiles[1]))
                .unwrap(),
            CallerMmsLcbDestination::new(
                "LD/alternate",
                "LD/first",
                &journals[0],
                3,
                Some(profiles[0]),
            )
            .unwrap(),
        ],
    ];
    let mut selected = [0; 2];
    let mut controls = core::array::from_fn::<_, 2, _>(|_| {
        let mut control = CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x48).unwrap());
        control.configure_period(1, Some(9)).unwrap();
        control.configure(1, true, control.triggers()).unwrap();
        control
    });
    let calls = [Cell::new(0), Cell::new(0)];
    let mut policies = calls
        .iter()
        .enumerate()
        .map(|(index, calls)| Policy {
            calls,
            deny: if index == 1 && scenario == Scenario::Single {
                Some(usize::MAX)
            } else {
                (index == 1 && scenario == Scenario::Denied).then_some(7)
            },
            configuration: index != 1 || scenario != Scenario::Lease,
            deny_leaf: None,
            selections: true,
        })
        .collect::<Vec<_>>();
    let mut attributes = [[A::Enabled; 0]; 2];
    let mut commands = [[CallerMmsLogCommand::Enable(false); 0]; 2];
    let mut results = [[WriteResult::Success; 0]; 2];
    let mut endpoints = controls
        .iter_mut()
        .zip(&journals)
        .zip(policies.iter_mut())
        .zip(attributes.iter_mut())
        .zip(commands.iter_mut())
        .zip(results.iter_mut())
        .zip(&catalogs)
        .zip(selected.iter_mut())
        .enumerate()
        .map(
            |(
                index,
                (
                    ((((((control, journal), policy), attributes), commands), results), catalog),
                    selected,
                ),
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
                            generation: 1,
                        },
                        now: 2,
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
                .with_component_access()
                .with_metadata(profiles[index])
                .unwrap()
                .with_destinations(catalog, selected)
                .unwrap()
            },
        )
        .collect::<Vec<_>>();
    let mut targets = [CallerMmsLcbGroupTarget {
        endpoint: 0,
        target: CallerMmsLcbReadTarget::Group,
    }; 8];
    let mut read_bytes = [[0; 2048]; 2];
    let mut values = read_bytes
        .iter_mut()
        .enumerate()
        .map(|(index, bytes)| {
            let length =
                if index == 1 && matches!(scenario, Scenario::ShortScratch | Scenario::Single) {
                    0
                } else {
                    bytes.len()
                };
            CallerMmsWriteBuffer::new(&mut bytes[..length])
        })
        .collect::<Vec<_>>();
    let mut candidates =
        core::array::from_fn::<_, 2, _>(|_| CallerMmsLogControl::new(0, TriggerOptions::default()));
    let mut results = [WriteResult::Success; 8];
    let mut group = CallerMmsLcbGroupService {
        endpoints: &mut endpoints,
        workspace: CallerMmsLcbGroupWorkspace {
            targets: &mut targets,
            values: &mut values,
            candidates: &mut candidates,
            results: &mut results,
        },
    };
    let names = [
        b"LLN0$LG$first$LogEna".as_slice(),
        b"LLN0$LG$second$LogEna",
        b"LLN0$LG$first$DatSet",
        b"LLN0$LG$second$DatSet",
        b"LLN0$LG$first$LogRef",
        b"LLN0$LG$second$LogRef",
        b"LLN0$LG$first$LogEna",
        b"LLN0$LG$second$LogEna",
    ]
    .map(|item_id| ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id,
    });
    let proposed = [
        BorrowedData::Boolean(false),
        BorrowedData::Boolean(false),
        BorrowedData::VisibleString(b"LD/alternate"),
        BorrowedData::VisibleString(b"LD/alternate"),
        BorrowedData::VisibleString(b"LD/second"),
        BorrowedData::VisibleString(if scenario == Scenario::Unknown {
            b"LD/missing"
        } else {
            b"LD/first"
        }),
        BorrowedData::Boolean(true),
        BorrowedData::Boolean(true),
    ];
    let mut output = [0xa5; 2048];
    let length = if scenario == Scenario::ShortReply {
        1
    } else {
        output.len()
    };
    let result = if scenario == Scenario::Single {
        let selected_names = [names[0], names[2], names[4], names[6]];
        let selected_values = [proposed[0], proposed[2], proposed[4], proposed[6]];
        group.handle_service(
            write(&selected_names, &selected_values),
            &mut output[..length],
        )
    } else if scenario == Scenario::NamedSelection {
        write_named(&mut group, &proposed, &mut output[..length])
    } else {
        group.handle_service(write(&names, &proposed), &mut output[..length])
    };
    let success = matches!(
        scenario,
        Scenario::Explicit | Scenario::NamedSelection | Scenario::Single
    );
    assert_eq!(result.is_ok(), success);
    let mut definitions = [[0; 512]; 2];
    let mut slots = definitions
        .each_mut()
        .map(|bytes| CallerNamedListSlot::new(bytes));
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    registry.enable_bindings(1).unwrap();
    let [base, alternate] =
        [b"set".as_slice(), b"alternate"].map(|item_id| ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id,
        });
    for (name, count) in [(base, 2), (alternate, 4)] {
        registry
            .define(
                BorrowedNamedVariableList {
                    name,
                    variables: BorrowedVariables::from_names(&names[..count]),
                },
                None,
                false,
            )
            .unwrap();
    }
    let [base_id, alternate_id] = [base, alternate].map(|name| registry.identity(name, 1).unwrap());
    let context = CallerMmsLcbServiceContext {
        association: CallerMmsReportAssociation {
            id: 1,
            generation: 1,
        },
        now: 2,
    };
    let mut sources = [None; 2];
    if success {
        assert!(
            group
                .bind_event_sources_into(context, &registry, &[base_id; 2], &mut sources)
                .is_err()
        );
        assert!(sources.iter().all(Option::is_none));
    }
    let ids = if scenario == Scenario::Single {
        [alternate_id, base_id]
    } else if success {
        [alternate_id; 2]
    } else {
        [base_id; 2]
    };
    let bound = group.bind_event_sources_into(context, &registry, &ids, &mut sources);
    if success && scenario != Scenario::Single {
        // The two selected entries require different member counts for the same DatSet name.
        assert!(matches!(bound, Err(CallerMmsLcbServiceError::Binding)));
        assert!(sources.iter().all(Option::is_none));
    } else {
        bound.unwrap();
        assert_eq!(
            sources.map(|source| source.unwrap().list().definition.name),
            if success {
                [alternate, base]
            } else {
                [base; 2]
            }
        );
    }
    for (index, endpoint) in group.endpoints.iter().enumerate() {
        let changed = success && !(index == 1 && scenario == Scenario::Single);
        assert_eq!(endpoint.selected_destination(), Some(usize::from(changed)));
        assert_eq!(
            endpoint.control().members(),
            if changed {
                if index == 0 { 4 } else { 3 }
            } else {
                2
            }
        );
        assert!(endpoint.control().enabled());
        assert_eq!(
            endpoint.control().integrity_at(),
            Some(if changed { 11 } else { 10 })
        );
        assert_eq!(endpoint.control().entries(), 0);
    }
    assert_eq!(journals[0].len(), 1);
    assert_eq!(journals[1].len(), 1);
    if !success {
        assert_eq!(output, [0xa5; 2048]);
        if matches!(
            scenario,
            Scenario::Unknown | Scenario::ShortReply | Scenario::ShortScratch
        ) {
            assert_eq!([calls[0].get(), calls[1].get()], [0, 0]);
        }
    } else if scenario == Scenario::Single {
        assert_eq!(calls[1].get(), 0);
    } else {
        verify_history_and_schema(&mut group, &mut output);
    }
}

fn write_named(
    group: &mut CallerMmsLcbGroupService<
        '_,
        '_,
        '_,
        CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Policy<'_>>,
    >,
    values: &[BorrowedData<'_>],
    output: &mut [u8],
) -> Result<usize, CallerMmsLcbServiceError> {
    let mut bytes = [0; 1024];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut lists =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let name = ObjectName::AssociationSpecific(b"both");
    let variables = [
        b"LogEna".as_slice(),
        b"LogEna",
        b"DatSet",
        b"DatSet",
        b"LogRef",
        b"LogRef",
        b"LogEna",
        b"LogEna",
    ]
    .into_iter()
    .enumerate()
    .map(|(index, field)| BorrowedVariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: if index % 2 == 0 {
                b"LLN0$LG$first"
            } else {
                b"LLN0$LG$second"
            },
        },
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Component(field),
        )),
    })
    .collect::<Vec<_>>();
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
    group.handle_service_with_lists(
        BorrowedServerRequest {
            invoke_id: 23,
            value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::VariableListName(name),
                values: BorrowedDataValues::from_slice(values),
            }),
        },
        &lists,
        output,
    )
}

fn verify_history_and_schema(
    group: &mut CallerMmsLcbGroupService<
        '_,
        '_,
        '_,
        CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Policy<'_>>,
    >,
    output: &mut [u8],
) {
    let names = [
        b"LLN0$LG$first$OldEntr".as_slice(),
        b"LLN0$LG$second$OldEntr",
    ]
    .map(|item_id| ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id,
    });
    let used = group
        .handle_service(
            BorrowedServerRequest {
                invoke_id: 24,
                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                    specification_with_result: false,
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&names),
                    ),
                }),
            },
            output,
        )
        .unwrap();
    let (_, read) = decode_read_response_with_specification_borrowed(
        &output[..used],
        VariableAccessLimits::default(),
    )
    .unwrap();
    assert_eq!(
        read.results.iter().collect::<Vec<_>>(),
        [
            BorrowedAccessResult::Success(BorrowedData::OctetString(b"two")),
            BorrowedAccessResult::Success(BorrowedData::OctetString(b"one"))
        ]
    );
    for (index, item_id) in [
        b"LLN0$LG$first$OldEntrTm".as_slice(),
        b"LLN0$LG$second$OldEntrTm",
    ]
    .into_iter()
    .enumerate()
    {
        let used = group
            .handle_service(
                BorrowedServerRequest {
                    invoke_id: 25,
                    value: BorrowedMmsRequest::GetVariableAccessAttributes {
                        name: ObjectName::DomainSpecific {
                            domain_id: b"LD",
                            item_id,
                        },
                        limits: TypeLimits::default(),
                    },
                },
                output,
            )
            .unwrap();
        let (_, attributes) =
            decode_response_borrowed(&output[..used], TypeLimits::default()).unwrap();
        assert_eq!(
            attributes.description.node(),
            BorrowedTypeDescription::BinaryTime(index == 0)
        );
    }
}
