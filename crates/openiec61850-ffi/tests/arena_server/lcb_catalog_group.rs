//! Independent catalog producers, optional RCB and real atomic process publication after rebind.
use super::super::super::model_api::journal_api;
use super::*;
use openiec61850_mms::variable_access::type_description::*;
#[test]
fn native_catalog_group_log_only_rebinds_both_original_producers_atomically() {
    exercise(false, false);
}
#[test]
fn native_catalog_group_with_rcb_uses_retained_component_configuration_and_atomic_history() {
    exercise(true, false);
}

#[test]
fn native_catalog_group_shared_journal_has_one_owner_and_atomic_record_admission() {
    exercise(false, true);
}
#[test]
fn native_catalog_group_shared_journal_and_rcb_use_the_same_original_transaction() {
    exercise(true, true);
}
fn exercise(with_report: bool, shared: bool) {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut model_bytes, ml) = model_api::model_with_batch(16);
    let model = model_bytes.as_mut_ptr().cast();
    let mut lg = [lcb_api::workspace_lg(), lcb_api::workspace_lg()];
    let mut logs = [group_api::log_workspace(), group_api::log_workspace()];
    let mut events = [workspace(), workspace(), workspace()];
    let mut journals = [
        journal_api::named_domain_journal(b"old0"),
        journal_api::named_domain_journal(b"new0"),
        journal_api::named_domain_journal(b"old1"),
        journal_api::named_domain_journal(b"new1"),
    ];
    let mut mapping = bindings();
    mapping[0].declaration = 0;
    mapping[1].member.index = 2;
    mapping[1].member.source = 0;
    let mut plans = core::array::from_fn::<_, 2, _>(|i| {
        core::array::from_fn::<_, 2, _>(|choice| OpenIec61850ArenaLcbDestinationInput {
            journal: journal_api::binding(
                journals[2 * i + choice].0.as_mut_ptr().cast(),
                journals[2 * i + choice].1,
            ),
            events: OpenIec61850ArenaEventStaging {
                arena: events[i].0.as_mut_ptr().cast(),
                length: events[i].1,
                bindings: unsafe { mapping.as_ptr().add(choice) },
                count: 1,
            },
        })
    });
    if shared {
        plans[1][1].journal = plans[0][1].journal;
    }
    let profiles = [
        OpenIec61850ArenaLcbMetadataConfig {
            maximum_entry_id: 8,
            includes_date: 0,
            permissions: 3,
        },
        OpenIec61850ArenaLcbMetadataConfig {
            maximum_entry_id: 16,
            includes_date: 1,
            permissions: 3,
        },
    ];
    let configs = core::array::from_fn::<_, 2, _>(|i| {
        [
            OpenIec61850ArenaLcbDestinationConfig {
                data_set: span(b"LD/set"),
                log_reference: span(if i == 0 { b"LD/old0" } else { b"LD/old1" }),
                members: 2,
                metadata: profiles[if shared { 0 } else { i }],
            },
            OpenIec61850ArenaLcbDestinationConfig {
                data_set: span(b"LD/alternate"),
                log_reference: span(if shared || i == 0 {
                    b"LD/new0"
                } else {
                    b"LD/new1"
                }),
                members: 3 + i,
                metadata: profiles[if shared { 1 } else { 1 - i }],
            },
        ]
    });
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_layout(2, &raw mut layout) }),
        0
    );
    let mut catalog_memory = [
        vec![0u128; layout.bytes.div_ceil(16)],
        vec![0u128; layout.bytes.div_ceil(16)],
    ];
    let catalogs = core::array::from_fn::<_, 2, _>(|i| {
        let arena = catalog_memory[i].as_mut_ptr().cast();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_catalog_init(arena, layout.bytes, configs[i].as_ptr(), 2, 0)
            }),
            0
        );
        OpenIec61850ArenaLcbCatalog {
            arena,
            length: layout.bytes,
            inputs: plans[i].as_ptr(),
            count: 2,
        }
    });
    // All constructor descriptors are copied. Dispatch identity is independent of those spans.
    let inputs = core::array::from_fn::<_, 2, _>(|i| {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_service_metadata(
                    lg[i].0.as_mut_ptr().cast(),
                    lg[i].1,
                    profiles[if shared { 0 } else { i }],
                )
            }),
            0
        );
        OpenIec61850ArenaLcbJournal {
            endpoint: OpenIec61850ArenaLcbEndpoint {
                arena: lg[i].0.as_mut_ptr().cast(),
                length: lg[i].1,
                log: OpenIec61850ArenaLogBinding {
                    arena: logs[i].0.as_mut_ptr().cast(),
                    length: logs[i].1,
                    events: plans[i][0].events,
                },
                domain: span(b"LD"),
                logical_node: span(b"LLN0"),
                name: span(if i == 0 { b"first" } else { b"second" }),
                data_set: span(&[]),
                log_reference: span(&[]),
                policy: OpenIec61850ArenaServerRcbPolicy {
                    association: OpenIec61850ArenaServerRcbAssociation {
                        id: 11,
                        generation: 1,
                    },
                    permissions: 7,
                    has_error: 1,
                    error_class: 7,
                    error_value: 3,
                },
            },
            journal: plans[i][0].journal,
        }
    });
    let mut rc = rcb_config();
    rc.buffer_time_ms = 5;
    let (mut rcb_bytes, rl) = rcb(rc);
    let rcb = rcb_bytes.as_mut_ptr().cast();
    let report_mapping = bindings();
    let streams = [OpenIec61850ArenaEventStream {
        arena: rcb,
        length: rl,
        events: OpenIec61850ArenaEventStaging {
            arena: events[2].0.as_mut_ptr().cast(),
            length: events[2].1,
            bindings: report_mapping.as_ptr(),
            count: 1,
        },
    }];
    if with_report {
        let command = OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(rcb, rl, OWNER, 0, &raw const command, 1)
            }),
            0
        );
    }
    let config = OpenIec61850ArenaLcbGroupConfig {
        maximum_controls: 2,
        maximum_streams: 1,
        maximum_batch: 16,
        maximum_model_rows: 4,
        maximum_value_bytes: 1024,
    };
    let mut required = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_group_layout(config, 4, &raw mut required)
        }),
        0
    );
    let mut group_memory = vec![0u128; required.bytes.div_ceil(16)];
    let group_arena = group_memory.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_group_init(group_arena, required.bytes - 1, config, 4)
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_group_init(group_arena, required.bytes, config, 4)
        }),
        0
    );
    let group = OpenIec61850ArenaLcbGroup {
        arena: group_arena,
        length: required.bytes,
        endpoints: inputs.as_ptr(),
        count: 2,
        streams: streams.as_ptr(),
        stream_count: usize::from(with_report),
    };
    let e = Endpoints {
        lcb_catalogs: Some((catalogs.as_ptr(), 2)),
        lcb_catalog: None,
        lcb_group: Some(group),
        lcb: None,
        association: 11,
        journal: None,
        group: None,
        log: None,
        server,
        server_length: sl,
        model,
        model_length: ml,
        rcb,
        rcb_length: rl,
        events: plans[0][0].events,
    };
    let policy = OpenIec61850ArenaModelPolicy {
        association: 11,
        ..Default::default()
    };
    let duplicate = [catalogs[0], catalogs[0]];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_lcb_catalog_group_model(
                server,
                sl,
                1,
                model,
                ml,
                policy,
                group,
                duplicate.as_ptr(),
                2,
            )
        }),
        1
    );
    let mut malformed = plans;
    malformed[1][1].events.bindings = model.cast();
    let mut bad = catalogs;
    bad[1].inputs = malformed[1].as_ptr();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_lcb_catalog_group_model(
                server,
                sl,
                1,
                model,
                ml,
                policy,
                group,
                bad.as_ptr(),
                2,
            )
        }),
        1
    );
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    if shared {
        let (mut shadow, shadow_len) = journal_api::named_domain_journal(b"new0");
        let mut distinct = plans;
        distinct[1][1].journal = journal_api::binding(shadow.as_mut_ptr().cast(), shadow_len);
        let mut ambiguous = catalogs;
        ambiguous[1].inputs = distinct[1].as_ptr();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_lcb_catalog_group_model(
                    server,
                    sl,
                    0,
                    model,
                    ml,
                    OpenIec61850ArenaModelPolicy {
                        association: 11,
                        ..Default::default()
                    },
                    group,
                    ambiguous.as_ptr(),
                    2,
                )
            }),
            1
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_deinit(shadow.as_mut_ptr().cast(), shadow_len)
            }),
            0
        );
        let mut altered = plans;
        altered[1][1].journal.read.allow_read = 0;
        let mut bad = catalogs;
        bad[1].inputs = altered[1].as_ptr();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_lcb_catalog_group_model(
                    server,
                    sl,
                    1,
                    model,
                    ml,
                    policy,
                    group,
                    bad.as_ptr(),
                    2,
                )
            }),
            1
        );
        altered = plans;
        altered[1][1].events = plans[0][1].events;
        bad[1].inputs = altered[1].as_ptr();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_lcb_catalog_group_model(
                    server,
                    sl,
                    1,
                    model,
                    ml,
                    policy,
                    group,
                    bad.as_ptr(),
                    2,
                )
            }),
            1
        );
        let mut incompatible = configs[1];
        incompatible[1].metadata = profiles[0];
        let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
        let arena = bytes.as_mut_ptr().cast();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_catalog_init(
                    arena,
                    layout.bytes,
                    incompatible.as_ptr(),
                    2,
                    0,
                )
            }),
            0
        );
        let bad = [
            catalogs[0],
            OpenIec61850ArenaLcbCatalog {
                arena,
                length: layout.bytes,
                inputs: plans[1].as_ptr(),
                count: 2,
            },
        ];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_lcb_catalog_group_model(
                    server,
                    sl,
                    1,
                    model,
                    ml,
                    policy,
                    group,
                    bad.as_ptr(),
                    2,
                )
            }),
            1
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_deinit(arena, layout.bytes) }),
            0
        );
    }
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let rebind = configuration(&e, &mut driver, &mut peer, with_report, shared);
    let mut denied_inputs = inputs;
    denied_inputs[1].endpoint.policy.permissions = 3;
    let denied = Endpoints {
        lcb_group: Some(OpenIec61850ArenaLcbGroup {
            endpoints: denied_inputs.as_ptr(),
            ..group
        }),
        ..e
    };
    assert_eq!(
        decode_confirmed_error(&exchange(&denied, &mut driver, &mut peer, &rebind, 2, true))
            .unwrap()
            .invoke_id,
        201
    );
    for catalog in catalogs {
        assert_eq!(lcb_catalog_api::selected(catalog.arena, catalog.length), 0);
    }
    for input in inputs {
        assert_eq!(
            group_api::log_state(input.endpoint.log.arena, input.endpoint.log.length).members,
            2
        );
    }
    decode_write_response(&exchange(&e, &mut driver, &mut peer, &rebind, 2, true)).unwrap();
    for (i, catalog) in catalogs.into_iter().enumerate() {
        assert_eq!(lcb_catalog_api::selected(catalog.arena, catalog.length), 1);
        assert_eq!(
            group_api::log_state(inputs[i].endpoint.log.arena, inputs[i].endpoint.log.length)
                .members,
            3 + i
        );
    }
    let tags = [span(b"actual")];
    let record = |date, id, key| OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: key,
        entry_id: span(id),
        time: span(if date {
            &[0, 0, 0, 1, 0, 1]
        } else {
            &[0, 0, 0, 1]
        }),
        tags: tags.as_ptr(),
        count: 1,
    };
    plans[0][1].journal.record = record(true, b"one", 1);
    let first_inputs = plans;
    let first_catalogs = [
        OpenIec61850ArenaLcbCatalog {
            inputs: first_inputs[0].as_ptr(),
            ..catalogs[0]
        },
        OpenIec61850ArenaLcbCatalog {
            inputs: first_inputs[1].as_ptr(),
            ..catalogs[1]
        },
    ];
    let e = Endpoints {
        lcb_catalogs: Some((first_catalogs.as_ptr(), 2)),
        ..e
    };
    assert_eq!(
        decode_confirmed_error(&exchange(
            &e,
            &mut driver,
            &mut peer,
            &write(202, false),
            2,
            true
        ))
        .unwrap()
        .invoke_id,
        202
    );
    assert!(current(&e));
    assert_eq!(
        journal_api::usage(plans[0][1].journal.arena, plans[0][1].journal.length),
        0
    );
    assert_eq!(info(rcb, rl).pending_members, 0);
    plans[1][1].journal.record = record(shared, if shared { b"two" } else { b"one" }, 1);
    let ready_inputs = plans;
    let ready_catalogs = [
        OpenIec61850ArenaLcbCatalog {
            inputs: ready_inputs[0].as_ptr(),
            ..catalogs[0]
        },
        OpenIec61850ArenaLcbCatalog {
            inputs: ready_inputs[1].as_ptr(),
            ..catalogs[1]
        },
    ];
    let e = Endpoints {
        lcb_catalogs: Some((ready_catalogs.as_ptr(), 2)),
        ..e
    };
    decode_write_response(&exchange(
        &e,
        &mut driver,
        &mut peer,
        &write(203, false),
        2,
        true,
    ))
    .unwrap();
    assert!(!current(&e));
    assert_eq!(info(rcb, rl).pending_members, usize::from(with_report));
    for i in 0..2 {
        assert_eq!(
            journal_api::usage(plans[i][0].journal.arena, plans[i][0].journal.length),
            0
        );
        assert_eq!(
            journal_api::usage(plans[i][1].journal.arena, plans[i][1].journal.length),
            if shared { 2 } else { 1 }
        );
        assert_eq!(
            group_api::log_state(inputs[i].endpoint.log.arena, inputs[i].endpoint.log.length)
                .entries,
            1
        );
    }
    verify_schema(&e, &mut driver, &mut peer, shared);
    // Both producers move away; original histories remain readable by exact journal name.
    let back = lcb_api::lg_write(
        206,
        &[
            b"LLN0$LG$first$LogEna",
            b"LLN0$LG$second$LogEna",
            b"LLN0$LG$first$DatSet",
            b"LLN0$LG$second$DatSet",
            b"LLN0$LG$first$LogRef",
            b"LLN0$LG$second$LogRef",
        ],
        &[
            BorrowedData::Boolean(false),
            BorrowedData::Boolean(false),
            BorrowedData::VisibleString(b"LD/set"),
            BorrowedData::VisibleString(b"LD/set"),
            BorrowedData::VisibleString(b"LD/old0"),
            BorrowedData::VisibleString(b"LD/old1"),
        ],
    );
    decode_write_response(&exchange(&e, &mut driver, &mut peer, &back, 0, true)).unwrap();
    for catalog in catalogs {
        assert_eq!(lcb_catalog_api::selected(catalog.arena, catalog.length), 0);
    }
    lcb_catalog_api::read_history(&e, &mut driver, &mut peer, b"new0", Some(b"one"));
    if !shared {
        lcb_catalog_api::read_history(&e, &mut driver, &mut peer, b"new1", Some(b"one"));
    }
    lcb_catalog_api::read_history(&e, &mut driver, &mut peer, b"old0", None);

    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_group_deinit(group_arena, required.bytes) }),
        0
    );
    for catalog in catalogs {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_catalog_deinit(catalog.arena, catalog.length)
            }),
            0
        );
    }
    for input in inputs {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_service_deinit(input.endpoint.arena, input.endpoint.length)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_deinit(
                    input.endpoint.log.arena,
                    input.endpoint.log.length,
                )
            }),
            0
        );
    }
    for (mut bytes, length) in events {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_events_deinit(bytes.as_mut_ptr().cast(), length)
            }),
            0
        );
    }
    for (mut bytes, length) in journals {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_deinit(bytes.as_mut_ptr().cast(), length)
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(rcb, rl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
}

fn configuration(
    e: &Endpoints,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    named: bool,
    shared: bool,
) -> Vec<u8> {
    let fields = [
        b"LogEna".as_slice(),
        b"LogEna",
        b"DatSet",
        b"DatSet",
        b"LogRef",
        b"LogRef",
        b"LogEna",
        b"LogEna",
    ];
    let values = [
        BorrowedData::Boolean(false),
        BorrowedData::Boolean(false),
        BorrowedData::VisibleString(b"LD/alternate"),
        BorrowedData::VisibleString(b"LD/alternate"),
        BorrowedData::VisibleString(b"LD/new0"),
        BorrowedData::VisibleString(if shared { b"LD/new0" } else { b"LD/new1" }),
        BorrowedData::Boolean(true),
        BorrowedData::Boolean(true),
    ];
    if !named {
        return lcb_api::lg_write(
            201,
            &[
                b"LLN0$LG$first$LogEna",
                b"LLN0$LG$second$LogEna",
                b"LLN0$LG$first$DatSet",
                b"LLN0$LG$second$DatSet",
                b"LLN0$LG$first$LogRef",
                b"LLN0$LG$second$LogRef",
                b"LLN0$LG$first$LogEna",
                b"LLN0$LG$second$LogEna",
            ],
            &values,
        );
    }
    let variables = fields
        .into_iter()
        .enumerate()
        .map(|(i, field)| BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: if i % 2 == 0 {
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
    let name = ObjectName::AssociationSpecific(b"configure");
    let mut bytes = [0; 2048];
    let length = encode_define_named_variable_list_request_into(
        200,
        BorrowedNamedVariableList {
            name,
            variables: BorrowedVariables::from_slice(&variables),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    decode_define_named_variable_list_response(&exchange(
        e,
        driver,
        peer,
        &bytes[..length],
        4,
        true,
    ))
    .unwrap();
    let length = encode_write_request_into(
        201,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::VariableListName(name),
            values: BorrowedDataValues::from_slice(&values),
        },
        &mut bytes,
    )
    .unwrap();
    bytes[..length].to_vec()
}
fn verify_schema(
    e: &Endpoints,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    shared: bool,
) {
    let reply = exchange(
        e,
        driver,
        peer,
        &lcb_api::read_lg(205, &[b"LLN0$LG$first$NewEntr", b"LLN0$LG$second$NewEntr"]),
        0,
        true,
    );
    let (_, values) =
        decode_read_response_with_specification_borrowed(&reply, VariableAccessLimits::default())
            .unwrap();
    let id = if shared { b"two".as_slice() } else { b"one" };
    assert_eq!(
        values.results.iter().collect::<Vec<_>>(),
        [
            BorrowedAccessResult::Success(BorrowedData::OctetString(id)),
            BorrowedAccessResult::Success(BorrowedData::OctetString(id))
        ]
    );
    for (i, item_id) in [
        b"LLN0$LG$first$OldEntrTm".as_slice(),
        b"LLN0$LG$second$OldEntrTm",
    ]
    .into_iter()
    .enumerate()
    {
        let mut bytes = [0; 256];
        let length = encode_request_into(
            204,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id,
            },
            TypeLimits::default(),
            &mut bytes,
        )
        .unwrap();
        let reply = exchange(e, driver, peer, &bytes[..length], 0, true);
        let (_, schema) = decode_response_borrowed(&reply, TypeLimits::default()).unwrap();
        assert_eq!(
            schema.description.node(),
            BorrowedTypeDescription::BinaryTime(shared || i == 0)
        );
    }
}
