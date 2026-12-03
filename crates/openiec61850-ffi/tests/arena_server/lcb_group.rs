//! Counted native arrays, heterogeneous schema profiles and all-or-nothing journal admission.
use super::super::super::model_api::journal_api;
use super::*;
use openiec61850_mms::{journal::*, services::*, variable_access::type_description::*};
fn config() -> OpenIec61850ArenaLcbGroupConfig {
    OpenIec61850ArenaLcbGroupConfig {
        maximum_controls: 2,
        maximum_streams: 1,
        maximum_batch: 4,
        maximum_model_rows: 4,
        maximum_value_bytes: 1024,
    }
}
fn group_workspace() -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_group_layout(config(), &raw mut layout) }),
        0
    );
    let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_group_init(bytes.as_mut_ptr().cast(), layout.bytes - 1, config())
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_group_init(bytes.as_mut_ptr().cast(), layout.bytes, config())
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_group_init(bytes.as_mut_ptr().cast(), layout.bytes, config())
        }),
        6
    );
    (bytes, layout.bytes)
}
fn metadata(input: &OpenIec61850ArenaLcbJournal, date: u32, permissions: u32) {
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_metadata(
                input.endpoint.arena,
                input.endpoint.length,
                OpenIec61850ArenaLcbMetadataConfig {
                    maximum_entry_id: if date == 0 { 8 } else { 16 },
                    includes_date: date,
                    permissions,
                },
            )
        }),
        0
    );
}
#[test]
fn native_lcb_array_zero_streams_composes_schema_directory_lists_and_atomic_journals() {
    exercise(false);
}
#[test]
fn native_lcb_array_with_original_report_stream_uses_the_same_transaction() {
    exercise(true);
}
fn exercise(with_report: bool) {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut model_bytes, ml) = model_api::model();
    let model = model_bytes.as_mut_ptr().cast();
    let mut lg = [lcb_api::workspace_lg(), lcb_api::workspace_lg()];
    let mut logs = [group_api::log_workspace(), group_api::log_workspace()];
    let mut events = [workspace(), workspace(), workspace()];
    let mut journals = [
        journal_api::named_domain_journal(b"firstlog"),
        journal_api::named_domain_journal(b"secondlog"),
    ];
    let mapping = bindings();
    let mut inputs = core::array::from_fn::<_, 2, _>(|i| OpenIec61850ArenaLcbJournal {
        endpoint: OpenIec61850ArenaLcbEndpoint {
            arena: lg[i].0.as_mut_ptr().cast(),
            length: lg[i].1,
            log: OpenIec61850ArenaLogBinding {
                arena: logs[i].0.as_mut_ptr().cast(),
                length: logs[i].1,
                events: OpenIec61850ArenaEventStaging {
                    arena: events[i].0.as_mut_ptr().cast(),
                    length: events[i].1,
                    bindings: mapping.as_ptr(),
                    count: 1,
                },
            },
            domain: span(b"LD"),
            logical_node: span(b"LLN0"),
            name: span(if i == 0 { b"first" } else { b"second" }),
            data_set: span(b"LD/set"),
            log_reference: span(if i == 0 {
                b"LD/firstlog"
            } else {
                b"LD/secondlog"
            }),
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
        journal: journal_api::binding(journals[i].0.as_mut_ptr().cast(), journals[i].1),
    });
    metadata(&inputs[0], 0, 3);
    metadata(&inputs[1], 1, 3);
    let mut rcb_config = rcb_config();
    rcb_config.buffer_time_ms = 5;
    let (mut rcb_bytes, rl) = rcb(rcb_config);
    let rcb = rcb_bytes.as_mut_ptr().cast();
    let streams = [OpenIec61850ArenaEventStream {
        arena: rcb,
        length: rl,
        events: OpenIec61850ArenaEventStaging {
            arena: events[2].0.as_mut_ptr().cast(),
            length: events[2].1,
            bindings: mapping.as_ptr(),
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
    let (mut group_bytes, gl) = group_workspace();
    let group = OpenIec61850ArenaLcbGroup {
        arena: group_bytes.as_mut_ptr().cast(),
        length: gl,
        endpoints: inputs.as_ptr(),
        count: 2,
        streams: streams.as_ptr(),
        stream_count: usize::from(with_report),
    };
    let e = Endpoints {
        lcb_catalogs: None,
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
        events: inputs[0].endpoint.log.events,
    };
    let p = OpenIec61850ArenaModelPolicy {
        association: 11,
        ..Default::default()
    };
    let (mut shadow, shadow_length) = journal_api::named_domain_journal(b"firstlog");
    let mut ambiguous = inputs;
    ambiguous[1].journal = journal_api::binding(shadow.as_mut_ptr().cast(), shadow_length);
    ambiguous[1].endpoint.log_reference = ambiguous[0].endpoint.log_reference;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_lcb_group_model(
                server,
                sl,
                0,
                model,
                ml,
                p,
                OpenIec61850ArenaLcbGroup {
                    endpoints: ambiguous.as_ptr(),
                    ..group
                },
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_deinit(shadow.as_mut_ptr().cast(), shadow_length)
        }),
        0
    );
    let mut bad_inputs = inputs;
    bad_inputs[1].journal = bad_inputs[0].journal;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_lcb_group_model(
                server,
                sl,
                1,
                model,
                ml,
                p,
                OpenIec61850ArenaLcbGroup {
                    endpoints: bad_inputs.as_ptr(),
                    ..group
                },
            )
        }),
        1
    );
    bad_inputs = inputs;
    bad_inputs[1].endpoint.name = bad_inputs[0].endpoint.name;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_lcb_group_model(
                server,
                sl,
                1,
                model,
                ml,
                p,
                OpenIec61850ArenaLcbGroup {
                    endpoints: bad_inputs.as_ptr(),
                    ..group
                },
            )
        }),
        1
    );
    bad_inputs = inputs;
    bad_inputs[1].endpoint.policy.association.generation = 2;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_lcb_group_model(
                server,
                sl,
                1,
                model,
                ml,
                p,
                OpenIec61850ArenaLcbGroup {
                    endpoints: bad_inputs.as_ptr(),
                    ..group
                },
            )
        }),
        1
    );
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let enable = lcb_api::lg_write(
        80,
        &[b"LLN0$LG$first$LogEna", b"LLN0$LG$second$LogEna"],
        &[BorrowedData::Boolean(true), BorrowedData::Boolean(true)],
    );
    let bind_inputs = |inputs: &[OpenIec61850ArenaLcbJournal; 2]| Endpoints {
        lcb_group: Some(OpenIec61850ArenaLcbGroup {
            endpoints: inputs.as_ptr(),
            ..group
        }),
        ..e
    };
    inputs[1].endpoint.policy.permissions = 1;
    let e = bind_inputs(&inputs);
    let reply = exchange(&e, &mut driver, &mut peer, &enable, 0, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 80);
    assert_eq!(
        group_api::log_state(inputs[0].endpoint.log.arena, inputs[0].endpoint.log.length).enabled,
        0
    );
    inputs[1].endpoint.policy.permissions = 7;
    let e = bind_inputs(&inputs);
    decode_write_response(&exchange(&e, &mut driver, &mut peer, &enable, 0, true)).unwrap();
    check_schema_directory(&e, &mut driver, &mut peer, &inputs);
    check_named(&e, &mut driver, &mut peer);
    let tags = [span(b"a")];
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
    inputs[0].journal.record = record(false, b"one", 1);
    let e = bind_inputs(&inputs);
    let reply = exchange(&e, &mut driver, &mut peer, &write(90, false), 2, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 90);
    assert!(current(&e));
    assert_eq!(info(rcb, rl).pending_members, 0);
    assert_eq!(
        journal_api::usage(inputs[0].journal.arena, inputs[0].journal.length),
        0
    );
    inputs[1].journal.record = record(true, b"one", 1);
    let e = bind_inputs(&inputs);
    decode_write_response(&exchange(
        &e,
        &mut driver,
        &mut peer,
        &write(91, false),
        2,
        true,
    ))
    .unwrap();
    assert!(!current(&e));
    assert_eq!(info(rcb, rl).pending_members, usize::from(with_report));
    inputs[0].journal.record = record(false, b"two", 2);
    let e = bind_inputs(&inputs);
    let reply = exchange(&e, &mut driver, &mut peer, &write(92, true), 2, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 92);
    assert!(!current(&e));
    assert_eq!(
        journal_api::usage(inputs[0].journal.arena, inputs[0].journal.length),
        1
    );
    inputs[1].journal.record = record(true, b"two", 2);
    let e = bind_inputs(&inputs);
    decode_write_response(&exchange(
        &e,
        &mut driver,
        &mut peer,
        &write(93, true),
        2,
        true,
    ))
    .unwrap();
    assert!(current(&e));
    for (i, input) in inputs.iter().enumerate() {
        assert_eq!(
            journal_api::usage(input.journal.arena, input.journal.length),
            2
        );
        assert_eq!(
            group_api::log_state(input.endpoint.log.arena, input.endpoint.log.length).entries,
            2
        );
        let mut request = [0; 256];
        let n = encode_read_journal_into(
            100,
            BorrowedJournalQuery {
                name: ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: if i == 0 { b"firstlog" } else { b"secondlog" },
                },
                start: None,
                stop: None,
                variables: BorrowedJournalFilters::from_slice(&[]),
                after: None,
            },
            JournalLimits::default(),
            &mut request,
        )
        .unwrap();
        let reply = exchange(&e, &mut driver, &mut peer, &request[..n], 0, true);
        let (_, page) = decode_read_journal_borrowed(&reply, JournalLimits::default()).unwrap();
        assert_eq!(
            page.entries.iter().next().unwrap().cursor.time.len(),
            if i == 0 { 4 } else { 6 }
        );
    }
    let mut replacement = inputs[0].endpoint;
    replacement.log_reference = inputs[1].endpoint.log_reference;
    let profile = OpenIec61850ArenaLcbMetadataConfig {
        maximum_entry_id: 16,
        includes_date: 1,
        permissions: 3,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_rebind(replacement, inputs[1].journal, 2, 1, profile)
        }),
        6
    );
    let disable = lcb_api::lg_write(
        110,
        &[b"LLN0$LG$first$LogEna"],
        &[BorrowedData::Boolean(false)],
    );
    decode_write_response(&exchange(&e, &mut driver, &mut peer, &disable, 0, true)).unwrap();
    replacement.policy.permissions = 3;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_rebind(replacement, inputs[1].journal, 2, 1, profile)
        }),
        6
    );
    replacement.policy.permissions = 7;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_rebind(replacement, inputs[1].journal, 0, 1, profile)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_rebind(replacement, inputs[1].journal, 2, 1, profile)
        }),
        0
    );
    let state = group_api::log_state(replacement.log.arena, replacement.log.length);
    assert_eq!(
        (state.enabled, state.entries, state.members, state.last_now),
        (0, 2, 1, 2)
    );
    for input in &inputs {
        assert_eq!(
            journal_api::usage(input.journal.arena, input.journal.length),
            2
        );
    }
    // Scoped owners and input pointers were released; every original arena can end independently.
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_group_deinit(group.arena, group.length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_group_deinit(group.arena, group.length) }),
        6
    );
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
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_events_deinit(
                    input.endpoint.log.events.arena,
                    input.endpoint.log.events.length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_deinit(input.journal.arena, input.journal.length)
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_events_deinit(streams[0].events.arena, streams[0].events.length)
        }),
        0
    );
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
fn check_schema_directory(
    e: &Endpoints,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    inputs: &[OpenIec61850ArenaLcbJournal; 2],
) {
    let mut request = [0; 1024];
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$LG",
    };
    let n = encode_request_into(81, name, TypeLimits::default(), &mut request).unwrap();
    metadata(&inputs[1], 1, 1);
    assert_eq!(
        decode_confirmed_error(&exchange(e, driver, peer, &request[..n], 0, true))
            .unwrap()
            .invoke_id,
        81
    );
    metadata(&inputs[1], 1, 3);
    let schema_reply = exchange(e, driver, peer, &request[..n], 0, true);
    let (_, schema) = decode_response_borrowed(&schema_reply, TypeLimits::default()).unwrap();
    let BorrowedTypeDescription::Structure(children) = schema.description.node() else {
        panic!("LG schema")
    };
    assert_eq!(
        children.iter().map(|c| c.name.unwrap()).collect::<Vec<_>>(),
        [b"first".as_slice(), b"second"]
    );
    let reply = exchange(
        e,
        driver,
        peer,
        &lcb_api::read_lg(82, &[b"LLN0$LG"]),
        0,
        true,
    );
    let (_, response) =
        decode_read_response_with_specification_borrowed(&reply, VariableAccessLimits::default())
            .unwrap();
    let BorrowedAccessResult::Success(value) = response.results.iter().next().unwrap() else {
        panic!("LG value")
    };
    assert!(schema.description.accepts_value(value));
    for (first_permissions, expected) in [(2, 11), (3, 21)] {
        metadata(&inputs[0], 0, first_permissions);
        let mut names = Vec::<Vec<u8>>::new();
        for _ in 0..8 {
            let query = GetNameListRequest {
                object_class: ObjectClass::NamedVariable,
                object_scope: ObjectScope::DomainSpecific(b"LD"),
                continue_after: names.last().map(Vec::as_slice),
            };
            let n = encode_get_name_list_request_into(83, query, &mut request).unwrap();
            let reply = exchange(e, driver, peer, &request[..n], 0, true);
            let (_, page) = decode_get_name_list_response_borrowed(&reply).unwrap();
            names.extend(page.identifiers.iter().map(<[u8]>::to_vec));
            if !page.more_follows {
                break;
            }
        }
        assert_eq!(names.len(), expected);
        assert!(names.windows(2).all(|p| p[0] < p[1]));
        assert_eq!(
            names.iter().filter(|n| n.as_slice() == b"LLN0$LG").count(),
            1
        );
    }
}
fn check_named(e: &Endpoints, driver: &mut Driver, peer: &mut BorrowedMmsRunner<'_, '_>) {
    let list = ObjectName::AssociationSpecific(b"logging");
    let names = [b"LLN0$LG$first$LogEna".as_slice(), b"LLN0$LG$second$LogEna"].map(|item_id| {
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id,
        }
    });
    let mut bytes = [0; 512];
    let n = encode_define_named_variable_list_request_into(
        84,
        BorrowedNamedVariableList {
            name: list,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    decode_define_named_variable_list_response(&exchange(e, driver, peer, &bytes[..n], 4, true))
        .unwrap();
    let n = encode_read_request_into(
        85,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: BorrowedVariableAccess::VariableListName(list),
        },
        &mut bytes,
    )
    .unwrap();
    let reply = exchange(e, driver, peer, &bytes[..n], 1, true);
    assert_eq!(
        decode_read_response_with_specification_borrowed(&reply, VariableAccessLimits::default())
            .unwrap()
            .1
            .variables,
        Some(BorrowedVariableAccess::VariableListName(list))
    );
}
