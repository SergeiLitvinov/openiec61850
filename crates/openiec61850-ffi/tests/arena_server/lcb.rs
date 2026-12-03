//! One original native connection across LG, process history, discovery and independent access.
use super::super::super::model_api::journal_api;
use super::*;
use openiec61850_mms::{
    BitString,
    journal::*,
    services::*,
    variable_access::{
        AlternateAccessStep, BorrowedAccessPath, BorrowedAlternateAccess,
        BorrowedVariableSpecification,
    },
};
pub(super) fn workspace_lg() -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_layout(16, &raw mut layout) }),
        0
    );
    let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
    let p = bytes.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_init(p, layout.bytes - 1, 16) }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_init(p, layout.bytes, 16) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_init(p, layout.bytes, 16) }),
        6
    );
    (bytes, layout.bytes)
}
pub(super) fn lg_write(id: u32, names: &[&[u8]], values: &[BorrowedData<'_>]) -> Vec<u8> {
    let names: Vec<_> = names
        .iter()
        .map(|item| ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: item,
        })
        .collect();
    let mut bytes = [0; 1024];
    let n = encode_write_request_into(
        id,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(values),
        },
        &mut bytes,
    )
    .unwrap();
    bytes[..n].to_vec()
}
fn lg_write_selected(id: u32, names: &[&[u8]], values: &[BorrowedData<'_>]) -> Vec<u8> {
    let path = [
        AlternateAccessStep::Component(b"events"),
        AlternateAccessStep::Component(names[2]),
    ];
    let variables: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, field)| BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: if i == 2 {
                    b"LLN0$LG"
                } else {
                    b"LLN0$LG$events"
                },
            },
            alternate_access: Some(if i == 2 {
                BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&path))
            } else {
                BorrowedAlternateAccess::Selection(AlternateAccessStep::Component(field))
            }),
        })
        .collect();
    let mut bytes = [0; 1024];
    let used = encode_write_request_into(
        id,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &variables,
            )),
            values: BorrowedDataValues::from_slice(values),
        },
        &mut bytes,
    )
    .unwrap();
    bytes[..used].to_vec()
}
fn lg_read_selected(id: u32) -> Vec<u8> {
    let path = [
        AlternateAccessStep::Component(b"events"),
        AlternateAccessStep::Component(b"LogEna"),
    ];
    let variables = [
        BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$LG",
            },
            alternate_access: Some(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&path),
            )),
        },
        BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$LG$events",
            },
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Component(b"OldEntrTm"),
            )),
        },
        BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$LG",
            },
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Component(b"events"),
            )),
        },
    ];
    let mut bytes = [0; 1024];
    let used = encode_read_request_into(
        id,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &variables,
            )),
        },
        &mut bytes,
    )
    .unwrap();
    bytes[..used].to_vec()
}
pub(super) fn read_lg(id: u32, names: &[&[u8]]) -> Vec<u8> {
    let names: Vec<_> = names
        .iter()
        .map(|item| ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: item,
        })
        .collect();
    let mut bytes = [0; 1024];
    let n = encode_read_request_into(
        id,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
        },
        &mut bytes,
    )
    .unwrap();
    bytes[..n].to_vec()
}
#[test]
fn native_lg_router_shares_original_control_model_history_discovery_and_refuses_mixed_access() {
    exercise_lg(None);
}
#[test]
fn native_group_lg_two_streams_share_history_and_independent_permissions() {
    exercise_lg(Some(2));
}
#[test]
fn native_group_lg_zero_streams_uses_the_same_log_only_router() {
    exercise_lg(Some(0));
}
fn exercise_lg(stream_count: Option<usize>) {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut memory, ml) = model_api::model();
    let model = memory.as_mut_ptr().cast();
    let (mut history, jl) = journal_api::domain_journal();
    let journal = history.as_mut_ptr().cast();
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_log_control_layout(&raw mut layout) },
        0
    );
    let mut logs = vec![0u128; layout.bytes.div_ceil(16)];
    let log = logs.as_mut_ptr().cast();
    let ll = layout.bytes;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_init(log, ll, 2, 0x40) }),
        0
    );
    let (mut scratch, wl) = workspace();
    let mappings = bindings();
    let events = OpenIec61850ArenaEventStaging {
        arena: scratch.as_mut_ptr().cast(),
        length: wl,
        bindings: mappings.as_ptr(),
        count: 1,
    };
    let (mut lg, gl) = workspace_lg();
    let endpoint = OpenIec61850ArenaLcbEndpoint {
        arena: lg.as_mut_ptr().cast(),
        length: gl,
        log: OpenIec61850ArenaLogBinding {
            arena: log,
            length: ll,
            events,
        },
        domain: span(b"LD"),
        logical_node: span(b"LLN0"),
        name: span(b"events"),
        data_set: span(b"LD/set"),
        log_reference: span(b"LD/log"),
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
    };
    // A real unrelated RCB keeps the existing exchange helper's invalid-alias preflight active.
    let mut config = rcb_config();
    config.buffer_time_ms = 5;
    let (mut rcb_memory, rl) = rcb(config);
    let rcb = rcb_memory.as_mut_ptr().cast();
    let mut e = Endpoints {
        lcb_catalogs: None,
        lcb_catalog: None,
        lcb_group: None,
        lcb: Some(endpoint),
        association: 11,
        journal: Some(journal_api::binding(journal, jl)),
        group: None,
        log: None,
        server,
        server_length: sl,
        model,
        model_length: ml,
        rcb,
        rcb_length: rl,
        events,
    };
    let (mut second, second_length) = super::rcb(config);
    let second_rcb = second.as_mut_ptr().cast();
    let (mut first_events, first_length) = workspace();
    let (mut second_events, second_event_length) = workspace();
    let event_bindings = bindings();
    let streams = [
        OpenIec61850ArenaEventStream {
            arena: rcb,
            length: rl,
            events: OpenIec61850ArenaEventStaging {
                arena: first_events.as_mut_ptr().cast(),
                length: first_length,
                bindings: event_bindings.as_ptr(),
                count: 1,
            },
        },
        OpenIec61850ArenaEventStream {
            arena: second_rcb,
            length: second_length,
            events: OpenIec61850ArenaEventStaging {
                arena: second_events.as_mut_ptr().cast(),
                length: second_event_length,
                bindings: event_bindings.as_ptr(),
                count: 1,
            },
        },
    ];
    let (mut group_memory, group_length) = group_api::group_workspace();
    if let Some(count) = stream_count {
        e.group = Some(OpenIec61850ArenaEventGroup {
            arena: group_memory.as_mut_ptr().cast(),
            length: group_length,
            streams: streams.as_ptr(),
            count,
        });
        let commands = [OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 }];
        for stream in &streams[..count] {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_rcb_control(
                        stream.arena,
                        stream.length,
                        OWNER,
                        0,
                        commands.as_ptr(),
                        1,
                    )
                }),
                0
            );
        }
        let policy = OpenIec61850ArenaModelPolicy {
            association: 11,
            ..Default::default()
        };
        let mut bad = endpoint;
        bad.arena = model;
        bad.length = ml;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_event_group_lcb(
                    server,
                    sl,
                    1,
                    model,
                    ml,
                    policy,
                    e.group.unwrap(),
                    bad,
                    e.journal.unwrap(),
                )
            }),
            1
        );
        bad = endpoint;
        bad.policy.association.id = 12;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_event_group_lcb(
                    server,
                    sl,
                    1,
                    model,
                    ml,
                    policy,
                    e.group.unwrap(),
                    bad,
                    e.journal.unwrap(),
                )
            }),
            1
        );
    }
    let mut bad = endpoint;
    bad.domain = span(unsafe { core::slice::from_raw_parts(model.cast(), 2) });
    let p = OpenIec61850ArenaModelPolicy {
        association: 11,
        ..Default::default()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_lcb_model(
                server,
                sl,
                1,
                model,
                ml,
                p,
                bad,
                e.journal.unwrap(),
            )
        }),
        1
    );
    let mut bad = endpoint;
    bad.log_reference = span(b"LD/other");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_lcb_model(
                server,
                sl,
                1,
                model,
                ml,
                p,
                bad,
                e.journal.unwrap(),
            )
        }),
        1
    );
    let mut bad = endpoint;
    bad.policy.association.id = 12;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_lcb_model(
                server,
                sl,
                1,
                model,
                ml,
                p,
                bad,
                e.journal.unwrap(),
            )
        }),
        1
    );
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    exercise_named_lg(&mut e, &mut driver, &mut peer);
    let commands = [b"LogEna".as_slice(), b"TrgOps", b"IntgPd", b"LogEna"];
    let values = [
        BorrowedData::Boolean(false),
        BorrowedData::BitString(BitString {
            unused_bits: 2,
            bytes: &[0x48],
        }),
        BorrowedData::Unsigned(5),
        BorrowedData::Boolean(true),
    ];
    e.lcb.as_mut().unwrap().policy.permissions = 3;
    let reply = exchange(
        &e,
        &mut driver,
        &mut peer,
        &lg_write_selected(1, &commands, &values),
        0,
        true,
    );
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 1);
    e.lcb.as_mut().unwrap().policy.permissions = 6;
    let reply = exchange(
        &e,
        &mut driver,
        &mut peer,
        &lg_write_selected(2, &commands, &values),
        0,
        true,
    );
    assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 2);
    e.lcb.as_mut().unwrap().policy.permissions = 7;
    let mut state = OpenIec61850ArenaLogState::default();
    assert_eq!(
        unsafe { openiec61850_arena_log_control_state(log, ll, &raw mut state) },
        0
    );
    assert_eq!(state.enabled, 1);
    // Ordinary model access stays separately denied although LG access is enabled.
    let reply = exchange(&e, &mut driver, &mut peer, &write(3, false), 0, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 3);
    assert!(current(&e));
    let tags = [span(b"a")];
    e.journal.as_mut().unwrap().record = OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(b"one"),
        time: span(&[0, 0, 0, 1]),
        tags: tags.as_ptr(),
        count: 1,
    };
    let reply = exchange(&e, &mut driver, &mut peer, &write(4, false), 2, true);
    assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 4);
    assert!(!current(&e));
    assert_eq!(journal_api::usage(journal, jl), 1);
    if let Some(count) = stream_count {
        for stream in &streams[..count] {
            assert_eq!(info(stream.arena, stream.length).pending_members, 1);
        }
    }
    let reply = exchange(
        &e,
        &mut driver,
        &mut peer,
        &read_lg(
            5,
            &[
                b"LLN0$LG$events$LogEna",
                b"LLN0$LG$events$OldEntr",
                b"LLN0$LG$events$NewEntrTm",
            ],
        ),
        0,
        true,
    );
    let (_, response) =
        decode_read_response_with_specification_borrowed(&reply, VariableAccessLimits::default())
            .unwrap();
    let results: Vec<_> = response.results.iter().collect();
    assert_eq!(
        results,
        [
            BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
            BorrowedAccessResult::Success(BorrowedData::OctetString(b"one")),
            BorrowedAccessResult::Success(BorrowedData::BinaryTime(&[0, 0, 0, 1]))
        ]
    );
    let names = [
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$LG$events$LogEna",
        },
        ObjectName::VmdSpecific(b"a"),
    ];
    let values = [BorrowedData::Boolean(false), BorrowedData::Boolean(true)];
    let mut mixed = [0; 256];
    let used = encode_write_request_into(
        6,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&values),
        },
        &mut mixed,
    )
    .unwrap();
    let reply = exchange(&e, &mut driver, &mut peer, &mixed[..used], 2, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 6);
    assert!(!current(&e));
    let reply = exchange(
        &e,
        &mut driver,
        &mut peer,
        &lg_write(
            7,
            &[b"LLN0$LG$foreign$LogEna"],
            &[BorrowedData::Boolean(false)],
        ),
        2,
        true,
    );
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 7);
    let query = GetNameListRequest {
        object_class: ObjectClass::NamedVariable,
        object_scope: ObjectScope::VmdSpecific,
        continue_after: None,
    };
    let mut request = [0; 128];
    let used = encode_get_name_list_request_into(8, query, &mut request).unwrap();
    e.journal = Some(journal_api::binding(journal, jl));
    let reply = exchange(&e, &mut driver, &mut peer, &request[..used], 16, true);
    assert_eq!(decode_get_name_list_response_borrowed(&reply).unwrap().0, 8);
    let used = encode_read_journal_into(
        9,
        BorrowedJournalQuery {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"log",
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
    e.journal.as_mut().unwrap().read.allow_read = 0;
    let reply = exchange(&e, &mut driver, &mut peer, &request[..used], 0, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 9);
    e.journal.as_mut().unwrap().read.allow_read = 1;
    let reply = exchange(&e, &mut driver, &mut peer, &request[..used], 0, true);
    let (id, page) = decode_read_journal_borrowed(&reply, JournalLimits::default()).unwrap();
    assert_eq!(id, 9);
    let entry = page.entries.iter().next().unwrap();
    assert_eq!(entry.cursor.entry_id, b"one");
    assert_eq!(
        entry.variables.iter().next().unwrap().value,
        BorrowedData::Boolean(false)
    );
    let mut after = OpenIec61850ArenaLogState::default();
    assert_eq!(
        unsafe { openiec61850_arena_log_control_state(log, ll, &raw mut after) },
        0
    );
    assert_eq!((after.enabled, after.entries, after.last_now), (1, 1, 1));
    exercise_metadata(&mut e, &mut driver, &mut peer);
    // A full history refuses the whole group; no partial RCB/model/LCB commit.
    for (id, key, label, value) in [(10, 2, b"two".as_slice(), true), (11, 3, b"three", false)] {
        e.journal.as_mut().unwrap().record = OpenIec61850ArenaJournalRecordInput {
            present: 1,
            time_key: key,
            entry_id: span(label),
            time: span(&[0, 0, 0, 1]),
            tags: tags.as_ptr(),
            count: 1,
        };
        let reply = exchange(&e, &mut driver, &mut peer, &write(id, value), 2, true);
        if id == 10 {
            assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, id);
        } else {
            assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, id);
        }
    }
    assert!(current(&e));
    assert_eq!(journal_api::usage(journal, jl), 2);
    assert_eq!(group_api::log_state(log, ll).entries, 2);
    if let Some(count) = stream_count {
        for stream in &streams[..count] {
            assert_eq!(info(stream.arena, stream.length).pending_members, 1);
        }
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_deinit(endpoint.arena, gl) }),
        0
    );
    let read_coordinates = |time: &[u8], entry: &[u8], out| {
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_coordinates(journal, jl, span(time), span(entry), out)
        })
    };
    let mut coordinates = OpenIec61850ArenaJournalCoordinates::default();
    let fields = |c: OpenIec61850ArenaJournalCoordinates| {
        (
            c.has_anchor,
            c.anchor_position,
            c.retained_from,
            c.next_position,
        )
    };
    let time = [0, 0, 0, 1];
    assert_eq!(read_coordinates(&time, b"one", &raw mut coordinates), 0);
    assert_eq!(fields(coordinates), (1, 0, 0, 2));
    assert_eq!(
        read_coordinates(&[0, 0, 0, 2], b"one", &raw mut coordinates),
        0
    );
    assert_eq!(fields(coordinates), (0, 0, 0, 2));
    assert_eq!(read_coordinates(&time, b"one", &raw mut coordinates), 0);
    let out = &raw mut coordinates;
    for time_view in [
        OpenIec61850Bytes {
            data: out.cast(),
            length: 4,
        },
        OpenIec61850Bytes {
            data: journal.cast(),
            length: 4,
        },
    ] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_coordinates(
                    journal,
                    jl,
                    time_view,
                    span(b"one"),
                    out,
                )
            }),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(fields(coordinates), (1, 0, 0, 2));
    }
    assert_eq!(
        read_coordinates(&[0xff; 4], b"one", &raw mut coordinates),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(fields(coordinates), (1, 0, 0, 2));
    let mut removed = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_remove_oldest(journal, jl, 1, &raw mut removed)
        }),
        0
    );
    assert_eq!(removed, 1);
    assert_eq!(read_coordinates(&time, b"one", &raw mut coordinates), 0);
    assert_eq!(fields(coordinates), (0, 0, 1, 2));
    assert_eq!(read_coordinates(&time, b"two", &raw mut coordinates), 0);
    assert_eq!(fields(coordinates), (1, 1, 1, 2));
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_deinit(endpoint.arena, gl) }),
        6
    );
    assert_eq!(unsafe { openiec61850_arena_log_control_deinit(log, ll) }, 0);
    assert_eq!(
        unsafe { openiec61850_arena_events_deinit(events.arena, wl) },
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_event_group_deinit(group_memory.as_mut_ptr().cast(), group_length)
        }),
        0
    );
    for stream in streams {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_events_deinit(stream.events.arena, stream.events.length)
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(second_rcb, second_length) }),
        0
    );
    assert_eq!(unsafe { openiec61850_arena_server_rcb_deinit(rcb, rl) }, 0);
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_deinit(journal, jl) },
        0
    );
    assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
    assert_eq!(unsafe { openiec61850_arena_server_deinit(server, sl) }, 0);
}

fn exercise_metadata(e: &mut Endpoints, driver: &mut Driver, peer: &mut BorrowedMmsRunner<'_, '_>) {
    use openiec61850_mms::variable_access::type_description::*;
    let endpoint = e.lcb.unwrap();
    let config = OpenIec61850ArenaLcbMetadataConfig {
        maximum_entry_id: 16,
        includes_date: 0,
        permissions: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_metadata(
                endpoint.arena,
                endpoint.length,
                OpenIec61850ArenaLcbMetadataConfig {
                    includes_date: 2,
                    ..config
                },
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_metadata(endpoint.arena, endpoint.length, config)
        }),
        0
    );
    let mut request = [0; 256];
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$LG$events$LogEna",
    };
    let n = encode_request_into(20, name, TypeLimits::default(), &mut request).unwrap();
    let reply = exchange(e, driver, peer, &request[..n], 32, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 20);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_metadata(
                endpoint.arena,
                endpoint.length,
                OpenIec61850ArenaLcbMetadataConfig {
                    permissions: 3,
                    ..config
                },
            )
        }),
        0
    );
    // Metadata permissions neither require nor grant LG value Read.
    e.lcb.as_mut().unwrap().policy.permissions = 0;
    let denied = read_lg(40, &[b"LLN0$LG$events", b"LLN0$LG"]);
    let reply = exchange(e, driver, peer, &denied, 0, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 40);
    let names = [
        b"LLN0$LG".as_slice(),
        b"LLN0$LG$events",
        b"LLN0$LG$events$LogEna",
        b"LLN0$LG$events$TrgOps",
        b"LLN0$LG$events$OldEntr",
        b"LLN0$LG$events$OldEntrTm",
    ];
    for (i, item) in names.iter().enumerate() {
        let n = encode_request_into(
            21 + u32::try_from(i).unwrap(),
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: item,
            },
            TypeLimits::default(),
            &mut request,
        )
        .unwrap();
        let reply = exchange(e, driver, peer, &request[..n], 0, true);
        let (_, attrs) = decode_response_borrowed(&reply, TypeLimits::default()).unwrap();
        match (i, attrs.description.node()) {
            (0, BorrowedTypeDescription::Structure(c)) => assert_eq!(c.len(), 1),
            (1, BorrowedTypeDescription::Structure(c)) => assert_eq!(c.len(), 9),
            (2, BorrowedTypeDescription::Boolean)
            | (3, BorrowedTypeDescription::BitString(6))
            | (4, BorrowedTypeDescription::OctetString(-16))
            | (5, BorrowedTypeDescription::BinaryTime(false)) => (),
            other => panic!("unexpected native LG schema {other:?}"),
        }
    }
    e.lcb.as_mut().unwrap().policy.permissions = 1;
    let roots = read_lg(
        41,
        &[b"LLN0$LG$events", b"LLN0$LG", b"LLN0$LG$events$OldEntr"],
    );
    let reply = exchange(e, driver, peer, &roots, 0, true);
    let (_, response) =
        decode_read_response_with_specification_borrowed(&reply, VariableAccessLimits::default())
            .unwrap();
    let values: Vec<_> = response.results.iter().collect();
    let BorrowedAccessResult::Success(BorrowedData::Structure(control)) = values[0] else {
        panic!("original LCB");
    };
    let BorrowedAccessResult::Success(BorrowedData::Structure(group)) = values[1] else {
        panic!("original LG");
    };
    let leaves: Vec<_> = control.iter().collect();
    assert_eq!(leaves.len(), 9);
    assert_eq!(leaves[0], BorrowedData::Boolean(true));
    assert_eq!(leaves[2], BorrowedData::VisibleString(b"LD/set"));
    assert_eq!(leaves[5], BorrowedData::OctetString(b"one"));
    assert_eq!(leaves[3], BorrowedData::BinaryTime(&[0, 0, 0, 1]));
    assert_eq!(
        group.iter().collect::<Vec<_>>(),
        [BorrowedData::Structure(control)]
    );
    assert_eq!(values[2], BorrowedAccessResult::Success(leaves[5]));
    let foreign = read_lg(42, &[b"LLN0$LG$foreign"]);
    let reply = exchange(e, driver, peer, &foreign, 0, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 42);
    let selected = lg_read_selected(43);
    let reply = exchange(e, driver, peer, &selected, 0, true);
    let (_, response) =
        decode_read_response_with_specification_borrowed(&reply, VariableAccessLimits::default())
            .unwrap();
    assert!(response.variables.is_some());
    let results: Vec<_> = response.results.iter().collect();
    assert_eq!(
        results[0],
        BorrowedAccessResult::Success(BorrowedData::Boolean(true))
    );
    assert_eq!(
        results[1],
        BorrowedAccessResult::Success(BorrowedData::BinaryTime(&[0, 0, 0, 1]))
    );
    let BorrowedAccessResult::Success(BorrowedData::Structure(fields)) = results[2] else {
        panic!("selected original control");
    };
    assert_eq!(fields.len(), 9);
    e.lcb.as_mut().unwrap().policy.permissions = 0;
    let mut names = Vec::<Vec<u8>>::new();
    for id in 30..40 {
        let query = GetNameListRequest {
            object_class: ObjectClass::NamedVariable,
            object_scope: ObjectScope::DomainSpecific(b"LD"),
            continue_after: names.last().map(Vec::as_slice),
        };
        let n = encode_get_name_list_request_into(id, query, &mut request).unwrap();
        let reply = exchange(e, driver, peer, &request[..n], 0, true);
        let (_, page) = decode_get_name_list_response_borrowed(&reply).unwrap();
        names.extend(page.identifiers.iter().map(<[u8]>::to_vec));
        if !page.more_follows {
            break;
        }
    }
    assert_eq!(names.len(), 11);
    assert!(names.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(names[0], b"LLN0$LG");
    assert!(names.iter().any(|n| n == b"LLN0$LG$events$NewEntrTm"));
    e.lcb.as_mut().unwrap().policy.permissions = 7;
}

fn exercise_named_lg(e: &mut Endpoints, driver: &mut Driver, peer: &mut BorrowedMmsRunner<'_, '_>) {
    let list = ObjectName::AssociationSpecific(b"logging");
    let members = [BorrowedVariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$LG$events",
        },
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Component(b"LogEna"),
        )),
    }];
    let mut bytes = [0; 1024];
    let used = encode_define_named_variable_list_request_into(
        90,
        BorrowedNamedVariableList {
            name: list,
            variables: BorrowedVariables::from_slice(&members),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    let reply = exchange(e, driver, peer, &bytes[..used], 0, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 90);
    let reply = exchange(e, driver, peer, &bytes[..used], 4, true);
    decode_define_named_variable_list_response(&reply).unwrap();
    let used = encode_read_request_into(
        91,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: BorrowedVariableAccess::VariableListName(list),
        },
        &mut bytes,
    )
    .unwrap();
    let reply = exchange(e, driver, peer, &bytes[..used], 0, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 91);
    let reply = exchange(e, driver, peer, &bytes[..used], 1, true);
    let (_, read) =
        decode_read_response_with_specification_borrowed(&reply, VariableAccessLimits::default())
            .unwrap();
    assert_eq!(
        read.variables,
        Some(BorrowedVariableAccess::VariableListName(list))
    );
    assert_eq!(
        read.results.iter().next(),
        Some(BorrowedAccessResult::Success(BorrowedData::Boolean(false)))
    );
    let used = encode_write_request_into(
        92,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::VariableListName(list),
            values: BorrowedDataValues::from_slice(&[BorrowedData::Boolean(false)]),
        },
        &mut bytes,
    )
    .unwrap();
    let reply = exchange(e, driver, peer, &bytes[..used], 0, true);
    assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 92);
    let reply = exchange(e, driver, peer, &bytes[..used], 2, true);
    assert_eq!(
        decode_write_response(&reply).unwrap().1,
        [WriteResult::Success]
    );
    let used = encode_get_named_variable_list_attributes_request_into(
        93,
        list,
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    let reply = exchange(e, driver, peer, &bytes[..used], 64, true);
    let (_, attributes) = decode_get_named_variable_list_attributes_response_borrowed(
        &reply,
        VariableAccessLimits::default(),
    )
    .unwrap();
    assert_eq!(attributes.variables.iter().collect::<Vec<_>>(), members);
    let used = encode_delete_named_variable_list_request_into(
        94,
        BorrowedDeleteNamedVariableListRequest {
            names: BorrowedObjectNames::from_slice(&[list]),
            ..Default::default()
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    let reply = exchange(e, driver, peer, &bytes[..used], 8, true);
    let (_, deleted) = decode_delete_named_variable_list_response(&reply).unwrap();
    assert_eq!(deleted.number_deleted, 1);
}
