//! Committed wire rebinding drives periodic history without external member/destination copies.
use super::*;
use openiec61850_mms::journal::*;

fn define(
    e: &Endpoints,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    item: &[u8],
    reversed: bool,
) -> OpenIec61850ArenaNamedListIdentity {
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: item,
    };
    let mut names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
    if reversed {
        names.reverse();
    }
    let mut bytes = [0; 512];
    let n = encode_define_named_variable_list_request_into(
        230,
        BorrowedNamedVariableList {
            name,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    decode_define_named_variable_list_response(&exchange(e, driver, peer, &bytes[..n], 4, false))
        .unwrap();
    super::named_rcb_snapshot::capture(e, name)
}

#[test]
fn catalog_named_snapshots_follow_wire_selection_and_preserve_original_histories() {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut memory, ml) = model_api::model();
    let model = memory.as_mut_ptr().cast();
    let (mut first, fl) = journal_api::named_domain_journal(b"first");
    let (mut second, jl) = journal_api::named_domain_journal(b"second");
    let first_store = first.as_mut_ptr().cast();
    let second_store = second.as_mut_ptr().cast();
    let (mut logs, ll) = log_workspace();
    let log = logs.as_mut_ptr().cast();
    let (mut lg, gl) = lcb_api::workspace_lg();
    let lg_arena = lg.as_mut_ptr().cast();
    let (mut scratch, wl) = snapshots_api::workspace();
    let (mut event_memory, el) = workspace();
    let declarations = bindings();
    let events = OpenIec61850ArenaEventStaging {
        arena: event_memory.as_mut_ptr().cast(),
        length: el,
        bindings: declarations.as_ptr(),
        count: 2,
    };
    let metadata = OpenIec61850ArenaLcbMetadataConfig {
        maximum_entry_id: 16,
        includes_date: 0,
        permissions: 3,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_metadata(lg_arena, gl, metadata) }),
        0
    );
    let configs = [
        OpenIec61850ArenaLcbDestinationConfig {
            data_set: span(b"LD/set"),
            log_reference: span(b"LD/first"),
            members: 2,
            metadata,
        },
        OpenIec61850ArenaLcbDestinationConfig {
            data_set: span(b"LD/other"),
            log_reference: span(b"LD/second"),
            members: 2,
            metadata,
        },
    ];
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_layout(2, &raw mut layout) }),
        0
    );
    let mut catalog_bytes = vec![0u128; layout.bytes.div_ceil(16)];
    let catalog_arena = catalog_bytes.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_init(catalog_arena, layout.bytes, configs.as_ptr(), 2, 0)
        }),
        0
    );
    let tags = [span(b"one"), span(b"two")];
    let record = |id| OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(id),
        time: span(&[0, 0, 0, 1]),
        tags: tags.as_ptr(),
        count: 2,
    };
    let mut inputs = [
        OpenIec61850ArenaLcbDestinationInput {
            journal: journal_api::binding(first_store, fl),
            events,
        },
        OpenIec61850ArenaLcbDestinationInput {
            journal: journal_api::binding(second_store, jl),
            events,
        },
    ];
    inputs[0].journal.record = record(b"first");
    inputs[1].journal.record = record(b"second");
    let catalog = OpenIec61850ArenaLcbCatalog {
        arena: catalog_arena,
        length: layout.bytes,
        inputs: inputs.as_ptr(),
        count: 2,
    };
    let endpoint = OpenIec61850ArenaLcbEndpoint {
        arena: lg_arena,
        length: gl,
        log: OpenIec61850ArenaLogBinding {
            arena: log,
            length: ll,
            events,
        },
        domain: span(b"LD"),
        logical_node: span(b"LLN0"),
        name: span(b"events"),
        // Deliberately stale copies: the catalog is the source of engineering.
        data_set: span(b"LD/set"),
        log_reference: span(b"LD/first"),
        policy: OpenIec61850ArenaServerRcbPolicy {
            association: OpenIec61850ArenaServerRcbAssociation {
                id: 11,
                generation: 1,
            },
            permissions: 7,
            has_error: 0,
            error_class: 0,
            error_value: 0,
        },
    };
    let mut e = Endpoints {
        lcb_catalogs: None,
        lcb_catalog: None,
        lcb_group: None,
        lcb: None,
        association: 11,
        journal: None,
        group: None,
        log: None,
        server,
        server_length: sl,
        model,
        model_length: ml,
        rcb: ptr::null_mut(),
        rcb_length: 0,
        events,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 818) }),
        0
    );
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let identity = define(&e, &mut driver, &mut peer, b"set", false);
    let replacement = define(&e, &mut driver, &mut peer, b"other", true);
    decode_write_response(&exchange(
        &e,
        &mut driver,
        &mut peer,
        &write(231, false),
        2,
        false,
    ))
    .unwrap();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_period(log, ll, 0, 1) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, ll, 0, 1, 0x48) }),
        0
    );
    let mut input = OpenIec61850ArenaNamedLogSnapshot {
        identity,
        association: 11,
        snapshot: OpenIec61850ArenaLogSnapshot {
            arena: scratch.as_mut_ptr().cast(),
            length: wl,
            members: model.cast(),
            count: usize::MAX,
            // Ignored even when invalid; the selected catalog supplies the original journal.
            journal: OpenIec61850ArenaJournalBinding {
                arena: model,
                length: ml,
                ..inputs[1].journal
            },
        },
    };
    let mut out = 77;
    let calls = driver.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                catalog,
                1,
                input,
                &raw mut out,
            )
        }),
        0
    );
    assert_eq!(
        (
            out,
            journal_api::usage(first_store, fl),
            journal_api::usage(second_store, jl)
        ),
        (1, 1, 0)
    );
    assert_eq!(driver.backend.calls, calls);
    e.lcb = Some(endpoint);
    e.lcb_catalog = Some(catalog);
    let rebind = lcb_api::lg_write(
        232,
        &[
            b"LLN0$LG$events$LogEna",
            b"LLN0$LG$events$DatSet",
            b"LLN0$LG$events$LogRef",
            b"LLN0$LG$events$LogEna",
        ],
        &[
            BorrowedData::Boolean(false),
            BorrowedData::VisibleString(b"LD/other"),
            BorrowedData::VisibleString(b"LD/second"),
            BorrowedData::Boolean(true),
        ],
    );
    decode_write_response(&exchange(&e, &mut driver, &mut peer, &rebind, 0, true)).unwrap();
    assert_eq!(lcb_catalog_api::selected(catalog_arena, layout.bytes), 1);
    out = 77;
    // An old identity cannot accidentally publish to the newly selected journal.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                catalog,
                100,
                input,
                &raw mut out,
            )
        }),
        6
    );
    assert_eq!(
        (
            out,
            log_state(log, ll).last_now,
            journal_api::usage(second_store, jl)
        ),
        (77, 1, 0)
    );
    input.identity = replacement;
    reject_catalog_aliases(model, ml, endpoint, catalog, input);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                catalog,
                2,
                input,
                &raw mut out,
            )
        }),
        0
    );
    assert_eq!(
        (
            out,
            journal_api::usage(first_store, fl),
            journal_api::usage(second_store, jl),
            log_state(log, ll).entries
        ),
        (1, 1, 1, 2)
    );
    check_values(
        &e,
        &mut driver,
        &mut peer,
        inputs[0].journal,
        b"first",
        [false, true],
    );
    check_values(
        &e,
        &mut driver,
        &mut peer,
        inputs[1].journal,
        b"second",
        [true, false],
    );
    // Retained history pressure refuses atomically; retry at a lower time is still possible.
    inputs[1].journal.record = record(b"third");
    let refreshed = OpenIec61850ArenaLcbCatalog {
        inputs: inputs.as_ptr(),
        ..catalog
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                refreshed,
                3,
                input,
                &raw mut out,
            )
        }),
        0
    );
    inputs[1].journal.record = record(b"fourth");
    let refreshed = OpenIec61850ArenaLcbCatalog {
        inputs: inputs.as_ptr(),
        ..catalog
    };
    out = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                refreshed,
                100,
                input,
                &raw mut out,
            )
        }),
        4
    );
    assert_eq!(
        (out, log_state(log, ll).last_now, log_state(log, ll).entries),
        (77, 3, 3)
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                refreshed,
                4,
                input,
                &raw mut out,
            )
        }),
        4
    );
    assert_eq!((out, log_state(log, ll).last_now), (77, 3));
    for (arena, length) in [(first_store, fl), (second_store, jl)] {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_journal_store_deinit(arena, length) }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_deinit(catalog_arena, layout.bytes) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_snapshot_reports_deinit(scratch.as_mut_ptr().cast(), wl)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_deinit(events.arena, el) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_deinit(lg_arena, gl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_deinit(log, ll) }),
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

fn reject_catalog_aliases(
    model: *mut c_void,
    ml: usize,
    endpoint: OpenIec61850ArenaLcbEndpoint,
    catalog: OpenIec61850ArenaLcbCatalog,
    input: OpenIec61850ArenaNamedLogSnapshot,
) {
    let original = unsafe { [catalog.inputs.read(), catalog.inputs.add(1).read()] };
    for mode in 0..5 {
        let mut entries = original;
        match mode {
            0 => entries[0].journal = entries[1].journal, // Different logical names, one owner.
            1 => {
                entries[0].journal.record.entry_id = OpenIec61850Bytes {
                    data: catalog.arena.cast(),
                    length: 1,
                }
            }
            2 => entries[0].journal.length -= 1,
            3 => entries[0].journal.arena = unsafe { entries[1].journal.arena.byte_add(16) },
            _ => entries[0].journal.read.allow_read = 2,
        }
        let bad = OpenIec61850ArenaLcbCatalog {
            inputs: entries.as_ptr(),
            ..catalog
        };
        let mut out = 77;
        let status = no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                bad,
                100,
                input,
                &raw mut out,
            )
        });
        assert_eq!(status, if mode == 2 { 6 } else { 1 });
        assert_eq!(out, 77);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                catalog,
                100,
                input,
                catalog.arena.cast(),
            )
        }),
        1
    );
}

fn check_values(
    e: &Endpoints,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    journal: OpenIec61850ArenaJournalBinding,
    item: &[u8],
    expected: [bool; 2],
) {
    let mut bytes = [0; 256];
    let n = encode_read_journal_into(
        234,
        BorrowedJournalQuery {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: item,
            },
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: None,
        },
        JournalLimits::default(),
        &mut bytes,
    )
    .unwrap();
    let reply = journal_api::exchange(
        e.server,
        e.server_length,
        e.model,
        e.model_length,
        driver,
        peer,
        &bytes[..n],
        journal,
    );
    let (_, page) = decode_read_journal_borrowed(&reply, JournalLimits::default()).unwrap();
    let values = page
        .entries
        .iter()
        .next()
        .unwrap()
        .variables
        .iter()
        .map(|v| v.value)
        .collect::<Vec<_>>();
    assert_eq!(values, expected.map(BorrowedData::Boolean));
}
