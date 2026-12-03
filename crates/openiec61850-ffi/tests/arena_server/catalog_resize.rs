//! Original capacity grows and shrinks without losing retained journal routes or producer state.
#![allow(
    clippy::too_many_lines,
    reason = "Retain original catalog, three journals and control through growth, retention refusal and valid shrink"
)]
use super::*;
use openiec61850_mms::journal::*;
fn state(arena: *mut c_void, length: usize) -> OpenIec61850ArenaLcbCatalogState {
    let mut out = OpenIec61850ArenaLcbCatalogState::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_state(arena, length, &raw mut out) }),
        0
    );
    out
}
#[test]
fn native_catalog_growth_shrink_retains_original_histories_and_refuses_stale_dimensions() {
    let xml = include_str!("../../../openiec61850-scl/tests/fixtures/server/caller_data_set.icd")
        .replace("GRID", "LD");
    let plan = scl_plan::create(xml.as_bytes());
    let (mut memory, ml) = scl_plan::model(plan, false);
    let model = memory.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 1701) },
        0
    );
    let mut identity = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_install_scl_data_set_plan(model, ml, plan, &raw mut identity)
        }),
        0
    );
    unsafe {
        openiec61850_scl_data_set_plan_destroy(plan);
    }
    let (mut work_bytes, wl) = super::reconfiguration::workspace();
    let work = work_bytes.as_mut_ptr().cast();
    let (mut first, fl) = journal_api::named_domain_journal(b"LLN0$first");
    let f = first.as_mut_ptr().cast();
    let (mut second, sl) = journal_api::named_domain_journal(b"LLN0$second");
    let s = second.as_mut_ptr().cast();
    let (mut third, tl) = journal_api::named_domain_journal(b"LLN0$third");
    let t = third.as_mut_ptr().cast();
    let (mut logs, ll) = log_workspace();
    let log = logs.as_mut_ptr().cast();
    let (mut lg, gl) = lcb_api::workspace_lg();
    let (mut scratch, scratch_length) = snapshots_api::workspace();
    let snapshot = scratch.as_mut_ptr().cast();
    let (mut event_memory, event_length) = workspace();
    let events = OpenIec61850ArenaEventStaging {
        arena: event_memory.as_mut_ptr().cast(),
        length: event_length,
        bindings: ptr::null(),
        count: 0,
    };
    let tags = [span(b"level"), span(b"state")];
    let metadata = OpenIec61850ArenaLcbMetadataConfig {
        maximum_entry_id: 0,
        includes_date: 0,
        permissions: 0,
    };
    let configs = [
        b"LD/LLN0$first".as_slice(),
        b"LD/LLN0$second",
        b"LD/LLN0$third",
    ]
    .map(|name| OpenIec61850ArenaLcbDestinationConfig {
        data_set: span(b"LD/LLN0$events"),
        log_reference: span(name),
        members: 2,
        metadata,
    });
    let mut inputs = [(f, fl), (s, sl), (t, tl)].map(|(arena, length)| {
        let mut journal = journal_api::binding(arena, length);
        journal.record = OpenIec61850ArenaJournalRecordInput {
            present: 1,
            time_key: 1,
            entry_id: span(b"one"),
            time: span(&[0, 0, 0, 1]),
            tags: tags.as_ptr(),
            count: 2,
        };
        OpenIec61850ArenaLcbDestinationInput { journal, events }
    });
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_catalog_capacity_layout(3, &raw mut layout) }),
        0
    );
    let mut catalog_bytes = vec![0u128; layout.bytes.div_ceil(16)];
    let c = catalog_bytes.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_capacity_init(c, layout.bytes, 3, configs.as_ptr(), 1, 0)
        }),
        0
    );
    assert_eq!(
        (
            state(c, layout.bytes).count,
            state(c, layout.bytes).capacity
        ),
        (1, 3)
    );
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
        data_set: span(&[]),
        log_reference: span(&[]),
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
    let mut catalog = OpenIec61850ArenaLcbCatalog {
        arena: c,
        length: layout.bytes,
        inputs: inputs.as_ptr(),
        count: 1,
    };
    let snapshot_input = |journal| OpenIec61850ArenaNamedLogSnapshot {
        identity,
        association: 11,
        snapshot: OpenIec61850ArenaLogSnapshot {
            arena: snapshot,
            length: scratch_length,
            members: ptr::null(),
            count: 0,
            journal,
        },
    };
    assert_eq!(
        unsafe { openiec61850_arena_log_control_period(log, ll, 0, 5) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_log_control_configure(log, ll, 0, 1, 8) },
        0
    );
    let mut recorded = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                catalog,
                5,
                snapshot_input(inputs[0].journal),
                &raw mut recorded,
            )
        }),
        0
    );
    assert_eq!((recorded, journal_api::usage(f, fl)), (1, 1));
    assert_eq!(
        unsafe { openiec61850_arena_log_control_configure(log, ll, 6, 0, 8) },
        0
    );
    let good = [
        OpenIec61850ArenaLogCommand { kind: 3, value: 5 },
        OpenIec61850ArenaLogCommand { kind: 1, value: 1 },
    ];
    let bad = [good[1], good[0]];
    let mut output = OpenIec61850ArenaNamedListIdentity {
        generation: 77,
        ..identity
    };
    let base = OpenIec61850ArenaReconfiguration {
        updates: ptr::null(),
        update_count: 0,
        controls: ptr::null(),
        control_count: 1,
        definition_identities: ptr::null_mut(),
        control_identities: &raw mut output,
    };
    let control = OpenIec61850ArenaLcbReconfiguration {
        endpoint,
        catalog,
        entries: configs.as_ptr(),
        inputs: inputs.as_ptr(),
        selected: 2,
        expected: identity,
        definition_update: usize::MAX,
        commands: good.as_ptr(),
        command_count: 2,
    };
    let joint = |control| OpenIec61850ArenaProducerReconfiguration {
        definitions: OpenIec61850ArenaReconfiguration {
            controls: control,
            ..base
        },
        reports: ptr::null(),
        report_count: 0,
        report_identities: ptr::null_mut(),
    };
    let counts = [3usize];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_resize_catalogs(
                work,
                wl,
                model,
                ml,
                100,
                joint(&raw const control),
                work.cast(),
            )
        }),
        1
    );
    let four = [configs[0], configs[1], configs[2], configs[1]];
    let four_inputs = [inputs[0], inputs[1], inputs[2], inputs[1]];
    let excess = OpenIec61850ArenaLcbReconfiguration {
        entries: four.as_ptr(),
        inputs: four_inputs.as_ptr(),
        ..control
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_resize_catalogs(
                work,
                wl,
                model,
                ml,
                100,
                joint(&raw const excess),
                [4usize].as_ptr(),
            )
        }),
        4
    );
    let refused = OpenIec61850ArenaLcbReconfiguration {
        commands: bad.as_ptr(),
        ..control
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_resize_catalogs(
                work,
                wl,
                model,
                ml,
                100,
                joint(&raw const refused),
                counts.as_ptr(),
            )
        }),
        6
    );
    assert_eq!(
        (
            state(c, layout.bytes).count,
            state(c, layout.bytes).selected,
            output.generation,
            log_state(log, ll).entries
        ),
        (1, 0, 77, 1)
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_resize_catalogs(
                work,
                wl,
                model,
                ml,
                10,
                joint(&raw const control),
                counts.as_ptr(),
            )
        }),
        0
    );
    assert_eq!(
        (
            state(c, layout.bytes).count,
            state(c, layout.bytes).selected,
            output.generation
        ),
        (3, 2, identity.generation)
    );
    recorded = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                catalog,
                100,
                snapshot_input(inputs[2].journal),
                &raw mut recorded,
            )
        }),
        1
    );
    assert_eq!(recorded, 77);
    catalog.count = 3;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                catalog,
                15,
                snapshot_input(inputs[2].journal),
                &raw mut recorded,
            )
        }),
        0
    );
    assert_eq!(
        (
            recorded,
            journal_api::usage(f, fl),
            journal_api::usage(t, tl),
            log_state(log, ll).entries
        ),
        (1, 1, 1, 2)
    );
    // ReadJournal must still find the unselected original retained history through the grown catalog.
    read_old_history(model, ml, endpoint, catalog);
    assert_eq!(
        unsafe { openiec61850_arena_log_control_configure(log, ll, 16, 0, 8) },
        0
    );
    let shrunk = OpenIec61850ArenaLcbReconfiguration {
        catalog,
        entries: &raw const configs[2],
        inputs: &raw const inputs[2],
        selected: 0,
        ..control
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_resize_catalogs(
                work,
                wl,
                model,
                ml,
                100,
                joint(&raw const shrunk),
                [1usize].as_ptr(),
            )
        }),
        6
    );
    assert_eq!(
        (
            state(c, layout.bytes).count,
            state(c, layout.bytes).selected,
            log_state(log, ll).entries
        ),
        (3, 2, 2)
    );
    let mut removed = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_remove_oldest(f, fl, 1, &raw mut removed)
        }),
        0
    );
    assert_eq!(removed, 1);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_resize_catalogs(
                work,
                wl,
                model,
                ml,
                17,
                joint(&raw const shrunk),
                [1usize].as_ptr(),
            )
        }),
        0
    );
    assert_eq!(
        (
            state(c, layout.bytes).count,
            state(c, layout.bytes).capacity,
            state(c, layout.bytes).selected
        ),
        (1, 3, 0)
    );
    inputs[2].journal.record.entry_id = span(b"two");
    inputs[2].journal.record.time_key = 2;
    inputs[2].journal.record.time = span(&[0, 0, 0, 2]);
    catalog.count = 1;
    catalog.inputs = &raw const inputs[2];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                catalog,
                22,
                snapshot_input(inputs[2].journal),
                &raw mut recorded,
            )
        }),
        0
    );
    assert_eq!(
        (journal_api::usage(t, tl), log_state(log, ll).entries),
        (2, 3)
    );
    assert_eq!(
        unsafe { openiec61850_arena_lcb_catalog_deinit(c, layout.bytes) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_snapshot_reports_deinit(snapshot, scratch_length) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_lcb_service_deinit(endpoint.arena, endpoint.length) },
        0
    );
    assert_eq!(unsafe { openiec61850_arena_log_control_deinit(log, ll) }, 0);
    assert_eq!(
        unsafe { openiec61850_arena_events_deinit(events.arena, events.length) },
        0
    );
    for (arena, length) in [(f, fl), (s, sl), (t, tl)] {
        assert_eq!(
            unsafe { openiec61850_arena_journal_store_deinit(arena, length) },
            0
        );
    }
    assert_eq!(
        unsafe { openiec61850_arena_reconfiguration_deinit(work, wl) },
        0
    );
    assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
}
fn read_old_history(
    model: *mut c_void,
    ml: usize,
    endpoint: OpenIec61850ArenaLcbEndpoint,
    catalog: OpenIec61850ArenaLcbCatalog,
) {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let mut bytes = [0; 256];
    let n = encode_read_journal_into(
        251,
        BorrowedJournalQuery {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$first",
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
    peer.queue_data::<Infallible>(&bytes[..n]).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, sl, &mut driver, 2);
    let policy = OpenIec61850ArenaModelPolicy {
        association: 11,
        permissions: 7,
        has_error: 1,
        error_class: 7,
        error_value: 3,
        ..Default::default()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_lcb_catalog_model(
                server, sl, 1, model, ml, policy, endpoint, catalog,
            )
        }),
        0
    );
    let mut wire = drain_server(server, sl, &mut driver);
    let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
        panic!("expected journal response");
    };
    let (_, page) = decode_read_journal_borrowed(reply, JournalLimits::default()).unwrap();
    assert_eq!(page.entries.iter().count(), 1);
    assert_eq!(unsafe { openiec61850_arena_server_deinit(server, sl) }, 0);
}
