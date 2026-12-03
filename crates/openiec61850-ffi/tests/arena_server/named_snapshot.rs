//! Counted identity reuse protection and actual retained-list-driven native history.
use super::*;
use openiec61850_mms::journal::*;
#[test]
fn native_named_log_uses_retained_order_and_refuses_deleted_or_reused_definition_versions() {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut model_bytes, ml) = model_api::model();
    let model = model_bytes.as_mut_ptr().cast();
    let (mut logs, ll) = log_workspace();
    let log = logs.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_period(log, ll, 0, 5) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, ll, 0, 1, 0x48) }),
        0
    );
    let (mut history, jl) = journal_api::named_domain_journal(b"log");
    let journal = history.as_mut_ptr().cast();
    let (mut scratch, wl) = snapshots_api::workspace();
    let e = Endpoints {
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
        events: OpenIec61850ArenaEventStaging {
            arena: ptr::null_mut(),
            length: 0,
            bindings: ptr::null(),
            count: 0,
        },
    };
    let name = OpenIec61850ArenaListName {
        scope: 3,
        domain: ptr::null(),
        domain_length: 0,
        item: b"set".as_ptr(),
        item_length: 3,
    };
    let mut identity = OpenIec61850ArenaNamedListIdentity {
        namespace: 77,
        slot: 77,
        generation: 77,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_named_list_identity(model, ml, name, 11, &raw mut identity)
        }),
        6
    );
    assert_eq!(
        (identity.namespace, identity.slot, identity.generation),
        (77, 77, 77)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 0) }),
        1
    );
    for _ in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 515) }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 516) }),
        6
    );
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let list = ObjectName::AssociationSpecific(b"set");
    let names = [ObjectName::VmdSpecific(b"b"), ObjectName::VmdSpecific(b"a")];
    let mut bytes = [0; 512];
    let n = encode_define_named_variable_list_request_into(
        240,
        BorrowedNamedVariableList {
            name: list,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    decode_define_named_variable_list_response(&exchange(
        &e,
        &mut driver,
        &mut peer,
        &bytes[..n],
        4,
        false,
    ))
    .unwrap();
    decode_write_response_borrowed(&exchange(
        &e,
        &mut driver,
        &mut peer,
        &write(241, false),
        2,
        false,
    ))
    .unwrap();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_named_list_identity(model, ml, name, 12, &raw mut identity)
        }),
        6
    );
    assert_eq!(identity.namespace, 77);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_named_list_identity(model, ml, name, 11, &raw mut identity)
        }),
        0
    );
    assert_eq!((identity.namespace, identity.generation), (515, 1));
    let mut payload = [0xa5; 16];
    let mut shape = OpenIec61850ArenaDataSetPayload::default();
    let workspace = scratch.as_mut_ptr().cast();
    let mut copy = |owner, capacity| {
        no_alloc(|| unsafe {
            openiec61850_arena_model_copy_named_dataset_payload(
                model,
                ml,
                workspace,
                wl,
                identity,
                owner,
                payload.as_mut_ptr(),
                capacity,
                &raw mut shape,
            )
        })
    };
    assert_eq!(copy(12, 16), OPENIEC61850_STATUS_INVALID_STATE);
    assert_eq!(copy(11, 5), OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert_eq!((shape.bytes, shape.count), (6, 2));
    assert_eq!(payload, [0xa5; 16]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_copy_named_dataset_payload(
                model,
                ml,
                workspace,
                wl,
                identity,
                11,
                payload.as_mut_ptr(),
                payload.len(),
                &raw mut shape,
            )
        }),
        0
    );
    assert_eq!(&payload[..shape.bytes], &[0x83, 1, 0xff, 0x83, 1, 0]);
    assert_eq!(&payload[shape.bytes..], &[0xa5; 10]);
    #[cfg(feature = "caller-goose")]
    check_goose_dataset(
        (model, ml),
        (workspace, wl),
        identity,
        &payload[..shape.bytes],
    );

    let tags = [span(b"first"), span(b"second")];
    let mut j = journal_api::binding(journal, jl);
    j.record = OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(b"one"),
        time: span(&[0, 0, 0, 1]),
        tags: tags.as_ptr(),
        count: 2,
    };
    let mut input = OpenIec61850ArenaNamedLogSnapshot {
        identity,
        association: 11,
        snapshot: OpenIec61850ArenaLogSnapshot {
            arena: scratch.as_mut_ptr().cast(),
            length: wl,
            // No external mapping is read by this API, even when this ignored descriptor is invalid.
            members: model.cast(),
            count: usize::MAX,
            journal: j,
        },
    };
    let (mut lg_bytes, lg_length) = lcb_api::workspace_lg();
    let lg = lg_bytes.as_mut_ptr().cast();
    let endpoint = OpenIec61850ArenaLcbEndpoint {
        arena: lg,
        length: lg_length,
        log: OpenIec61850ArenaLogBinding {
            arena: log,
            length: ll,
            events: e.events,
        },
        domain: span(b"LD"),
        logical_node: span(b"LLN0"),
        name: span(b"events"),
        data_set: span(b"@set"),
        log_reference: span(b"LD/log"),
        policy: OpenIec61850ArenaServerRcbPolicy {
            association: OpenIec61850ArenaServerRcbAssociation {
                id: 11,
                generation: 1,
            },
            permissions: 0,
            has_error: 0,
            error_class: 0,
            error_value: 0,
        },
    };
    let mut out = 77;
    let mut stale = input;
    stale.identity.generation += 1;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_poll_named_snapshot(
                model,
                ml,
                log,
                ll,
                100,
                stale,
                &raw mut out,
            )
        }),
        6
    );
    stale = input;
    stale.association = 12;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_poll_named_snapshot(
                model,
                ml,
                log,
                ll,
                100,
                stale,
                &raw mut out,
            )
        }),
        6
    );
    assert_eq!(
        (out, log_state(log, ll).entries, log_state(log, ll).last_now),
        (77, 0, 0)
    );
    for bad in [
        OpenIec61850ArenaLcbEndpoint {
            data_set: span(b"@other"),
            ..endpoint
        },
        OpenIec61850ArenaLcbEndpoint {
            log_reference: span(b"LD/other"),
            ..endpoint
        },
    ] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_poll_named_snapshot(model, ml, bad, 100, input, &raw mut out)
            }),
            6
        );
    }
    let mut aliased = input;
    aliased.snapshot.journal.record.entry_id = OpenIec61850Bytes {
        data: lg.cast(),
        length: 1,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_poll_named_snapshot(
                model,
                ml,
                endpoint,
                100,
                aliased,
                &raw mut out,
            )
        }),
        1
    );
    let calls = driver.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_poll_named_snapshot(model, ml, endpoint, 5, input, &raw mut out)
        }),
        0
    );
    assert_eq!(driver.backend.calls, calls);
    assert_eq!(out, 1);
    // A pending six-octet record cannot make the existing four-octet history fit a new schema.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_metadata(
                lg,
                lg_length,
                OpenIec61850ArenaLcbMetadataConfig {
                    maximum_entry_id: 16,
                    includes_date: 1,
                    permissions: 0,
                },
            )
        }),
        0
    );
    let mut incompatible = input;
    incompatible.snapshot.journal.record.entry_id = span(b"candidate");
    incompatible.snapshot.journal.record.time = span(&[0, 0, 0, 1, 0, 1]);
    out = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_poll_named_snapshot(
                model,
                ml,
                endpoint,
                100,
                incompatible,
                &raw mut out,
            )
        }),
        6
    );
    assert_eq!(
        (
            out,
            log_state(log, ll).last_now,
            journal_api::usage(journal, jl)
        ),
        (77, 5, 1)
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_service_metadata(
                lg,
                lg_length,
                OpenIec61850ArenaLcbMetadataConfig {
                    maximum_entry_id: 0,
                    includes_date: 0,
                    permissions: 0,
                },
            )
        }),
        0
    );
    let n = encode_read_journal_into(
        242,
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
        &mut bytes,
    )
    .unwrap();
    let reply = journal_api::exchange(
        server,
        sl,
        model,
        ml,
        &mut driver,
        &mut peer,
        &bytes[..n],
        j,
    );
    let (_, page) = decode_read_journal_borrowed(&reply, JournalLimits::default()).unwrap();
    assert_eq!(
        page.entries
            .iter()
            .next()
            .unwrap()
            .variables
            .iter()
            .map(|value| value.value)
            .collect::<Vec<_>>(),
        [BorrowedData::Boolean(true), BorrowedData::Boolean(false)]
    );
    let n = encode_delete_named_variable_list_request_into(
        243,
        BorrowedDeleteNamedVariableListRequest {
            scope: DeleteScope::Specific,
            names: BorrowedObjectNames::from_slice(&[list]),
            domain: None,
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    decode_delete_named_variable_list_response(&exchange(
        &e,
        &mut driver,
        &mut peer,
        &bytes[..n],
        8,
        false,
    ))
    .unwrap();
    out = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_poll_named_snapshot(
                model,
                ml,
                log,
                ll,
                100,
                input,
                &raw mut out,
            )
        }),
        6
    );
    let n = encode_define_named_variable_list_request_into(
        244,
        BorrowedNamedVariableList {
            name: list,
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    decode_define_named_variable_list_response(&exchange(
        &e,
        &mut driver,
        &mut peer,
        &bytes[..n],
        4,
        false,
    ))
    .unwrap();
    let mut replacement = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_named_list_identity(model, ml, name, 11, &raw mut replacement)
        }),
        0
    );
    assert_eq!(
        (replacement.slot, replacement.generation),
        (identity.slot, 2)
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_poll_named_snapshot(
                model,
                ml,
                log,
                ll,
                100,
                input,
                &raw mut out,
            )
        }),
        6
    );
    assert_eq!((out, log_state(log, ll).last_now), (77, 5));
    input.identity = replacement;
    input.snapshot.journal.record.entry_id = span(b"two");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_poll_named_snapshot(model, ml, endpoint, 10, input, &raw mut out)
        }),
        0
    );
    assert_eq!(journal_api::usage(journal, jl), 2);
    assert_eq!(log_state(log, ll).entries, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_poll_named_snapshot(
                model,
                ml,
                log,
                ll,
                10,
                input,
                model.cast(),
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_lcb_service_deinit(lg, lg_length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_deinit(log, ll) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_journal_store_deinit(journal, jl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_snapshot_reports_deinit(input.snapshot.arena, wl)
        }),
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

#[cfg(feature = "caller-goose")]
fn check_goose_dataset(
    (model, model_length): (*mut core::ffi::c_void, usize),
    (workspace, workspace_length): (*mut core::ffi::c_void, usize),
    identity: OpenIec61850ArenaNamedListIdentity,
    expected: &[u8],
) {
    let mut layout = OpenIec61850GooseArenaLayout::default();
    assert_eq!(
        unsafe { openiec61850_goose_arena_retained_layout(&raw mut layout) },
        0
    );
    let mut memory = [0u64; 512];
    assert!(layout.bytes <= core::mem::size_of_val(&memory));
    assert!(layout.alignment <= core::mem::align_of_val(&memory));
    let goose = memory.as_mut_ptr().cast();
    let config = OpenIec61850GooseArenaConfig {
        abi_version: 1,
        mode: 0,
        configuration_revision: 7,
        minimum_interval_ms: 1,
        maximum_interval_ms: 50,
        time_allowed_to_live_multiplier: 2,
        simulation: 0,
        needs_commissioning: 0,
        interval_count: 0,
        intervals_ms: [0; 32],
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_goose_arena_retained_init(goose, layout.bytes, config, 0)
        }),
        0
    );
    let source = OpenIec61850ArenaGooseDataSet {
        workspace,
        workspace_length,
        identity,
        association: 11,
        timestamp: [0, 0, 0, 7, 0, 0, 0, 0],
    };
    let prepare = |source, out| {
        no_alloc(|| unsafe {
            openiec61850_arena_model_prepare_goose_dataset(
                model,
                model_length,
                goose,
                layout.bytes,
                0,
                0,
                source,
                out,
            )
        })
    };
    let mut prepared = OpenIec61850GooseArenaResult::default();
    assert_eq!(prepare(source, &raw mut prepared), 0);
    assert_eq!(
        (
            prepared.due,
            prepared.state_number,
            prepared.sequence_number
        ),
        (1, 1, 0)
    );
    let mut stale = source;
    stale.identity.generation += 1;
    let mut retry = OpenIec61850GooseArenaResult::default();
    assert_eq!(prepare(stale, &raw mut retry), 0);
    assert_eq!(retry, prepared);
    let frame = OpenIec61850GoosePublishFrame {
        destination: [1, 12, 205, 1, 0, 1],
        source: [2, 0, 0, 0, 0, 1],
        app_id: 1,
        has_vlan: 0,
        vlan_priority: 0,
        vlan_drop_eligible: 0,
        vlan_id: 0,
        control_block_reference: span(b"LD/LLN0$GO$g"),
        data_set: span(b"LD/LLN0$set"),
        goose_id: span(&[]),
        has_goose_id: 0,
        timestamp: [0; 8],
        data_entry_count: 0,
        all_data: span(&[]),
    };
    let mut scratch = [0; OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS];
    let mut wire = [0; 1522];
    let mut length = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_goose_arena_encode_frame(
                goose,
                layout.bytes,
                prepared.ticket,
                frame,
                scratch.as_mut_ptr(),
                scratch.len(),
                wire.as_mut_ptr(),
                wire.len(),
                &raw mut length,
            )
        }),
        0
    );
    let limits = OpenIec61850GooseDecodeConfig {
        max_frame_octets: 1522,
        max_apdu_octets: 1492,
        max_string_octets: 256,
        max_entries: 256,
        max_data_octets: 1400,
    };
    let mut entries = [OpenIec61850GooseData::default(); 2];
    let mut decoded = OpenIec61850GooseFrame::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_goose_decode_frame(
                limits,
                wire.as_ptr(),
                length,
                entries.as_mut_ptr(),
                entries.len(),
                &raw mut decoded,
            )
        }),
        0
    );
    let offset = decoded.all_data.offset;
    assert_eq!(&wire[offset..offset + decoded.all_data.length], expected);
    assert_eq!(decoded.timestamp, source.timestamp);
    assert_eq!(
        unsafe { openiec61850_goose_arena_commit(goose, layout.bytes, prepared.ticket, 1) },
        0
    );
    assert_eq!(
        prepare(stale, &raw mut retry),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(retry, prepared);
    assert_eq!(
        unsafe { openiec61850_goose_arena_deinit(goose, layout.bytes) },
        0
    );
    check_bound_goose_dataset(
        (model, model_length),
        (goose, layout.bytes),
        &config,
        source,
    );
}

#[cfg(feature = "caller-goose")]
fn check_bound_goose_dataset(
    (model, model_length): (*mut core::ffi::c_void, usize),
    (goose, goose_length): (*mut core::ffi::c_void, usize),
    config: &OpenIec61850GooseArenaConfig,
    source: OpenIec61850ArenaGooseDataSet,
) {
    let bind = |source: OpenIec61850ArenaGooseDataSet| {
        no_alloc(|| unsafe {
            openiec61850_arena_model_bind_goose_dataset(
                model,
                model_length,
                goose,
                goose_length,
                source.identity,
                source.association,
            )
        })
    };
    let prepare = |source, out| {
        no_alloc(|| unsafe {
            openiec61850_arena_model_prepare_goose_dataset(
                model,
                model_length,
                goose,
                goose_length,
                0,
                0,
                source,
                out,
            )
        })
    };
    assert_eq!(
        unsafe { openiec61850_goose_arena_retained_init(goose, goose_length, *config, 0) },
        0
    );
    let mut stale = source;
    stale.identity.generation += 1;
    assert_eq!(bind(stale), OPENIEC61850_STATUS_INVALID_STATE);
    assert_eq!(bind(source), 0);
    let mut prepared = OpenIec61850GooseArenaResult::default();
    assert_eq!(prepare(source, &raw mut prepared), 0);
    assert_eq!(bind(source), 0);
    let mut wrong_owner = source;
    wrong_owner.association += 1;
    let mut retry = OpenIec61850GooseArenaResult::default();
    assert_eq!(
        prepare(wrong_owner, &raw mut retry),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        prepare(stale, &raw mut retry),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let sample = OpenIec61850GoosePayload {
        data: span(&[]),
        count: 0,
        timestamp: [0; 8],
    };
    assert_eq!(
        unsafe {
            openiec61850_goose_arena_prepare_retained(
                goose,
                goose_length,
                0,
                0,
                sample,
                &raw mut retry,
            )
        },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(retry, OpenIec61850GooseArenaResult::default());
    assert_eq!(prepare(source, &raw mut retry), 0);
    assert_eq!(retry, prepared);
    assert_eq!(
        unsafe { openiec61850_goose_arena_deinit(goose, goose_length) },
        0
    );
}
