//! Original native owners, late refusal, retained routes and post-commit named polling.
#![allow(
    clippy::too_many_lines,
    reason = "Keep native owner allocations and all transient C descriptors alive through atomic refusal, retry and publication"
)]
use super::*;

fn config() -> OpenIec61850ArenaReconfigurationConfig {
    OpenIec61850ArenaReconfigurationConfig {
        maximum_updates: 2,
        maximum_controls: 2,
        maximum_catalog_entries: 4,
        maximum_definition_bytes: 512,
        maximum_commands: 3,
    }
}
pub(super) fn workspace() -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_layout(config(), &raw mut layout)
        }),
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_init(
                memory.as_mut_ptr().cast(),
                layout.bytes,
                config(),
            )
        }),
        0
    );
    (memory, layout.bytes)
}
#[cfg(feature = "hosted")]
fn source() -> *mut OpenIec61850SclDataSetPlan {
    let xml = include_str!("../../../openiec61850-scl/tests/fixtures/server/caller_data_set.icd")
        .replace("GRID", "LD");
    scl_plan::create(xml.as_bytes())
}
fn request() -> OpenIec61850ArenaReconfiguration {
    OpenIec61850ArenaReconfiguration {
        updates: ptr::null(),
        update_count: 0,
        controls: ptr::null(),
        control_count: 0,
        definition_identities: ptr::null_mut(),
        control_identities: ptr::null_mut(),
    }
}
fn create(plan: *mut OpenIec61850SclDataSetPlan) -> OpenIec61850ArenaNamedListUpdate {
    OpenIec61850ArenaNamedListUpdate {
        kind: 1,
        expected: OpenIec61850ArenaNamedListIdentity::default(),
        association: 11,
        has_owner: 0,
        owner: 0,
        deletable: 0,
        plan,
        definition: OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        },
    }
}
#[test]
#[cfg(feature = "hosted")]
fn native_reconfiguration_workspace_and_definition_transactions_are_reusable() {
    let plan = source();
    let (mut memory, ml) = scl_plan::model(plan, false);
    let model = memory.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 1401) }),
        0
    );
    let (mut work, wl) = workspace();
    let w = work.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_reconfiguration_init(w, wl, config()) }),
        6
    );
    let mut id = OpenIec61850ArenaNamedListIdentity {
        namespace: 77,
        slot: 77,
        generation: 77,
    };
    let update = create(plan);
    let r = OpenIec61850ArenaReconfiguration {
        updates: &raw const update,
        update_count: 1,
        definition_identities: &raw mut id,
        ..request()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit(
                w,
                wl,
                model,
                ml,
                0,
                OpenIec61850ArenaReconfiguration {
                    definition_identities: model.cast(),
                    ..r
                },
            )
        }),
        1
    );
    assert_eq!(id.generation, 77);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_reconfiguration_commit(w, wl, model, ml, 0, r) }),
        0
    );
    assert_eq!((id.namespace, id.slot, id.generation), (1401, 0, 1));
    let old = id;
    let wire = scl_plan::copy(plan, 1, 0);
    let replacement = OpenIec61850ArenaNamedListUpdate {
        kind: 2,
        expected: old,
        plan: ptr::null(),
        definition: span(&wire),
        ..update
    };
    let replace = OpenIec61850ArenaReconfiguration {
        updates: &raw const replacement,
        ..r
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit(w, wl, model, ml, 0, replace)
        }),
        0
    );
    assert_eq!(id.generation, 2);
    assert_ne!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit(w, wl, model, ml, 0, replace)
        }),
        0
    );
    assert_eq!(id.generation, 2);
    let removal = OpenIec61850ArenaNamedListUpdate {
        kind: 3,
        expected: id,
        plan: ptr::null(),
        ..update
    };
    let operations = [removal, update];
    let mut outputs = [old; 2];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit(
                w,
                wl,
                model,
                ml,
                0,
                OpenIec61850ArenaReconfiguration {
                    updates: operations.as_ptr(),
                    update_count: 2,
                    definition_identities: outputs.as_mut_ptr(),
                    ..request()
                },
            )
        }),
        0
    );
    assert_eq!(outputs[0].generation, 0);
    assert!(outputs[1].generation > 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit(w, wl, model, ml, 0, request())
        }),
        0
    );
    no_alloc(|| unsafe { openiec61850_scl_data_set_plan_destroy(plan) });
    scl_plan::check_catalog_history(model, ml, outputs[1]);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_reconfiguration_deinit(w, wl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
}

#[test]
#[cfg(feature = "hosted")]
fn native_multi_lcb_reconfiguration_preserves_histories_and_retries_after_late_refusal() {
    let plan = source();
    let (mut memory, ml) = scl_plan::model(plan, false);
    let model = memory.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 1402) }),
        0
    );
    let mut original = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_install_scl_data_set_plan(model, ml, plan, &raw mut original)
        }),
        0
    );
    let (mut work, wl) = workspace();
    let w = work.as_mut_ptr().cast();
    let (mut first, fl) = journal_api::named_domain_journal(b"LLN0$first");
    let (mut second, sl) = journal_api::named_domain_journal(b"LLN0$second");
    let first_store = first.as_mut_ptr().cast();
    let second_store = second.as_mut_ptr().cast();
    let events = OpenIec61850ArenaEventStaging {
        arena: ptr::null_mut(),
        length: 0,
        bindings: ptr::null(),
        count: 0,
    };
    let metadata = OpenIec61850ArenaLcbMetadataConfig {
        maximum_entry_id: 0,
        includes_date: 0,
        permissions: 0,
    };
    let entries = [
        OpenIec61850ArenaLcbDestinationConfig {
            data_set: span(b"LD/LLN0$events"),
            log_reference: span(b"LD/LLN0$first"),
            members: 2,
            metadata,
        },
        OpenIec61850ArenaLcbDestinationConfig {
            data_set: span(b"LD/LLN0$events"),
            log_reference: span(b"LD/LLN0$second"),
            members: 2,
            metadata,
        },
    ];
    let tags = [span(b"level"), span(b"state")];
    let mut inputs = [
        OpenIec61850ArenaLcbDestinationInput {
            journal: journal_api::binding(first_store, fl),
            events,
        },
        OpenIec61850ArenaLcbDestinationInput {
            journal: journal_api::binding(second_store, sl),
            events,
        },
    ];
    for item in &mut inputs {
        item.journal.record = OpenIec61850ArenaJournalRecordInput {
            present: 1,
            time_key: 1,
            entry_id: span(b"one"),
            time: span(&[0, 0, 0, 1]),
            tags: tags.as_ptr(),
            count: 2,
        };
    }
    let (mut logs1, ll) = log_workspace();
    let (mut logs2, l2) = log_workspace();
    let (mut lg1, gl) = lcb_api::workspace_lg();
    let (mut lg2, g2) = lcb_api::workspace_lg();
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_lcb_catalog_layout(2, &raw mut layout) },
        0
    );
    let mut catalogs = [
        vec![0u128; layout.bytes.div_ceil(16)],
        vec![0u128; layout.bytes.div_ceil(16)],
    ];
    for bytes in &mut catalogs {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_lcb_catalog_init(
                    bytes.as_mut_ptr().cast(),
                    layout.bytes,
                    entries.as_ptr(),
                    2,
                    0,
                )
            }),
            0
        );
    }
    let policy = OpenIec61850ArenaServerRcbPolicy {
        association: OpenIec61850ArenaServerRcbAssociation {
            id: 11,
            generation: 1,
        },
        permissions: 7,
        has_error: 0,
        error_class: 0,
        error_value: 0,
    };
    let endpoint = OpenIec61850ArenaLcbEndpoint {
        arena: lg1.as_mut_ptr().cast(),
        length: gl,
        log: OpenIec61850ArenaLogBinding {
            arena: logs1.as_mut_ptr().cast(),
            length: ll,
            events,
        },
        domain: span(b"LD"),
        logical_node: span(b"LLN0"),
        name: span(b"one"),
        data_set: span(&[]),
        log_reference: span(&[]),
        policy,
    };
    let other = OpenIec61850ArenaLcbEndpoint {
        arena: lg2.as_mut_ptr().cast(),
        length: g2,
        log: OpenIec61850ArenaLogBinding {
            arena: logs2.as_mut_ptr().cast(),
            length: l2,
            events,
        },
        name: span(b"two"),
        ..endpoint
    };
    let commands = [
        OpenIec61850ArenaLogCommand { kind: 3, value: 5 },
        OpenIec61850ArenaLogCommand { kind: 2, value: 8 },
        OpenIec61850ArenaLogCommand { kind: 1, value: 1 },
    ];
    let overflow = [
        OpenIec61850ArenaLogCommand { kind: 3, value: 20 },
        commands[1],
        commands[2],
    ];
    let mut controls = [
        OpenIec61850ArenaLcbReconfiguration {
            endpoint,
            catalog: OpenIec61850ArenaLcbCatalog {
                arena: catalogs[0].as_mut_ptr().cast(),
                length: layout.bytes,
                inputs: inputs.as_ptr(),
                count: 2,
            },
            entries: entries.as_ptr(),
            inputs: inputs.as_ptr(),
            selected: 1,
            expected: original,
            definition_update: 0,
            commands: commands.as_ptr(),
            command_count: 3,
        },
        OpenIec61850ArenaLcbReconfiguration {
            endpoint: other,
            catalog: OpenIec61850ArenaLcbCatalog {
                arena: catalogs[1].as_mut_ptr().cast(),
                length: layout.bytes,
                inputs: inputs.as_ptr(),
                count: 2,
            },
            entries: entries.as_ptr(),
            inputs: inputs.as_ptr(),
            selected: 1,
            expected: original,
            definition_update: 0,
            commands: overflow.as_ptr(),
            command_count: 3,
        },
    ];
    let update = OpenIec61850ArenaNamedListUpdate {
        kind: 2,
        expected: original,
        ..create(plan)
    };
    let mut definition = original;
    let mut ids = [original; 2];
    let r = OpenIec61850ArenaReconfiguration {
        updates: &raw const update,
        update_count: 1,
        controls: controls.as_ptr(),
        control_count: 2,
        definition_identities: &raw mut definition,
        control_identities: ids.as_mut_ptr(),
    };
    let (mut report_bytes, report_length) =
        super::producer_reconfiguration::rcb(1, b"LD/LLN0$events");
    let report_arena = report_bytes.as_mut_ptr().cast();
    let mut report_queue = snapshots_api::queue(2);
    let report_q = report_queue.region();
    let report_refs = super::super::super::members();
    let report_commands = [OpenIec61850ArenaServerRcbCommand { kind: 2, value: 1 }];
    let report = OpenIec61850ArenaRcbReconfiguration {
        arena: report_arena,
        length: report_length,
        outbox: report_q,
        binding: OpenIec61850ArenaServerRcbBinding {
            data_set: span(b"LD/LLN0$events"),
            ..super::super::super::binding()
        },
        members: report_refs.as_ptr(),
        count: 2,
        options: [4, 0],
        configuration_revision: 2,
        expected: original,
        definition_update: 0,
        association: OpenIec61850ArenaServerRcbAssociation {
            id: 11,
            generation: 1,
        },
        commands: report_commands.as_ptr(),
        command_count: 1,
    };
    let mut report_id = original;
    let joint = OpenIec61850ArenaProducerReconfiguration {
        definitions: r,
        reports: &raw const report,
        report_count: 1,
        report_identities: &raw mut report_id,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit_producers(
                w,
                wl,
                model,
                ml,
                u64::MAX - 10,
                joint,
            )
        }),
        6
    );
    assert_eq!(definition.generation, original.generation);
    assert_eq!(report_id.generation, original.generation);
    assert_eq!(
        super::producer_reconfiguration::info(report_arena, report_length).enabled,
        0
    );
    for control in &controls {
        assert_eq!(
            lcb_catalog_api::selected(control.catalog.arena, control.catalog.length),
            0
        );
        assert_eq!(
            log_state(control.endpoint.log.arena, control.endpoint.log.length).enabled,
            0
        );
    }
    controls[1].commands = commands.as_ptr();
    // An output overlapping a used descriptor must be rejected without changing it.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit(
                w,
                wl,
                model,
                ml,
                10,
                OpenIec61850ArenaReconfiguration {
                    control_identities: controls.as_mut_ptr().cast(),
                    ..r
                },
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit_producers(w, wl, model, ml, 10, joint)
        }),
        0
    );
    assert_eq!(definition.generation, original.generation + 1);
    assert_eq!(report_id.generation, definition.generation);
    assert_eq!(
        (
            super::producer_reconfiguration::info(report_arena, report_length).enabled,
            super::producer_reconfiguration::info(report_arena, report_length).sequence
        ),
        (1, 9)
    );
    for (control, id) in controls.iter().zip(ids) {
        assert_eq!(id.generation, definition.generation);
        assert_eq!(
            lcb_catalog_api::selected(control.catalog.arena, control.catalog.length),
            1
        );
        assert_eq!(
            log_state(control.endpoint.log.arena, control.endpoint.log.length).enabled,
            1
        );
    }
    no_alloc(|| unsafe { openiec61850_scl_data_set_plan_destroy(plan) });
    assert_eq!(
        unsafe { openiec61850_arena_server_rcb_deinit(report_arena, report_length) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_report_outbox_deinit(report_q.arena, report_q.length) },
        0
    );
    let (mut scratch, scratch_len) = snapshots_api::workspace();
    let input = OpenIec61850ArenaNamedLogSnapshot {
        identity: definition,
        association: 11,
        snapshot: OpenIec61850ArenaLogSnapshot {
            arena: scratch.as_mut_ptr().cast(),
            length: scratch_len,
            members: ptr::null(),
            count: 0,
            journal: inputs[1].journal,
        },
    };
    let mut appended = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_lcb_catalog_poll_named_snapshot(
                model,
                ml,
                endpoint,
                controls[0].catalog,
                15,
                input,
                &raw mut appended,
            )
        }),
        0
    );
    assert_eq!(
        (
            appended,
            journal_api::usage(first_store, fl),
            journal_api::usage(second_store, sl)
        ),
        (1, 0, 1)
    );
    // A nonempty old destination must remain in the catalog even after switching away.
    assert_eq!(
        unsafe { openiec61850_arena_log_control_configure(endpoint.log.arena, ll, 16, 0, 8) },
        0
    );
    let (mut third, tl) = journal_api::named_domain_journal(b"LLN0$third");
    let third_store = third.as_mut_ptr().cast();
    let removed_route = [
        entries[0],
        OpenIec61850ArenaLcbDestinationConfig {
            log_reference: span(b"LD/LLN0$third"),
            ..entries[1]
        },
    ];
    let removed_inputs = [
        inputs[0],
        OpenIec61850ArenaLcbDestinationInput {
            journal: journal_api::binding(third_store, tl),
            events,
        },
    ];
    let bad = OpenIec61850ArenaLcbReconfiguration {
        entries: removed_route.as_ptr(),
        inputs: removed_inputs.as_ptr(),
        selected: 0,
        expected: definition,
        definition_update: usize::MAX,
        commands: ptr::null(),
        command_count: 0,
        ..controls[0]
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit(
                w,
                wl,
                model,
                ml,
                17,
                OpenIec61850ArenaReconfiguration {
                    updates: ptr::null(),
                    update_count: 0,
                    controls: &raw const bad,
                    control_count: 1,
                    ..r
                },
            )
        }),
        6
    );
    assert_eq!(
        lcb_catalog_api::selected(bad.catalog.arena, bad.catalog.length),
        1
    );
    assert_eq!(journal_api::usage(second_store, sl), 1);
    let retained = OpenIec61850ArenaLcbReconfiguration {
        entries: entries.as_ptr(),
        inputs: inputs.as_ptr(),
        ..bad
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit(
                w,
                wl,
                model,
                ml,
                17,
                OpenIec61850ArenaReconfiguration {
                    updates: ptr::null(),
                    update_count: 0,
                    controls: &raw const retained,
                    control_count: 1,
                    ..r
                },
            )
        }),
        0
    );
    assert_eq!(
        lcb_catalog_api::selected(retained.catalog.arena, retained.catalog.length),
        0
    );
    assert_eq!(journal_api::usage(second_store, sl), 1);
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_deinit(third_store, tl) },
        0
    );
    assert_eq!(
        unsafe {
            openiec61850_arena_snapshot_reports_deinit(scratch.as_mut_ptr().cast(), scratch_len)
        },
        0
    );
    for item in controls {
        assert_eq!(
            unsafe {
                openiec61850_arena_lcb_catalog_deinit(item.catalog.arena, item.catalog.length)
            },
            0
        );
        assert_eq!(
            unsafe {
                openiec61850_arena_log_control_deinit(
                    item.endpoint.log.arena,
                    item.endpoint.log.length,
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                openiec61850_arena_lcb_service_deinit(item.endpoint.arena, item.endpoint.length)
            },
            0
        );
    }
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_deinit(first_store, fl) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_deinit(second_store, sl) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_reconfiguration_deinit(w, wl) },
        0
    );
    assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
}

#[cfg(not(feature = "hosted"))]
#[test]
fn caller_profile_rejects_hosted_plan_before_reading_it_and_reuses_native_transaction() {
    let (mut memory, ml) = model_api::model();
    let model = memory.as_mut_ptr().cast();
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 7401) }),
        0
    );
    let (mut work, wl) = workspace();
    let w = work.as_mut_ptr().cast();
    let initial = OpenIec61850ArenaNamedListIdentity {
        namespace: 7,
        slot: 8,
        generation: 9,
    };
    let mut id = initial;
    let mut update = create(core::ptr::without_provenance_mut(0x1000));
    let mut r = request();
    r.updates = &raw const update;
    r.update_count = 1;
    r.definition_identities = &raw mut id;
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_reconfiguration_commit(w, wl, model, ml, 0, r)
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!((id.namespace, id.slot, id.generation), (7, 8, 9));
    let mut bytes = [0; 256];
    let names = [ObjectName::VmdSpecific(b"a")];
    let used = encode_define_named_variable_list_request_into(
        0,
        BorrowedNamedVariableList {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"set",
            },
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    update.plan = core::ptr::null();
    update.definition = span(&bytes[..used]);
    r.updates = &raw const update;
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_reconfiguration_commit(w, wl, model, ml, 0, r)
        }),
        0
    );
    assert_eq!(id.namespace, 7401);
    assert_ne!(id.generation, 0);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_reconfiguration_deinit(w, wl) }),
        0
    );
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
}
