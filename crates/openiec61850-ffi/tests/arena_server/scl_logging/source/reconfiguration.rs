//! Managed original-owner rebind: history survives, old receipts cannot mint a new lifetime.
use super::*;
#[path = "reconfiguration/catalog.rs"]
mod catalog;
#[path = "reconfiguration/publication.rs"]
mod publication;
use openiec61850_mms::{
    data::BorrowedDataValues,
    variable_access::{BorrowedWriteRequest, encode_write_request_into},
};
fn identity(v: OpenIec61850ArenaNamedListIdentity) -> (u64, usize, u64) {
    (v.namespace, v.slot, v.generation)
}
fn staging(maximum: usize) -> (Vec<u128>, usize) {
    let mut l = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_scl_log_rebind_layout(maximum, &raw mut l) }),
        0
    );
    let mut data = poisoned(l.bytes);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_rebind_init(data.as_mut_ptr().cast(), l.bytes, maximum)
        }),
        0
    );
    (data, l.bytes)
}
fn transaction_workspace() -> (Vec<u128>, usize) {
    let c = OpenIec61850ArenaReconfigurationConfig {
        maximum_updates: 2,
        maximum_controls: 2,
        maximum_catalog_entries: 4,
        maximum_definition_bytes: 1024,
        maximum_commands: 3,
    };
    let mut l = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_reconfiguration_layout(c, &raw mut l) }),
        0
    );
    let mut data = poisoned(l.bytes);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_init(data.as_mut_ptr().cast(), l.bytes, c)
        }),
        0
    );
    (data, l.bytes)
}
fn source_xml() -> String {
    producer_source().replace("</DOType>","<DA name=\"q\" bType=\"Quality\" fc=\"ST\"/></DOType>")
        .replace("</LN0>","<LogControl name=\"second\" datSet=\"values\" logName=\"events\" logEna=\"false\" intgPd=\"100\"><TrgOps dchg=\"true\" period=\"true\"/></LogControl></LN0>")
}
fn changed_xml(replace: bool) -> String {
    let mut source = source_xml().replace(
        "</DataSet>",
        "<FCDA ldInst=\"D\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"q\" fc=\"ST\"/></DataSet>",
    );
    if !replace {
        source = source
            .replace("name=\"values\"", "name=\"next\"")
            .replace("datSet=\"values\"", "datSet=\"next\"");
    }
    source
}
fn init(
    t: &mut Tracked,
    plan: *const OpenIec61850SclCallerPlan,
    o: OpenIec61850ArenaSclLogInstance,
    index: usize,
    namespace: u64,
) {
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_init_tracked(
                plan,
                index,
                log_config(),
                o,
                namespace,
                t.source.as_mut_ptr().cast(),
                t.length,
                t.log.schemas.as_mut_ptr().cast(),
                t.log.layout.schema_bytes,
            )
        }),
        0
    );
}
fn usage(o: OpenIec61850ArenaSclLogInstance) -> usize {
    let (mut entries, mut bytes) = (999, 999);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_usage(
                o.journal,
                o.journal_length,
                &raw mut entries,
                &raw mut bytes,
            )
        }),
        0
    );
    assert!(entries == 0 || bytes > 0);
    entries
}
fn observe(owner: OpenIec61850ArenaSclLogInstance, tracked: &Tracked) {
    let config = OpenIec61850ArenaEventConfig {
        maximum_members: 1,
        maximum_value_bytes: 128,
        maximum_fields: 16,
        maximum_depth: 16,
        maximum_nodes: 128,
        maximum_work: 100_000,
        allow_branch_structure: 0,
    };
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_layout(config, &raw mut layout) }),
        0
    );
    let mut data = poisoned(layout.bytes);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_events_init(data.as_mut_ptr().cast(), layout.bytes, config)
        }),
        0
    );
    let mapping = OpenIec61850ArenaEventBinding {
        member: OpenIec61850ArenaCandidateReportMember {
            index: 0,
            source: 0,
            alternate_access: span(&[]),
            has_reference: 1,
            has_reason: 0,
            reference: span(b"GRID/LLN0$ST$Mod$stVal"),
            reason: 0,
        },
        declaration: 0x40,
        updated: 1,
    };
    let events = OpenIec61850ArenaEventStaging {
        arena: data.as_mut_ptr().cast(),
        length: layout.bytes,
        bindings: &raw const mapping,
        count: 1,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_configure(
                owner.control,
                owner.control_length,
                0,
                1,
                0x48,
            )
        }),
        0
    );
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    let names = [ObjectName::DomainSpecific {
        domain_id: b"GRID",
        item_id: b"LLN0$ST$Mod$stVal",
    }];
    let mut request = [0; 1024];
    let request_length = encode_write_request_into(
        81,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&[BorrowedData::Boolean(false)]),
        },
        &mut request,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&request[..request_length])
        .unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, length, &mut driver, 2);
    let tags = [span(b"stVal")];
    let record = OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(&[1; 8]),
        time: span(&[0, 0, 0, 1, 0, 0]),
        tags: tags.as_ptr(),
        count: 1,
    };
    let read = OpenIec61850ArenaJournalReadPolicy {
        allow_read: 1,
        time_key: None,
        context: ptr::null_mut(),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_scl_log(
                server,
                length,
                1,
                tracked.source.as_ptr().cast(),
                tracked.length,
                OpenIec61850ArenaModelPolicy {
                    association: 17,
                    permissions: 127,
                    ..Default::default()
                },
                OpenIec61850ArenaServerRcbPolicy {
                    association: OpenIec61850ArenaServerRcbAssociation {
                        id: 17,
                        generation: 1,
                    },
                    permissions: 7,
                    has_error: 0,
                    error_class: 0,
                    error_value: 0,
                },
                events,
                record,
                read,
            )
        }),
        0
    );
    let mut wire = drain_server(server, length, &mut driver);
    let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
        panic!("original logged Write")
    };
    assert!(
        decode_write_response_borrowed(reply)
            .unwrap()
            .1
            .iter()
            .all(|v| v == WriteResult::Success)
    );
    assert_eq!(usage(owner), 1);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_configure(
                owner.control,
                owner.control_length,
                1,
                0,
                0x48,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_deinit(events.arena, events.length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
        0
    );
}
#[test]
fn managed_lcb_rebind_rejects_late_sources_then_atomically_preserves_shared_history_and_replaces_receipts()
 {
    for replace in [false, true] {
        run(replace);
    }
}
fn run(replace: bool) {
    let g = graph(&source_xml());
    let old_plan = plan(g);
    let mut c = configuration();
    c.maximum_variables = 64;
    let mut runtime = Runtime::new_with(old_plan, c);
    assert_eq!(runtime.initialize(old_plan, c, 1024), 0);
    let mut history = Journal::new(old_plan, 0);
    assert_eq!(history.init(old_plan, 0, 10_001), 0);
    let mut tracked = [Tracked::new(old_plan), Tracked::new(old_plan)];
    let owners = tracked
        .each_mut()
        .map(|t| t.owners(&mut runtime, &mut history));
    for (i, t) in tracked.iter_mut().enumerate() {
        init(t, old_plan, owners[i], i, 10_101 + i as u64);
    }
    observe(owners[0], &tracked[0]);
    let retained = history.memory.clone();
    let mut old = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_startup_data_set(
                runtime.checkpoint.as_ptr().cast(),
                runtime.checkpoint_length,
                0,
                &raw mut old,
            )
        }),
        0
    );
    let ng = graph(&changed_xml(replace));
    let next_plan = plan(ng);
    let mut next_definition = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_data_set(next_plan, 0, &raw mut next_definition) },
        0
    );
    let mut old_definition = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_data_set(old_plan, 0, &raw mut old_definition) },
        0
    );
    unsafe {
        openiec61850_scl_caller_plan_destroy(old_plan);
    }
    let (mut work, wl) = transaction_workspace();
    let (mut staging, sl) = staging(2);
    let mut source_layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_scl_log_source_layout(&raw mut source_layout) }),
        0
    );
    let mut outputs = [poisoned(source_layout.bytes), poisoned(source_layout.bytes)];
    let empty = OpenIec61850ArenaJournalRecordInput {
        present: 0,
        time_key: 0,
        entry_id: OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        },
        time: OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        },
        tags: ptr::null(),
        count: 0,
    };
    let inputs = core::array::from_fn::<_, 2, _>(|i| OpenIec61850ArenaLcbDestinationInput {
        journal: OpenIec61850ArenaJournalBinding {
            arena: owners[i].journal,
            length: owners[i].journal_length,
            record: empty,
            read: OpenIec61850ArenaJournalReadPolicy {
                allow_read: 1,
                time_key: None,
                context: ptr::null_mut(),
            },
        },
        events: OpenIec61850ArenaEventStaging {
            arena: ptr::null_mut(),
            length: 0,
            bindings: ptr::null(),
            count: 0,
        },
    });
    let names = [tracked[0].copy(2), tracked[1].copy(2)];
    let new_reference = if replace {
        &b"GRID/LLN0$values"[..]
    } else {
        &b"GRID/LLN0$next"[..]
    };
    let entries = core::array::from_fn::<_, 2, _>(|_| OpenIec61850ArenaLcbDestinationConfig {
        data_set: span(new_reference),
        log_reference: span(b"GRID/LLN0$events"),
        members: 2,
        metadata: log_config().metadata,
    });
    let commands = [OpenIec61850ArenaLogCommand {
        kind: 3,
        value: 250,
    }];
    let controls = core::array::from_fn::<_, 2, _>(|i| OpenIec61850ArenaLcbReconfiguration {
        endpoint: OpenIec61850ArenaLcbEndpoint {
            arena: owners[i].service,
            length: owners[i].service_length,
            log: OpenIec61850ArenaLogBinding {
                arena: owners[i].control,
                length: owners[i].control_length,
                events: inputs[i].events,
            },
            domain: span(b"GRID"),
            logical_node: span(b"LLN0"),
            name: span(&names[i]),
            data_set: span(&[]),
            log_reference: span(&[]),
            policy: OpenIec61850ArenaServerRcbPolicy {
                association: OpenIec61850ArenaServerRcbAssociation {
                    id: 17,
                    generation: 1,
                },
                permissions: 7,
                has_error: 0,
                error_class: 0,
                error_value: 0,
            },
        },
        catalog: OpenIec61850ArenaLcbCatalog {
            arena: owners[i].catalog,
            length: owners[i].catalog_length,
            inputs: &raw const inputs[i],
            count: 1,
        },
        entries: &raw const entries[i],
        inputs: &raw const inputs[i],
        selected: 0,
        expected: old,
        definition_update: 0,
        commands: commands.as_ptr(),
        command_count: 1,
    });
    let update = OpenIec61850ArenaNamedListUpdate {
        kind: if replace { 2 } else { 1 },
        expected: if replace {
            old
        } else {
            OpenIec61850ArenaNamedListIdentity::default()
        },
        association: 17,
        has_owner: 0,
        owner: 0,
        deletable: 0,
        plan: next_definition,
        definition: OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        },
    };
    let original_rows = core::array::from_fn::<_, 2, _>(|i| OpenIec61850ArenaSclLogRebind {
        control_index: i,
        source: tracked[i].source.as_ptr().cast(),
        source_length: tracked[i].length,
        expected: owners[i],
        replacement: owners[i],
        namespace: 10_201 + i as u64,
        plan: next_plan,
        index: i,
        checkpoint: outputs[i].as_mut_ptr().cast(),
        checkpoint_length: source_layout.bytes,
    });
    let mut ids = [old; 2];
    let mut definition = old;
    let request = OpenIec61850ArenaProducerReconfiguration {
        definitions: OpenIec61850ArenaReconfiguration {
            updates: &raw const update,
            update_count: 1,
            controls: controls.as_ptr(),
            control_count: 2,
            definition_identities: &raw mut definition,
            control_identities: ids.as_mut_ptr(),
        },
        reports: ptr::null(),
        report_count: 0,
        report_identities: ptr::null_mut(),
    };
    let mut apply = |rows: &[OpenIec61850ArenaSclLogRebind], request, now| {
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit_scl_logs(
                work.as_mut_ptr().cast(),
                wl,
                staging.as_mut_ptr().cast(),
                sl,
                owners[0].model,
                owners[0].model_length,
                now,
                request,
                ptr::null(),
                rows.as_ptr(),
                rows.len(),
            )
        })
    };
    for mode in 0..12 {
        let mut rows = original_rows;
        let mut current = request;
        let mut controls = controls;
        let mut entries = entries;
        let mut update = update;
        match mode {
            0 => rows[1].namespace = 0,
            1 => rows[1].control_index = 0,
            2 => rows[1].namespace = 10_102,
            3 => rows[1].index = 99,
            4 => rows[1].checkpoint = rows[0].checkpoint,
            5 => rows[1].replacement.journal_source = owners[1].control,
            6 => rows[1].expected.service = owners[1].control,
            7 => entries[1].members = 1,
            8 => entries[1].metadata.includes_date = 0,
            9 => update.plan = old_definition,
            10 => rows[1].checkpoint_length = 7,
            _ => rows[1].namespace = rows[0].namespace,
        }
        for i in 0..2 {
            controls[i].entries = &raw const entries[i];
        }
        current.definitions.controls = controls.as_ptr();
        current.definitions.updates = &raw const update;
        assert_ne!(
            apply(&rows, current, 2),
            0,
            "mode {mode}, replace {replace}"
        );
        assert_eq!(identity(definition), identity(old));
        assert_eq!(ids.map(identity), [identity(old); 2]);
        for output in &outputs {
            assert_eq!(output[0].to_ne_bytes()[..8], [0; 8]);
        }
        for (t, &owner) in tracked.iter().zip(&owners) {
            assert_eq!(t.check(owner, g), 0);
        }
        assert_eq!(history.memory, retained);
    }
    // A late original-engine deadline refusal occurs after both receipt candidates were staged.
    let late = [
        OpenIec61850ArenaLogCommand {
            kind: 3,
            value: 250,
        },
        OpenIec61850ArenaLogCommand { kind: 1, value: 1 },
    ];
    let mut overflow = controls;
    overflow[1].commands = late.as_ptr();
    overflow[1].command_count = 2;
    let mut refused = request;
    refused.definitions.controls = overflow.as_ptr();
    assert_ne!(apply(&original_rows, refused, u64::MAX - 10), 0);
    assert_eq!(identity(definition), identity(old));
    assert_eq!(ids.map(identity), [identity(old); 2]);
    for output in &outputs {
        assert_eq!(output[0].to_ne_bytes()[..8], [0; 8]);
    }
    assert_eq!(apply(&original_rows, request, 2), 0);
    assert_eq!(identity(definition), identity(ids[0]));
    assert_eq!(identity(ids[0]), identity(ids[1]));
    assert_ne!(identity(definition), identity(old));
    assert_eq!(history.memory, retained);
    assert_eq!(usage(owners[0]), 1);
    for (i, t) in tracked.iter().enumerate() {
        assert_eq!(t.check(owners[i], g), 6);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_log_check(
                    outputs[i].as_ptr().cast(),
                    source_layout.bytes,
                    owners[i],
                    ng,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_log_check(
                    outputs[i].as_ptr().cast(),
                    source_layout.bytes,
                    owners[i],
                    g,
                )
            }),
            6
        );
    }
    // A stale original receipt cannot manufacture another lifetime even with fresh output space.
    let mut inactive = [poisoned(source_layout.bytes), poisoned(source_layout.bytes)];
    let mut stale = original_rows;
    for i in 0..2 {
        stale[i].checkpoint = inactive[i].as_mut_ptr().cast();
        stale[i].namespace = 10_301 + i as u64;
    }
    assert_ne!(apply(&stale, request, 3), 0);
    for output in &inactive {
        assert_eq!(output[0].to_ne_bytes()[..8], [0; 8]);
    }
    unsafe {
        openiec61850_scl_data_set_plan_destroy(next_definition);
        openiec61850_scl_data_set_plan_destroy(old_definition);
        openiec61850_scl_caller_plan_destroy(next_plan);
        openiec61850_scl_engineering_destroy(ng);
        openiec61850_scl_engineering_destroy(g);
    }
    for (i, output) in outputs.iter_mut().enumerate() {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_log_check(
                    output.as_ptr().cast(),
                    source_layout.bytes,
                    owners[i],
                    ptr::null(),
                )
            }),
            0
        );
        let mut control = OpenIec61850ArenaLogState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_state(
                    owners[i].control,
                    owners[i].control_length,
                    &raw mut control,
                )
            }),
            0
        );
        assert_eq!(
            (control.enabled, control.entries),
            (0, usize::from(i == 0) as u64)
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_log_source_deinit(
                    output.as_mut_ptr().cast(),
                    source_layout.bytes,
                )
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_rebind_deinit(staging.as_mut_ptr().cast(), sl)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_deinit(work.as_mut_ptr().cast(), wl)
        }),
        0
    );
    for t in &mut tracked {
        t.clear();
    }
    history.clear();
    runtime.clear();
}
