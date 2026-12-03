//! Installed original source LG serves metadata/control on a retained native MMS connection.
use super::*;
use openiec61850_mms::{
    data::BorrowedDataValues,
    variable_access::{BorrowedWriteRequest, encode_write_request_into},
};
#[test]
fn fresh_lg_serves_original_period_and_enable_over_mms_after_all_source_objects_are_destroyed() {
    let engineering = graph(producer_source());
    let artifact = plan(engineering);
    let fields = core::array::from_fn::<_, 5, _>(|field| text(artifact, 1, 0, field));
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut history = Journal::new(artifact, 0);
    assert_eq!(history.init(artifact, 0, 805), 0);
    let mut log = Log::new(artifact);
    assert_eq!(
        log.init(
            artifact,
            &mut runtime,
            &mut history,
            log.layout.schema_bytes
        ),
        0
    );
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
    let config = OpenIec61850ArenaEventConfig {
        maximum_members: 0,
        maximum_value_bytes: 128,
        maximum_fields: 16,
        maximum_depth: 16,
        maximum_nodes: 128,
        maximum_work: 100_000,
        allow_branch_structure: 0,
    };
    let mut el = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_layout(config, &raw mut el) }),
        0
    );
    let mut events = vec![0u128; el.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_events_init(events.as_mut_ptr().cast(), el.bytes, config)
        }),
        0
    );
    let endpoint = OpenIec61850ArenaLcbEndpoint {
        arena: log.service.as_mut_ptr().cast(),
        length: log.layout.service.bytes,
        log: OpenIec61850ArenaLogBinding {
            arena: log.control.as_mut_ptr().cast(),
            length: log.layout.control.bytes,
            events: OpenIec61850ArenaEventStaging {
                arena: events.as_mut_ptr().cast(),
                length: el.bytes,
                bindings: ptr::null(),
                count: 0,
            },
        },
        domain: span(&fields[0]),
        logical_node: span(&fields[1]),
        name: span(&fields[2]),
        data_set: span(&fields[3]),
        log_reference: span(&fields[4]),
        policy: OpenIec61850ArenaServerRcbPolicy {
            association: OpenIec61850ArenaServerRcbAssociation {
                id: 17,
                generation: 3,
            },
            permissions: 7,
            has_error: 0,
            error_class: 0,
            error_value: 0,
        },
    };
    let journal = OpenIec61850ArenaJournalBinding {
        arena: history.memory.as_mut_ptr().cast(),
        length: history.layout.journal.bytes,
        record: OpenIec61850ArenaJournalRecordInput {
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
        },
        read: OpenIec61850ArenaJournalReadPolicy {
            allow_read: 1,
            time_key: None,
            context: ptr::null_mut(),
        },
    };
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let names = [
        ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: b"LLN0$LG$logger$LogEna",
        },
        ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: b"LLN0$LG$logger$IntgPd",
        },
    ];
    for turn in 0..3 {
        let mut request = [0; 1024];
        let used = if turn == 1 {
            encode_write_request_into(
                61,
                BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&names[..1]),
                    ),
                    values: BorrowedDataValues::from_slice(&[BorrowedData::Boolean(true)]),
                },
                &mut request,
            )
            .unwrap()
        } else {
            encode_read_request_into(
                62,
                BorrowedReadRequest {
                    specification_with_result: false,
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&names),
                    ),
                },
                &mut request,
            )
            .unwrap()
        };
        peer.queue_data::<Infallible>(&request[..used]).unwrap();
        driver.backend.rx = drain(&mut peer, 1);
        until(server, sl, &mut driver, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_lcb_model(
                    server,
                    sl,
                    1, // The shared connection fixture polls at monotonic time 1 throughout.
                    runtime.model.as_mut_ptr().cast(),
                    runtime.model_length,
                    OpenIec61850ArenaModelPolicy {
                        association: 17,
                        permissions: 127,
                        ..Default::default()
                    },
                    endpoint,
                    journal,
                )
            }),
            0
        );
        let mut wire = drain_server(server, sl, &mut driver);
        let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
            panic!("source LG reply")
        };
        if turn == 1 {
            assert_eq!(
                decode_write_response_borrowed(reply)
                    .unwrap()
                    .1
                    .iter()
                    .collect::<Vec<_>>(),
                vec![WriteResult::Success]
            );
        } else {
            assert_eq!(
                decode_read_response(reply).unwrap().1.results,
                vec![
                    AccessResult::Success(Data::Boolean(turn == 2)),
                    AccessResult::Success(Data::Unsigned(100))
                ]
            );
        }
    }
    assert_eq!(history.check(ptr::null()), 0);
    log.clear();
    history.clear();
    runtime.clear();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_events_deinit(events.as_mut_ptr().cast(), el.bytes)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
}
#[test]
fn retained_journal_records_preserve_source_origin_and_refuse_fresh_log_startup_without_clearing_history()
 {
    let engineering = graph(producer_source());
    let artifact = plan(engineering);
    let mut runtime = Runtime::new(artifact);
    assert_eq!(runtime.initialize(artifact, configuration(), 1024), 0);
    let mut history = Journal::new(artifact, 0);
    assert_eq!(history.init(artifact, 0, 806), 0);
    let (mut connection, server_length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, server_length, &mut driver, &mut peer, true);
    let names = [ObjectName::DomainSpecific {
        domain_id: b"GRID",
        item_id: b"LLN0$ST$Mod$stVal",
    }];
    let mut request = [0; 1024];
    let used = encode_write_request_into(
        73,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&[BorrowedData::Boolean(false)]),
        },
        &mut request,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&request[..used]).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, server_length, &mut driver, 2);
    let tags = [span(b"stVal")];
    let binding = OpenIec61850ArenaJournalBinding {
        arena: history.memory.as_mut_ptr().cast(),
        length: history.layout.journal.bytes,
        record: OpenIec61850ArenaJournalRecordInput {
            present: 1,
            time_key: 1,
            entry_id: span(&[0, 0, 0, 0, 0, 0, 0, 1]),
            time: span(&[0, 0, 0, 1, 0, 0]),
            tags: tags.as_ptr(),
            count: 1,
        },
        read: OpenIec61850ArenaJournalReadPolicy {
            allow_read: 1,
            time_key: None,
            context: ptr::null_mut(),
        },
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_logged_model(
                server,
                server_length,
                1,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                OpenIec61850ArenaModelPolicy {
                    association: 17,
                    permissions: 127,
                    ..Default::default()
                },
                binding,
            )
        }),
        0
    );
    let mut wire = drain_server(server, server_length, &mut driver);
    let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
        panic!("journal write reply")
    };
    assert_eq!(
        decode_write_response_borrowed(reply)
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>(),
        vec![WriteResult::Success]
    );
    let mut records = 0;
    let mut retained = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_usage(
                history.memory.as_mut_ptr().cast(),
                history.layout.journal.bytes,
                &raw mut records,
                &raw mut retained,
            )
        }),
        0
    );
    assert_eq!(records, 1);
    assert!(retained > 0);
    assert_eq!(history.check(engineering), 0);
    let mut log = Log::new(artifact);
    assert_eq!(
        log.init(
            artifact,
            &mut runtime,
            &mut history,
            log.layout.schema_bytes
        ),
        6
    );
    for bytes in [&log.control, &log.service, &log.catalog] {
        assert_eq!(bytes[0].to_ne_bytes()[..8], [0; 8]);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_usage(
                history.memory.as_mut_ptr().cast(),
                history.layout.journal.bytes,
                &raw mut records,
                &raw mut retained,
            )
        }),
        0
    );
    assert_eq!(records, 1);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, server_length) }),
        0
    );
    history.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
}
