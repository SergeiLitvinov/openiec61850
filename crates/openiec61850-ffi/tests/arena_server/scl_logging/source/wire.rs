//! Guarded original catalog/model dispatch, source release and refusal before live mutation.
use super::*;
use openiec61850_mms::{
    data::BorrowedDataValues,
    variable_access::{BorrowedWriteRequest, encode_write_request_into},
};
pub(super) fn request(write: bool) -> Vec<u8> {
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
    let mut out = vec![0; 1024];
    let used = if write {
        encode_write_request_into(
            81,
            BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names[..1],
                )),
                values: BorrowedDataValues::from_slice(&[BorrowedData::Boolean(true)]),
            },
            &mut out,
        )
        .unwrap()
    } else {
        encode_read_request_into(
            82,
            BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
            },
            &mut out,
        )
        .unwrap()
    };
    out.truncate(used);
    out
}
pub(super) fn events() -> (Vec<u128>, OpenIec61850ArenaEventStaging) {
    let c = OpenIec61850ArenaEventConfig {
        maximum_members: 0,
        maximum_value_bytes: 128,
        maximum_fields: 16,
        maximum_depth: 16,
        maximum_nodes: 128,
        maximum_work: 100_000,
        allow_branch_structure: 0,
    };
    let mut l = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_layout(c, &raw mut l) }),
        0
    );
    let mut memory = vec![0u128; l.bytes.div_ceil(16)];
    let events = OpenIec61850ArenaEventStaging {
        arena: memory.as_mut_ptr().cast(),
        length: l.bytes,
        bindings: ptr::null(),
        count: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_init(events.arena, events.length, c) }),
        0
    );
    (memory, events)
}
pub(super) fn absent() -> OpenIec61850ArenaJournalRecordInput {
    let empty = OpenIec61850Bytes {
        data: ptr::null(),
        length: 0,
    };
    OpenIec61850ArenaJournalRecordInput {
        present: 0,
        time_key: 0,
        entry_id: empty,
        time: empty,
        tags: ptr::null(),
        count: 0,
    }
}
pub(super) fn dispatch(
    server: *mut c_void,
    length: usize,
    tracked: &Tracked,
    events: OpenIec61850ArenaEventStaging,
) -> i32 {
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
                    generation: 3,
                },
                permissions: 7,
                has_error: 0,
                error_class: 0,
                error_value: 0,
            },
            events,
            absent(),
            OpenIec61850ArenaJournalReadPolicy {
                allow_read: 1,
                time_key: None,
                context: ptr::null_mut(),
            },
        )
    })
}
#[test]
fn guarded_catalog_dispatch_reads_and_enables_after_source_release_and_rejects_checkpoint_alias() {
    let (engineering, artifact, mut runtime, mut journal, mut tracked) = fixture();
    let owners = tracked.owners(&mut runtime, &mut journal);
    assert_eq!(
        tracked.init(artifact, owners, 9501, tracked.log.layout.schema_bytes),
        0
    );
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
    let (_memory, events) = events();
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    for turn in 0..3 {
        peer.queue_data::<Infallible>(&request(turn == 1)).unwrap();
        driver.backend.rx = drain(&mut peer, 1);
        until(server, length, &mut driver, 2);
        if turn == 0 {
            let mut alias = events;
            alias.arena = tracked.source.as_mut_ptr().cast();
            alias.length = tracked.length;
            assert_eq!(dispatch(server, length, &tracked, alias), 1);
        }
        assert_eq!(dispatch(server, length, &tracked, events), 0);
        let mut wire = drain_server(server, length, &mut driver);
        let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
            panic!("guarded LG reply")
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
        assert_eq!(tracked.check(owners, ptr::null()), 0);
    }
    // A separately authorized logged process Write changes retained records, not binding lineage.
    let names = [ObjectName::DomainSpecific {
        domain_id: b"GRID",
        item_id: b"LLN0$ST$Mod$stVal",
    }];
    let mut encoded = [0; 1024];
    let used = encode_write_request_into(
        83,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&[BorrowedData::Boolean(false)]),
        },
        &mut encoded,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&encoded[..used]).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, length, &mut driver, 2);
    let tags = [span(b"stVal")];
    let journal_binding = OpenIec61850ArenaJournalBinding {
        arena: owners.journal,
        length: owners.journal_length,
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
                length,
                1,
                owners.model,
                owners.model_length,
                OpenIec61850ArenaModelPolicy {
                    association: 17,
                    permissions: 127,
                    ..Default::default()
                },
                journal_binding,
            )
        }),
        0
    );
    let mut wire = drain_server(server, length, &mut driver);
    let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
        panic!("tracked journal Write reply")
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
                owners.journal,
                owners.journal_length,
                &raw mut records,
                &raw mut retained,
            )
        }),
        0
    );
    assert_eq!(records, 1);
    assert_eq!(tracked.check(owners, ptr::null()), 0);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_deinit(events.arena, events.length) }),
        0
    );
    tracked.clear();
    journal.clear();
    runtime.clear();
}
#[test]
fn guarded_pending_write_refuses_changed_static_definition_before_enabling_original_control() {
    let (engineering, artifact, mut runtime, mut journal, mut tracked) = fixture();
    let owners = tracked.owners(&mut runtime, &mut journal);
    assert_eq!(
        tracked.init(artifact, owners, 9502, tracked.log.layout.schema_bytes),
        0
    );
    let (_memory, events) = events();
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    peer.queue_data::<Infallible>(&request(true)).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, length, &mut driver, 2);
    replace_original_definition(&mut runtime, artifact);
    assert_eq!(dispatch(server, length, &tracked, events), 6);
    let mut state = OpenIec61850ArenaLogState::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_state(
                owners.control,
                owners.control_length,
                &raw mut state,
            )
        }),
        0
    );
    assert_eq!((state.enabled, state.entries), (0, 0));
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_deinit(events.arena, events.length) }),
        0
    );
    tracked.clear();
    journal.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(artifact);
        openiec61850_scl_engineering_destroy(engineering);
    }
}
