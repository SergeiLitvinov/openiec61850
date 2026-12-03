//! Connected original source drain gates native engineering without backend I/O or hidden discard.
#![allow(
    clippy::too_many_lines,
    reason = "Retain source/model/workspace and exact frozen packet through partial transmit, guarded refusal and commit"
)]
use super::*;
use openiec61850_mms::caller_ied::report::*;
fn status(arena: *mut c_void, length: usize) -> OpenIec61850ArenaServerEngineeringState {
    let mut out = OpenIec61850ArenaServerEngineeringState::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_engineering_state(arena, length, &raw mut out)
        }),
        0
    );
    out
}
#[test]
fn original_connected_source_partial_tx_and_decision_block_drained_reconfiguration() {
    let (mut source_bytes, source_length) = arena();
    let source = source_bytes.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    assert_eq!(status(source, source_length).ready, 0);
    connect_server(source, source_length, &mut driver, &mut peer, true);
    assert_eq!(status(source, source_length).ready, 1);
    let (mut model_bytes, ml) = model_api::model();
    let model = model_bytes.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 1901) },
        0
    );
    let config = OpenIec61850ArenaReconfigurationConfig {
        maximum_updates: 1,
        maximum_controls: 2,
        maximum_catalog_entries: 2,
        maximum_definition_bytes: 512,
        maximum_commands: 2,
    };
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_reconfiguration_layout(config, &raw mut layout) },
        0
    );
    let mut work_bytes = vec![0u128; layout.bytes.div_ceil(16)];
    let work = work_bytes.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_arena_reconfiguration_init(work, layout.bytes, config) },
        0
    );
    let mut definition = [0; 256];
    let names = [ObjectName::VmdSpecific(b"a")];
    let n = encode_define_named_variable_list_request_into(
        0,
        BorrowedNamedVariableList {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"set",
            },
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut definition,
    )
    .unwrap();
    let update = OpenIec61850ArenaNamedListUpdate {
        kind: 1,
        expected: OpenIec61850ArenaNamedListIdentity::default(),
        association: 11,
        has_owner: 0,
        owner: 0,
        deletable: 0,
        plan: ptr::null(),
        definition: span(&definition[..n]),
    };
    let mut identity = OpenIec61850ArenaNamedListIdentity {
        namespace: 77,
        slot: 77,
        generation: 77,
    };
    let transaction = OpenIec61850ArenaProducerReconfiguration {
        definitions: OpenIec61850ArenaReconfiguration {
            updates: &raw const update,
            update_count: 1,
            controls: ptr::null(),
            control_count: 0,
            definition_identities: &raw mut identity,
            control_identities: ptr::null_mut(),
        },
        reports: ptr::null(),
        report_count: 0,
        report_identities: ptr::null_mut(),
    };
    let original = OpenIec61850ArenaEngineeringSource {
        arena: source,
        length: source_length,
    };
    let request = OpenIec61850ArenaDrainedReconfiguration {
        transaction,
        catalog_counts: ptr::null(),
        sources: &raw const original,
        source_count: 1,
    };
    let mut packet = [0; 256];
    let used = encode_ied_report_into(
        CallerIedReportHeader {
            report_id: "drain",
            class: ReportClass::Unbuffered,
            options: [0x40, 0],
            sequence: Some(1),
            timestamp: None,
            data_set: None,
            buffer_overflow: None,
            entry_id: None,
            configuration_revision: None,
            subsequence: None,
            more_segments: false,
            member_count: 1,
        },
        &[CallerReportMember {
            index: 0,
            reference: None,
            value: BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
            reason: None,
        }],
        &mut [0; 1],
        CallerIedReportEncodeLimits::default(),
        &mut packet,
    )
    .unwrap();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_queue_report(
                source,
                source_length,
                1,
                span(&packet[..used]),
                OpenIec61850ArenaReportProducerLimits {
                    class_: 1,
                    maximum_members: 1,
                    maximum_fields: 16,
                    maximum_depth: 8,
                    maximum_nodes: 64,
                    maximum_value_bytes: 128,
                },
            )
        }),
        0
    );
    assert_eq!(
        (
            status(source, source_length).ready,
            status(source, source_length).lower_drained
        ),
        (0, 0)
    );
    let calls = driver.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit_drained(
                work,
                layout.bytes,
                model,
                ml,
                1,
                request,
            )
        }),
        6
    );
    assert_eq!((identity.generation, driver.backend.calls), (77, calls));
    let io = OpenIec61850ArenaServerIo {
        context: ptr::from_mut(&mut driver).cast(),
        receive: None,
        transmit: Some(send),
    };
    let receives = driver.receives;
    let mut turn = OpenIec61850ArenaServerEvent::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_drain_transmit(source, source_length, io, 1, 0, &raw mut turn)
        }),
        0
    );
    assert_eq!(turn.transmit_idle, 0);
    assert_eq!(status(source, source_length).ready, 0);
    for _ in 0..10000 {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_drain_transmit(
                    source,
                    source_length,
                    io,
                    1,
                    0,
                    &raw mut turn,
                )
            }),
            0
        );
        if turn.transmit_idle != 0 {
            break;
        }
    }
    assert_eq!(
        (
            turn.transmit_idle,
            driver.receives,
            status(source, source_length).ready
        ),
        (1, receives, 1)
    );
    let duplicate = [original, original];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit_drained(
                work,
                layout.bytes,
                model,
                ml,
                1,
                OpenIec61850ArenaDrainedReconfiguration {
                    sources: duplicate.as_ptr(),
                    source_count: 2,
                    ..request
                },
            )
        }),
        1
    );
    let alias = OpenIec61850ArenaDrainedReconfiguration {
        transaction: OpenIec61850ArenaProducerReconfiguration {
            definitions: OpenIec61850ArenaReconfiguration {
                definition_identities: source.cast(),
                ..transaction.definitions
            },
            ..transaction
        },
        ..request
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit_drained(
                work,
                layout.bytes,
                model,
                ml,
                1,
                alias,
            )
        }),
        1
    );
    let before = driver.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit_drained(
                work,
                layout.bytes,
                model,
                ml,
                1,
                request,
            )
        }),
        0
    );
    assert_eq!(
        (
            identity.namespace,
            identity.generation,
            driver.backend.calls
        ),
        (1901, 1, before)
    );
    let mut wire = Wire {
        bytes: driver.backend.tx.clone(),
        chunk: 1,
        ..Default::default()
    };
    driver.backend.tx.clear();
    let BorrowedMmsEvent::Data(delivered) = event(&mut peer, &mut wire) else {
        panic!("frozen report");
    };
    assert_eq!(delivered, &packet[..used]);
    peer.queue_identify::<Infallible>(7, 50).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(source, source_length, &mut driver, 2);
    assert_eq!(
        (
            status(source, source_length).ready,
            status(source, source_length).server_decision
        ),
        (0, 1)
    );
    let old = identity;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit_drained(
                work,
                layout.bytes,
                model,
                ml,
                1,
                request,
            )
        }),
        6
    );
    assert_eq!(identity.generation, old.generation);
    assert_eq!(
        unsafe { openiec61850_arena_reconfiguration_deinit(work, layout.bytes) },
        0
    );
    assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(source, source_length) },
        0
    );
}
