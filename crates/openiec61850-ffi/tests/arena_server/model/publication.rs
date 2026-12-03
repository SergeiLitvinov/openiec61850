//! Counted two-bank ownership, original source drain and retained definition identity.
use super::super::{outbox_api, rcb_api, report_api};
use super::*;
fn rows(item: &[u8], schema: &[u8], value: &[u8]) -> [OpenIec61850ArenaModelVariable; 1] {
    [OpenIec61850ArenaModelVariable {
        scope: 0,
        writable: 1,
        domain: span(&[]),
        item: span(item),
        schema: span(schema),
        value: span(value),
    }]
}
pub(in crate::server_arena) fn publication() -> (Vec<u128>, usize) {
    let c = config();
    let mut layout = OpenIec61850ArenaModelLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_publication_layout(c, &raw mut layout) }),
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    let r = rows(b"a", &[0x83, 0], &[0x83, 1, 0xff]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_init(
                memory.as_mut_ptr().cast(),
                layout.bytes,
                c,
                r.as_ptr(),
                1,
            )
        }),
        0
    );
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_init(
                memory.as_mut_ptr().cast(),
                layout.bytes,
                91,
                &raw mut version,
            )
        }),
        0
    );
    assert_eq!(
        (version.namespace, version.generation, version.staged),
        (91, 1, 0)
    );
    (memory, layout.bytes)
}
pub(in crate::server_arena) fn stage(model: *mut c_void, length: usize, integer: bool) {
    let mut value = if integer {
        [0x85, 1, 7]
    } else {
        [0x83, 1, 0xff]
    };
    let mut kind = if integer { [0x85, 1, 16] } else { [0x83, 0, 0] };
    let schema = if integer { &kind[..] } else { &kind[..2] };
    let r = rows(b"a", schema, &value);
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_stage(
                model,
                length,
                r.as_ptr(),
                1,
                &raw mut version,
            )
        }),
        0
    );
    assert_eq!((version.staged, version.staged_variables), (1, 1));
    value.fill(0);
    kind.fill(0); // Original source bytes may disappear immediately after staging.
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one original connection verifies alternating row-bank ownership, stale commit refusal, aliases and retained datasets"
)]
fn native_model_publication_uses_one_region_and_retains_original_named_lists() {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut memory, ml) = publication();
    let model = memory.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let sources = [OpenIec61850ArenaEngineeringSource {
        arena: server,
        length: sl,
    }];
    let mut request = OpenIec61850ArenaModelPublication {
        expected_namespace: 91,
        expected_generation: 1,
        sources: sources.as_ptr(),
        source_count: 1,
        consumers: ptr::null(),
        consumer_count: 0,
        allow_branch_structure: 0,
    };
    let mut out = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 901) }),
        0
    );
    let names = [ObjectName::VmdSpecific(b"a")];
    let mut definition = [0; 128];
    let n = encode_define_named_variable_list_request_into(
        1,
        BorrowedNamedVariableList {
            name: ObjectName::VmdSpecific(b"set"),
            variables: BorrowedVariables::from_names(&names),
        },
        VariableAccessLimits::default(),
        &mut definition,
    )
    .unwrap();
    let reply = exchange(
        server,
        sl,
        model,
        ml,
        &mut driver,
        &mut peer,
        &definition[..n],
        policy(127, 11),
    );
    assert_eq!(
        decode_define_named_variable_list_response(&reply).unwrap(),
        1
    );
    let list = OpenIec61850ArenaListName {
        scope: 1,
        domain: ptr::null(),
        domain_length: 0,
        item: b"set".as_ptr(),
        item_length: 3,
    };
    let mut before = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_named_list_identity(model, ml, list, 11, &raw mut before)
        }),
        0
    );
    stage(model, ml, true);
    // An actual undecided request must keep publication from changing the model.
    peer.queue_read::<Infallible>(
        2,
        50,
        BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
        },
        VariableAccessLimits::default(),
    )
    .unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, sl, &mut driver, 2);
    out.generation = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit(model, ml, 1, request, &raw mut out)
        }),
        6
    );
    assert_eq!(out.generation, 99);
    assert_eq!(copied(model, ml, 0), [0x83, 1, 0xff]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_model(server, sl, 1, model, ml, policy(127, 11))
        }),
        0
    );
    let mut wire = drain_server(server, sl, &mut driver);
    assert!(matches!(
        super::super::super::event(&mut peer, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    peer.accept_received_read_response::<Infallible>(1, Some(1), VariableAccessLimits::default())
        .unwrap();
    for generation in 2..=5 {
        if generation > 2 {
            stage(model, ml, generation % 2 == 0);
        }
        if generation == 4 {
            let first = rows(b"a", &[0x85, 1, 16], &[0x85, 1, 7])[0];
            let second = rows(b"b", &[0x85, 1, 16], &[0x85, 1, 7])[0];
            let expanded = [first, second];
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_model_publication_stage(
                        model,
                        ml,
                        expanded.as_ptr(),
                        expanded.len(),
                        &raw mut out,
                    )
                }),
                0
            );
            assert_eq!(out.staged_variables, 2);
        }
        request.expected_generation = generation - 1;
        let mut invalid = request;
        let mut aliases = [0u128; 4];
        let aliases_pointer = aliases
            .as_mut_ptr()
            .cast::<OpenIec61850ArenaEngineeringSource>();
        unsafe {
            aliases_pointer.write(sources[0]);
        }
        invalid.sources = aliases_pointer;
        invalid.consumers = aliases_pointer.cast();
        invalid.consumer_count = 1;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_commit(model, ml, 1, invalid, &raw mut out)
            }),
            1
        );
        invalid = request;
        invalid.expected_generation = 999;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_commit(model, ml, 1, invalid, &raw mut out)
            }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_commit(model, ml, 1, request, model.cast())
            }),
            1
        );
        let overlap = [OpenIec61850ArenaEngineeringSource {
            arena: model,
            length: ml,
        }];
        invalid.sources = overlap.as_ptr();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_commit(model, ml, 1, invalid, &raw mut out)
            }),
            1
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_commit(model, ml, 1, request, &raw mut out)
            }),
            0
        );
        assert_eq!((out.generation, out.staged), (generation, 0));
        if generation == 4 {
            assert_eq!(copied(model, ml, 1), [0x85, 1, 7]);
        }
        assert_eq!(
            copied(model, ml, 0),
            if generation % 2 == 0 {
                [0x85, 1, 7]
            } else {
                [0x83, 1, 0xff]
            }
        );
        let mut after = OpenIec61850ArenaNamedListIdentity::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_named_list_identity(model, ml, list, 11, &raw mut after)
            }),
            0
        );
        assert_eq!(
            (after.namespace, after.slot, after.generation),
            (before.namespace, before.slot, before.generation)
        );
        // Metadata is served by the original protected endpoint using the newly published schema.
        let mut query = [0; 128];
        let n = encode_request_into(
            10 + u32::try_from(generation).unwrap(),
            names[0],
            TypeLimits::default(),
            &mut query,
        )
        .unwrap();
        let reply = exchange(
            server,
            sl,
            model,
            ml,
            &mut driver,
            &mut peer,
            &query[..n],
            policy(127, 11),
        );
        let (_, attributes) = decode_response_borrowed(&reply, TypeLimits::default()).unwrap();
        assert_eq!(
            attributes.description.node(),
            if generation % 2 == 0 {
                BorrowedTypeDescription::Integer(16)
            } else {
                BorrowedTypeDescription::Boolean
            }
        );
    }
    stage(model, ml, true);
    let invalid_rows = rows(b"missing", &[0x83, 0], &[0x83, 1, 0]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_stage(
                model,
                ml,
                invalid_rows.as_ptr(),
                1,
                &raw mut out,
            )
        }),
        0
    );
    request.expected_generation = 5;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit(model, ml, 1, request, &raw mut out)
        }),
        6
    ); // Existing set no longer resolves.
    assert_eq!(copied(model, ml, 0), [0x83, 1, 0xff]);
    let bad = rows(b"a", &[0x83, 0], &[0xff, 1, 0]);
    out.generation = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_stage(model, ml, bad.as_ptr(), 1, &raw mut out)
        }),
        3
    );
    assert_eq!(out.generation, 99);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_inspect(model, ml, &raw mut out)
        }),
        0
    );
    assert_eq!((out.generation, out.staged), (5, 0));
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "each actual native producer/queue is retained through refusal, explicit quiescence and successful publication"
)]
fn native_model_publication_rechecks_original_consumers_and_rejects_duplicate_regions() {
    for busy in 0..3 {
        let (mut connection, sl) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut memory, ml) = publication();
        let model = memory.as_mut_ptr().cast();
        let (mut storage, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut storage, &mut upper, true);
        let mut driver = driver();
        connect_server(server, sl, &mut driver, &mut peer, true);
        stage(model, ml, true);
        let (mut report_bytes, rl) = rcb_api::rcb(rcb_api::rcb_config());
        let report = report_bytes.as_mut_ptr().cast();
        let owner = OpenIec61850ArenaServerRcbAssociation {
            id: 7,
            generation: 1,
        };
        if busy == 0 {
            let command = OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_rcb_control(
                        report,
                        rl,
                        owner,
                        1,
                        &raw const command,
                        1,
                    )
                }),
                0
            );
        }
        let mut ll = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_log_control_layout(&raw mut ll) }),
            0
        );
        let mut log_bytes = vec![0u128; ll.bytes.div_ceil(16)];
        let log = log_bytes.as_mut_ptr().cast();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_log_control_init(log, ll.bytes, 1, 0) }),
            0
        );
        if busy == 1 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_log_control_configure(log, ll.bytes, 1, 1, 0)
                }),
                0
            );
        }
        let mut queue = outbox_api::new_queue(outbox_api::queue_config(1), 1, 1);
        let qr = queue.region();
        let packet = report_api::packet();
        let receipt = (busy == 2).then(|| {
            outbox_api::enqueue(
                qr,
                1,
                &[OpenIec61850ArenaReportOutboxInput {
                    encoded: span(&packet),
                    class_: 1,
                    not_before: 1,
                    deadline: 50,
                }],
            )
        });
        let sources = [OpenIec61850ArenaEngineeringSource {
            arena: server,
            length: sl,
        }];
        let consumers = [
            OpenIec61850ArenaModelConsumer {
                kind: 1,
                arena: report,
                length: rl,
            },
            OpenIec61850ArenaModelConsumer {
                kind: 2,
                arena: log,
                length: ll.bytes,
            },
            OpenIec61850ArenaModelConsumer {
                kind: 3,
                arena: qr.arena,
                length: qr.length,
            },
        ];
        let request = OpenIec61850ArenaModelPublication {
            expected_namespace: 91,
            expected_generation: 1,
            sources: sources.as_ptr(),
            source_count: 1,
            consumers: consumers.as_ptr(),
            consumer_count: 3,
            allow_branch_structure: 0,
        };
        let mut out = OpenIec61850ArenaModelVersion {
            generation: 99,
            ..OpenIec61850ArenaModelVersion::default()
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_commit(model, ml, 1, request, &raw mut out)
            }),
            6
        );
        assert_eq!(out.generation, 99);
        assert_eq!(copied(model, ml, 0), [0x83, 1, 0xff]);
        let duplicated = [consumers[0], consumers[0]];
        let alias = OpenIec61850ArenaModelPublication {
            consumers: duplicated.as_ptr(),
            consumer_count: 2,
            ..request
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_commit(model, ml, 1, alias, &raw mut out)
            }),
            1
        );
        match busy {
            0 => {
                let command = OpenIec61850ArenaServerRcbCommand { kind: 2, value: 0 };
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_server_rcb_control(
                            report,
                            rl,
                            owner,
                            1,
                            &raw const command,
                            1,
                        )
                    }),
                    0
                );
            }
            1 => assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_log_control_configure(log, ll.bytes, 1, 0, 0)
                }),
                0
            ),
            _ => outbox_api::retire(qr, receipt.unwrap().first),
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_commit(model, ml, 1, request, &raw mut out)
            }),
            0
        );
        assert_eq!((out.generation, out.staged), (2, 0));
        assert_eq!(copied(model, ml, 0), [0x85, 1, 7]);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(report, rl) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_log_control_deinit(log, ll.bytes) }),
            0
        );
        outbox_api::deinit_queue(qr);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
            0
        );
    }
}
