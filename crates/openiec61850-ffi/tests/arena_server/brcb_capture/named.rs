//! Versioned native sources, real definition replacement, freeze/merge refusal and exact replay.
use super::*;
fn define(
    e: &Endpoints,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    reverse: bool,
    id: u32,
) -> OpenIec61850ArenaNamedListIdentity {
    let names = if reverse {
        [ObjectName::VmdSpecific(b"b"), ObjectName::VmdSpecific(b"a")]
    } else {
        [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")]
    };
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"set",
    };
    let mut bytes = [0; 512];
    let n = encode_define_named_variable_list_request_into(
        id,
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
    let mut result = OpenIec61850ArenaNamedListIdentity::default();
    let name = OpenIec61850ArenaListName {
        scope: 2,
        domain: b"LD".as_ptr(),
        domain_length: 2,
        item: b"set".as_ptr(),
        item_length: 3,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_named_list_identity(
                e.model,
                e.model_length,
                name,
                OWNER.id,
                &raw mut result,
            )
        }),
        0
    );
    result
}
fn named_write(
    e: &Endpoints,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    identity: OpenIec61850ArenaNamedListIdentity,
    id: u32,
    value: bool,
) -> Vec<u8> {
    peer.queue_data::<Infallible>(&write(id, value)).unwrap();
    driver.backend.rx = drain(peer, 1);
    until(e.server, e.server_length, driver, 2);
    let policy = OpenIec61850ArenaModelPolicy {
        association: OWNER.id,
        permissions: 2,
        has_error: 1,
        error_class: 7,
        error_value: 3,
        ..Default::default()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_named_buffered_model(
                e.server,
                e.server_length,
                1,
                e.model,
                e.model_length,
                policy,
                e.rcb,
                e.rcb_length,
                e.events,
                identity,
            )
        }),
        0
    );
    let mut wire = drain_server(e.server, e.server_length, driver);
    let BorrowedMmsEvent::Data(bytes) = super::super::super::super::super::event(peer, &mut wire)
    else {
        panic!()
    };
    bytes.to_vec()
}
#[test]
fn named_history_pins_actual_definitions_and_never_relabels_legacy_stale_or_different_source_records()
 {
    let (mut connection, server_length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut model_memory, model_length) = model_api::model();
    let model = model_memory.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_named_list_namespace(model, model_length, 616)
        }),
        0
    );
    let mut profile = rcb_config();
    profile.class_ = 2;
    profile.sequence = 0;
    profile.buffer_time_ms = 5;
    profile.options = [0x7b, 0x80];
    let (mut rcb_memory, rcb_length) = rcb(profile);
    let rcb = rcb_memory.as_mut_ptr().cast();
    let (mut event_memory, event_length) = workspace();
    let mut declarations = bindings();
    let mut e = Endpoints {
        lcb_catalogs: None,
        lcb_catalog: None,
        lcb_group: None,
        lcb: None,
        association: OWNER.id,
        journal: None,
        group: None,
        log: None,
        server,
        server_length,
        model,
        model_length,
        rcb,
        rcb_length,
        events: OpenIec61850ArenaEventStaging {
            arena: event_memory.as_mut_ptr().cast(),
            length: event_length,
            bindings: declarations.as_ptr(),
            count: 1,
        },
    };
    let (mut history_memory, h) = history::memory(4);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_init(h, history::config(4)) }),
        0
    );
    let (mut scratch, scratch_length) = snapshots_api::workspace();
    let plan = OpenIec61850ArenaBrcbCapturePlan {
        model,
        model_length,
        workspace: scratch.as_mut_ptr().cast(),
        workspace_length: scratch_length,
        members: ptr::dangling(),
        count: usize::MAX,
        time: [0, 0, 0, 1, 0, 0],
    };
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, server_length, &mut driver, &mut peer, true);
    let original = define(&e, &mut driver, &mut peer, false, 7);
    let fields = [
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$BR$r1$ResvTms",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$BR$r1$RptEna",
        },
    ];
    let mut bytes = [0; 1024];
    let n = encode_write_request_into(
        8,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &fields,
            )),
            values: BorrowedDataValues::from_slice(&[
                BorrowedData::Integer(60),
                BorrowedData::Boolean(true),
            ]),
        },
        &mut bytes,
    )
    .unwrap();
    let response = history::exchange_history(
        server,
        server_length,
        rcb,
        rcb_length,
        h,
        &mut driver,
        &mut peer,
        &bytes[..n],
        OWNER,
        b"stable",
    );
    assert!(decode_write_response_borrowed(&response).is_ok());
    let command = [OpenIec61850ArenaServerRcbCommand { kind: 3, value: 1 }];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_control(rcb, rcb_length, OWNER, 1, command.as_ptr(), 1)
        }),
        0
    );
    let mut result = OpenIec61850ArenaBrcbCapture {
        kind: 77,
        ..Default::default()
    };
    let capture = |identity, now, result: &mut OpenIec61850ArenaBrcbCapture| {
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_capture_named_history(
                rcb,
                rcb_length,
                OWNER,
                now,
                h,
                OpenIec61850ArenaBrcbCapturePlan {
                    time: [0, 0, 0, u8::try_from(now).unwrap(), 0, 0],
                    ..plan
                },
                identity,
                result,
            )
        })
    };
    assert_eq!(capture(original, 1, &mut result), 6);
    assert_eq!(
        (
            result.kind,
            info(rcb, rcb_length).sequence,
            history::inspect(h).records
        ),
        (77, 0, 0)
    );
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_enable_versioning(model, model_length, 501, &raw mut version)
        }),
        0
    );
    assert_eq!((version.namespace, version.generation), (501, 1));
    version.namespace = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_enable_versioning(model, model_length, 502, &raw mut version)
        }),
        6
    );
    assert_eq!(version.namespace, 99);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_enable_versioning(model, model_length, 501, &raw mut version)
        }),
        0
    );
    assert_eq!(capture(original, 1, &mut result), 0);
    assert_eq!((result.kind, result.reason), (1, 4));
    assert_eq!(result.entry_id, 11u64.to_be_bytes());
    let mut retained_source = OpenIec61850ArenaBrcbRecordInfo::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_history_record_info(h, 0, &raw mut retained_source)
        }),
        0
    );
    assert_eq!(
        (
            retained_source.qualified,
            retained_source.model_namespace,
            retained_source.model_generation
        ),
        (1, 501, 1)
    );
    assert_eq!(
        (
            retained_source.data_set.namespace,
            retained_source.data_set.slot,
            retained_source.data_set.generation
        ),
        (original.namespace, original.slot, original.generation)
    );
    assert_eq!(retained_source.entry_id, result.entry_id);
    let original_record = retained_source;
    assert!(
        decode_write_response_borrowed(&named_write(
            &e,
            &mut driver,
            &mut peer,
            original,
            9,
            false
        ))
        .is_ok()
    );
    assert_eq!(info(rcb, rcb_length).pending_members, 1);
    assert!(!current(&e));
    // Unqualified event staging may not silently erase the original window's proof.
    assert!(
        decode_confirmed_error(&exchange(
            &e,
            &mut driver,
            &mut peer,
            &write(10, true),
            2,
            true
        ))
        .is_ok()
    );
    assert!(!current(&e));
    assert_eq!(info(rcb, rcb_length).pending_members, 1);
    assert!(
        decode_write_response_borrowed(&exchange(
            &e,
            &mut driver,
            &mut peer,
            &write(11, true),
            2,
            false
        ))
        .is_ok()
    );
    assert!(current(&e));
    let n = encode_delete_named_variable_list_request_into(
        12,
        BorrowedDeleteNamedVariableListRequest {
            scope: DeleteScope::Specific,
            names: BorrowedObjectNames::from_slice(&[ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"set",
            }]),
            domain: None,
        },
        VariableAccessLimits::default(),
        &mut bytes,
    )
    .unwrap();
    assert!(
        decode_delete_named_variable_list_response(&exchange(
            &e,
            &mut driver,
            &mut peer,
            &bytes[..n],
            8,
            false
        ))
        .is_ok()
    );
    let replacement = define(&e, &mut driver, &mut peer, true, 13);
    assert_eq!(
        (replacement.slot, replacement.generation),
        (original.slot, original.generation + 1)
    );
    result.kind = 77;
    assert_eq!(capture(original, 100, &mut result), 6);
    assert_eq!(capture(replacement, 100, &mut result), 6);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_history_record_info(h, 0, &raw mut retained_source)
        }),
        0
    );
    assert_eq!(
        (
            retained_source.entry_id,
            retained_source.model_generation,
            retained_source.data_set.generation
        ),
        (
            original_record.entry_id,
            original_record.model_generation,
            original_record.data_set.generation
        )
    );
    assert_eq!(
        (
            result.kind,
            info(rcb, rcb_length).pending_members,
            info(rcb, rcb_length).sequence,
            history::inspect(h).records
        ),
        (77, 1, 1, 1)
    );
    let discard = [
        OpenIec61850ArenaServerRcbCommand { kind: 2, value: 0 },
        OpenIec61850ArenaServerRcbCommand { kind: 8, value: 0 },
        OpenIec61850ArenaServerRcbCommand { kind: 2, value: 1 },
        OpenIec61850ArenaServerRcbCommand { kind: 3, value: 1 },
    ];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_control(rcb, rcb_length, OWNER, 1, discard.as_ptr(), 4)
        }),
        0
    );
    // Empty window alone cannot relabel retained old-generation records.
    assert_eq!(capture(replacement, 100, &mut result), 6);
    assert_eq!(info(rcb, rcb_length).sequence, 1);
    let fields = [
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$BR$r1$RptEna",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$BR$r1$PurgeBuf",
        },
        fields[1],
    ];
    let n = encode_write_request_into(
        14,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &fields,
            )),
            values: BorrowedDataValues::from_slice(&[
                BorrowedData::Boolean(false),
                BorrowedData::Boolean(true),
                BorrowedData::Boolean(true),
            ]),
        },
        &mut bytes,
    )
    .unwrap();
    let response = history::exchange_history(
        server,
        server_length,
        rcb,
        rcb_length,
        h,
        &mut driver,
        &mut peer,
        &bytes[..n],
        OWNER,
        b"stable",
    );
    assert!(decode_write_response_borrowed(&response).is_ok());
    assert_eq!(history::inspect(h).records, 0);
    assert!(
        decode_write_response_borrowed(&exchange(
            &e,
            &mut driver,
            &mut peer,
            &write(15, false),
            2,
            false
        ))
        .is_ok()
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_control(rcb, rcb_length, OWNER, 1, command.as_ptr(), 1)
        }),
        0
    );
    assert_eq!(capture(replacement, 1, &mut result), 0);
    assert_eq!(result.entry_id, 12u64.to_be_bytes());
    assert!(
        decode_confirmed_error(&named_write(
            &e,
            &mut driver,
            &mut peer,
            replacement,
            16,
            true
        ))
        .is_ok()
    );
    assert!(!current(&e));
    declarations[0].member.index = 1;
    e.events.bindings = declarations.as_ptr();
    assert!(
        decode_write_response_borrowed(&named_write(
            &e,
            &mut driver,
            &mut peer,
            replacement,
            17,
            true
        ))
        .is_ok()
    );
    assert!(current(&e));
    assert_eq!(info(rcb, rcb_length).pending_members, 1);
    assert!(
        decode_write_response_borrowed(&exchange(
            &e,
            &mut driver,
            &mut peer,
            &write(18, false),
            2,
            false
        ))
        .is_ok()
    );
    assert_eq!(capture(replacement, 6, &mut result), 0);
    assert_eq!(
        (result.kind, result.reason, info(rcb, rcb_length).sequence),
        (2, 0x50, 3)
    );
    assert_eq!(result.entry_id, 13u64.to_be_bytes());
    for index in 0..2 {
        let mut delivery = OpenIec61850ArenaBrcbDelivery::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_queue_brcb_history(
                    server,
                    server_length,
                    6,
                    h,
                    OWNER,
                    0x7b80,
                    &raw mut delivery,
                )
            }),
            0
        );
        let mut wire = drain_at(server, server_length, &mut driver, 6);
        let BorrowedMmsEvent::Data(encoded) =
            super::super::super::super::super::event(&mut peer, &mut wire)
        else {
            panic!()
        };
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(encoded, InformationReportLimits::default())
                .unwrap(),
            ReportClass::Buffered,
            2,
        )
        .unwrap();
        assert_eq!(report.entry_id, Some((12u64 + index).to_be_bytes()));
        let actual: Vec<_> = report.members().map(|m| (m.index, m.value)).collect();
        if index == 0 {
            assert_eq!(
                actual,
                [
                    (
                        0,
                        BorrowedAccessResult::Success(BorrowedData::Boolean(true))
                    ),
                    (
                        1,
                        BorrowedAccessResult::Success(BorrowedData::Boolean(false))
                    )
                ]
            );
        } else {
            assert_eq!(
                actual,
                [(
                    1,
                    BorrowedAccessResult::Success(BorrowedData::Boolean(true))
                )]
            );
        }
    }
    // Independent persistent source survives original owner retirement; all ABI calls are counted.
    let setup = [
        OpenIec61850ArenaServerRcbCommand { kind: 2, value: 0 },
        OpenIec61850ArenaServerRcbCommand { kind: 5, value: 1 },
    ];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_control(
                rcb,
                rcb_length,
                OWNER,
                6,
                setup.as_ptr(),
                setup.len(),
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_set_buffering(rcb, rcb_length, 2, 6) }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_set_buffering(rcb, rcb_length, 1, 6) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_history_disconnect(
                rcb,
                rcb_length,
                h,
                OpenIec61850Bytes {
                    data: b"stable".as_ptr(),
                    length: 6,
                },
                OWNER,
                6,
            )
        }),
        0
    );
    assert_eq!(
        (
            info(rcb, rcb_length).enabled,
            info(rcb, rcb_length).owner_present,
            info(rcb, rcb_length).wake_at
        ),
        (0, 0, 7)
    );
    result.kind = 77;
    assert_eq!(capture(replacement, 7, &mut result), 6);
    assert_eq!(result.kind, 77);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_capture_buffered_named_history(
                rcb,
                rcb_length,
                7,
                h,
                plan,
                replacement,
                rcb.cast(),
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_capture_buffered_named_history(
                rcb,
                rcb_length,
                7,
                h,
                plan,
                original,
                &raw mut result,
            )
        }),
        6
    );
    assert_eq!(result.kind, 77);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_capture_buffered_named_history(
                rcb,
                rcb_length,
                7,
                h,
                plan,
                replacement,
                &raw mut result,
            )
        }),
        0
    );
    assert_eq!(
        (result.kind, result.reason, result.entry_id),
        (1, 8, 14u64.to_be_bytes())
    );
    assert_eq!(
        (info(rcb, rcb_length).sequence, history::inspect(h).records),
        (4, 3)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_set_buffering(rcb, rcb_length, 0, 6) }),
        6
    );
    assert_eq!(info(rcb, rcb_length).wake_at, 8);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_set_buffering(rcb, rcb_length, 0, 8) }),
        0
    );
    result.kind = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_capture_buffered_named_history(
                rcb,
                rcb_length,
                8,
                h,
                plan,
                replacement,
                &raw mut result,
            )
        }),
        6
    );
    assert_eq!(result.kind, 77);
    // Same fair cursor drives disconnected qualified captures. All global refusals precede
    // fairness; selected history capacity pressure yields to the healthy original stream.
    let mut scheduler_layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_publication_scheduler_layout(&raw mut scheduler_layout)
        }),
        0
    );
    let mut scheduler_memory = vec![0u128; scheduler_layout.bytes.div_ceil(16)];
    let scheduler = scheduler_memory.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_publication_scheduler_init(scheduler, scheduler_layout.bytes, 2)
        }),
        0
    );
    let mut second_profile = profile;
    second_profile.integrity_period_ms = 1;
    let (mut second_memory, second_length) = super::rcb(second_profile);
    let second_rcb = second_memory.as_mut_ptr().cast();
    let (mut refused_memory, refused_history) = history::memory(2);
    let mut refused_config = history::config(2);
    refused_config.encoding.maximum_fields = 2;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_history_init(refused_history, refused_config)
        }),
        0
    );
    for (r, length) in [(second_rcb, second_length), (rcb, rcb_length)] {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_rcb_set_buffering(r, length, 1, 8) }),
            0
        );
    }
    let targets = [
        OpenIec61850ArenaBrcbCaptureTarget {
            rcb: second_rcb,
            rcb_length: second_length,
            history: refused_history,
            plan,
            identity: replacement,
        },
        OpenIec61850ArenaBrcbCaptureTarget {
            rcb,
            rcb_length,
            history: h,
            plan,
            identity: replacement,
        },
    ];
    let mut polled = OpenIec61850ArenaBrcbCaptureSchedule {
        kind: 77,
        ..Default::default()
    };
    let poll = |items: &[OpenIec61850ArenaBrcbCaptureTarget], now, out| {
        no_alloc(|| unsafe {
            openiec61850_arena_publication_scheduler_capture_brcb(
                scheduler,
                scheduler_layout.bytes,
                now,
                items.as_ptr(),
                items.len(),
                out,
            )
        })
    };
    assert_eq!(poll(&[targets[0], targets[0]], 9, &raw mut polled), 1);
    assert_eq!(polled.kind, 77);
    let mut stale = targets;
    stale[1].identity = original;
    assert_eq!(poll(&stale, 9, &raw mut polled), 6);
    assert_eq!(polled.kind, 77);
    assert_eq!(poll(&targets, 9, second_rcb.cast()), 1);
    assert_eq!(poll(&targets, 9, &raw mut polled), 4);
    assert_eq!(
        (
            polled.kind,
            polled.index,
            polled.status,
            polled.capture.kind
        ),
        (2, 0, 4, 0)
    );
    assert_eq!(
        (
            info(second_rcb, second_length).sequence,
            history::inspect(refused_history).records
        ),
        (0, 0)
    );
    assert_eq!(poll(&targets, 9, &raw mut polled), 0);
    assert_eq!(
        (
            polled.kind,
            polled.index,
            polled.status,
            polled.capture.kind,
            polled.capture.reason
        ),
        (1, 1, 0, 1, 8)
    );
    assert_eq!(
        (info(rcb, rcb_length).sequence, history::inspect(h).records),
        (5, 4)
    );
    polled.kind = 77;
    assert_eq!(poll(&targets, 8, &raw mut polled), 6);
    assert_eq!(polled.kind, 77);
    // Failed global preflight did not move fairness away from the still-blocked first source.
    assert_eq!(poll(&targets, 10, &raw mut polled), 4);
    assert_eq!((polled.kind, polled.index), (2, 0));
    let group_config = OpenIec61850ArenaBrcbCaptureGroupConfig {
        maximum_streams: 2,
        maximum_record_bytes: 1024,
    };
    let mut group_layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_capture_group_layout(group_config, &raw mut group_layout)
        }),
        0
    );
    let mut group_memory = vec![0u128; group_layout.bytes.div_ceil(16)];
    let group = group_memory.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_capture_group_init(group, group_layout.bytes, group_config)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_capture_group_init(group, group_layout.bytes, group_config)
        }),
        6
    );
    // The first history is full: a late second encoding refusal must not evict its oldest record.
    let before_history = history::inspect(h);
    let before_sequence = info(rcb, rcb_length).sequence;
    let mut transaction = [targets[1], targets[0]];
    let sentinel = OpenIec61850ArenaBrcbCapture {
        kind: 77,
        reason: 88,
        entry_id: [99; 8],
    };
    let mut receipts = [sentinel; 2];
    let atomic = |items: &[OpenIec61850ArenaBrcbCaptureTarget], at, out| {
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_capture_group(
                group,
                group_layout.bytes,
                at,
                items.as_ptr(),
                items.len(),
                out,
            )
        })
    };
    assert_eq!(
        atomic(&[transaction[0], transaction[0]], 12, receipts.as_mut_ptr()),
        1
    );
    assert_eq!(atomic(&transaction, 12, group.cast()), 1);
    let mut stale_transaction = transaction;
    stale_transaction[1].identity = original;
    assert_eq!(atomic(&stale_transaction, 12, receipts.as_mut_ptr()), 6);
    assert_eq!(atomic(&transaction, 12, receipts.as_mut_ptr()), 4);
    for receipt in receipts {
        assert_eq!(
            (receipt.kind, receipt.reason, receipt.entry_id),
            (77, 88, [99; 8])
        );
    }
    assert_eq!(
        (
            history::inspect(h).records,
            history::inspect(h).lost,
            history::inspect(h).next_entry_id
        ),
        (
            before_history.records,
            before_history.lost,
            before_history.next_entry_id
        )
    );
    assert_eq!(
        (
            info(rcb, rcb_length).sequence,
            info(second_rcb, second_length).sequence
        ),
        (before_sequence, 0)
    );
    let (mut accepted_memory, accepted_history) = history::memory(2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_history_init(accepted_history, history::config(2))
        }),
        0
    );
    transaction[1].history = accepted_history;
    // Retry at the earlier original time proves the aborted transaction observed no source time.
    assert_eq!(atomic(&transaction, 10, receipts.as_mut_ptr()), 0);
    assert_eq!(
        (receipts[0].kind, receipts[0].reason, receipts[0].entry_id),
        (1, 8, before_history.next_entry_id)
    );
    assert_eq!(
        (receipts[1].kind, receipts[1].reason, receipts[1].entry_id),
        (1, 8, 11u64.to_be_bytes())
    );
    assert_eq!(
        (history::inspect(h).records, history::inspect(h).lost),
        (before_history.records, before_history.lost + 1)
    );
    assert_eq!(
        (
            info(rcb, rcb_length).sequence,
            info(second_rcb, second_length).sequence
        ),
        (before_sequence + 1, 1)
    );
    assert_eq!(
        (
            info(rcb, rcb_length).wake_at,
            info(second_rcb, second_length).wake_at
        ),
        (11, 11)
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_capture_group(
                group,
                group_layout.bytes,
                10,
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_capture_group_deinit(group, group_layout.bytes)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_brcb_capture_group_deinit(group, group_layout.bytes)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(accepted_history) }),
        0
    );
    accepted_memory.fill(0);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_publication_scheduler_deinit(scheduler, scheduler_layout.bytes)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(second_rcb, second_length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(refused_history) }),
        0
    );
    second_memory.fill(0);
    refused_memory.fill(0);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_brcb_history_deinit(h) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_snapshot_reports_deinit(plan.workspace, scratch_length)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_events_deinit(e.events.arena, event_length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, model_length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(rcb, rcb_length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, server_length) }),
        0
    );
    history_memory.fill(0);
}
