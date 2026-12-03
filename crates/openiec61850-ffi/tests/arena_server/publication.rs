//! Four original native owners, explicit report events and saved-reply exactly-once publication.
#![allow(
    clippy::too_many_lines,
    reason = "Keep original region and invocation lifetimes through late refusal, commit and recovery"
)]
use super::super::super::{outbox_api, report_api};
use super::*;
use openiec61850_mms::caller_ied::report::*;
#[path = "candidate_plans.rs"]
mod candidate_plans;
fn report(value: bool) -> Vec<u8> {
    let header = CallerIedReportHeader {
        report_id: "write",
        class: ReportClass::Unbuffered,
        options: [0, 0],
        sequence: None,
        timestamp: None,
        data_set: None,
        buffer_overflow: None,
        entry_id: None,
        configuration_revision: None,
        subsequence: None,
        more_segments: false,
        member_count: 1,
    };
    let values = [CallerReportMember {
        index: 0,
        reference: None,
        reason: None,
        value: BorrowedAccessResult::Success(BorrowedData::Boolean(value)),
    }];
    let mut output = [0; 256];
    let used = encode_ied_report_into(
        header,
        &values,
        &mut [0],
        CallerIedReportEncodeLimits::default(),
        &mut output,
    )
    .unwrap();
    output[..used].to_vec()
}
fn publication(
    region: OpenIec61850ArenaReportOutboxRef,
    packet: &OpenIec61850ArenaReportOutboxInput,
) -> OpenIec61850ArenaReportPublication {
    OpenIec61850ArenaReportPublication {
        outbox: region,
        packets: packet,
        count: 1,
    }
}
fn input(bytes: &[u8]) -> OpenIec61850ArenaReportOutboxInput {
    OpenIec61850ArenaReportOutboxInput {
        encoded: span(bytes),
        class_: 1,
        not_before: 1,
        deadline: 100,
    }
}
#[test]
fn published_native_write_rolls_back_on_full_outbox_and_duplicate_journal() {
    for encoding in [0, 1] {
        let (mut connection, length) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut memory, model_length) = model();
        let model = memory.as_mut_ptr().cast();
        let (mut log, log_length) = journal(encoding);
        let log = log.as_mut_ptr().cast();
        let (mut storage, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut storage, &mut upper, true);
        let mut driver = driver();
        connect_server(server, length, &mut driver, &mut peer, true);
        let mut queue = outbox_api::new_queue(outbox_api::queue_config(1), 7, 1);
        let q = queue.region();
        let prior = report(true);
        let prior_input = input(&prior);
        let mut receipt = OpenIec61850ArenaReportOutboxBatch::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_outbox_enqueue(
                    q.arena,
                    q.length,
                    1,
                    &raw const prior_input,
                    1,
                    &raw mut receipt,
                )
            }),
            0
        );
        let prior_token = receipt.first;
        let mut committed_token = prior_token;
        for attempt in 0..3u32 {
            let desired = attempt == 2;
            let values = [BorrowedData::Boolean(desired); 2];
            let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
            let request = BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
                values: BorrowedDataValues::from_slice(&values),
            };
            peer.queue_write::<Infallible>(
                70 + attempt,
                50,
                request,
                VariableAccessLimits::default(),
            )
            .unwrap();
            driver.backend.rx = drain(&mut peer, 1);
            until(server, length, &mut driver, 2);
            let tags = [span(b"a"), span(b"b")];
            let mut binding = binding(log, log_length);
            binding.record = OpenIec61850ArenaJournalRecordInput {
                present: 1,
                time_key: 1,
                entry_id: span(&[1]),
                time: span(&[0, 0, 0, 1]),
                tags: tags.as_ptr(),
                count: 2,
            };
            let mut bytes = report(desired);
            let expected = bytes.clone();
            let packet = input(&bytes);
            let calls = driver.backend.calls;
            if attempt == 0 {
                let alias = OpenIec61850ArenaReportPublication {
                    outbox: OpenIec61850ArenaReportOutboxRef {
                        arena: model,
                        length: model_length,
                    },
                    ..publication(q, &packet)
                };
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_server_dispatch_published_model(
                            server,
                            length,
                            1,
                            model,
                            model_length,
                            policy(127, 11),
                            binding,
                            alias,
                        )
                    }),
                    1
                );
            }
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_dispatch_published_model(
                        server,
                        length,
                        1,
                        model,
                        model_length,
                        policy(127, 11),
                        binding,
                        publication(q, &packet),
                    )
                }),
                0
            );
            assert_eq!(driver.backend.calls, calls);
            bytes.fill(0);
            let mut wire = drain_server(server, length, &mut driver);
            let BorrowedMmsEvent::Data(data) =
                super::super::super::super::event(&mut peer, &mut wire)
            else {
                panic!()
            };
            if attempt == 1 {
                assert_eq!(decode_write_response_borrowed(data).unwrap().0, 71);
                assert_eq!(
                    peer.accept_received_write_response::<Infallible>(
                        1,
                        Some(2),
                        VariableAccessLimits::default()
                    )
                    .unwrap()
                    .0,
                    71
                );
                committed_token = outbox_api::head(q).0.token;
                assert_eq!(committed_token.serial, prior_token.serial + 1);
                assert_eq!(outbox_api::head(q).1, expected);
            } else {
                assert_eq!(
                    decode_confirmed_error(data).unwrap().invoke_id,
                    70 + attempt
                );
                peer.accept_received_negative_response::<Infallible>(1)
                    .unwrap();
            }
            assert_eq!(usage(log, log_length), usize::from(attempt != 0));
            let expected_value = if attempt == 0 { 0xff } else { 0 };
            assert_eq!(copied(model, model_length, 0), [0x83, 1, expected_value]);
            assert_eq!(copied(model, model_length, 1), [0x83, 1, expected_value]);
            if attempt == 0 {
                outbox_api::retire(q, prior_token);
            } else {
                assert_eq!(outbox_api::head(q).0.token, committed_token);
            }
        }
        outbox_api::deinit_queue(q);
        assert_eq!(
            unsafe { openiec61850_arena_journal_store_deinit(log, log_length) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_arena_model_deinit(model, model_length) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_arena_server_deinit(server, length) },
            0
        );
    }
}

#[test]
fn saved_native_write_reply_does_not_repeat_committed_report_or_journal() {
    for candidate in [false, true] {
        saved_reply_lifecycle(candidate);
    }
}
fn saved_reply_lifecycle(candidate: bool) {
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let mut c = super::super::config();
    c.maximum_variables = 16;
    c.maximum_batch = 16;
    let mut layout = OpenIec61850ArenaModelLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_model_layout(c, &raw mut layout) },
        0
    );
    let mut model_memory = vec![0u128; layout.bytes.div_ceil(16)];
    let model = model_memory.as_mut_ptr().cast();
    let names = (0..16).map(|n| format!("b{n:02}")).collect::<Vec<_>>();
    let rows = names
        .iter()
        .map(|name| OpenIec61850ArenaModelVariable {
            scope: 0,
            writable: 1,
            domain: span(&[]),
            item: span(name.as_bytes()),
            schema: span(&[0x83, 0]),
            value: span(&[0x83, 1, 0xff]),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_init(model, layout.bytes, c, rows.as_ptr(), rows.len())
        }),
        0
    );
    let mut jc = config(0);
    jc.page.maximum_variables = 16;
    let mut jl = OpenIec61850ArenaJournalStoreLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_layout(jc, &raw mut jl) },
        0
    );
    let mut log_memory = vec![0u128; jl.bytes.div_ceil(16)];
    let log = log_memory.as_mut_ptr().cast();
    let log_name = OpenIec61850ArenaListName {
        scope: 1,
        domain: ptr::null(),
        domain_length: 0,
        item: b"log".as_ptr(),
        item_length: 3,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_init(log, jl.bytes, jc, log_name, 0)
        }),
        0
    );
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    driver.blocked = true;
    let pressure = report_api::packet();
    let mut injected = 0;
    loop {
        let status = no_alloc(|| unsafe {
            openiec61850_arena_server_queue_report(
                server,
                length,
                1,
                span(&pressure),
                report_api::limits(),
            )
        });
        if status == OPENIEC61850_STATUS_INVALID_STATE {
            break;
        }
        assert_eq!(status, 0);
        injected += 1;
        assert!(injected < 1024);
    }
    let refs = names
        .iter()
        .map(|name| ObjectName::VmdSpecific(name.as_bytes()))
        .collect::<Vec<_>>();
    let values = [BorrowedData::Boolean(false); 16];
    peer.queue_write::<Infallible>(
        99,
        50,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &refs,
            )),
            values: BorrowedDataValues::from_slice(&values),
        },
        VariableAccessLimits::default(),
    )
    .unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, length, &mut driver, 2);
    let tags = names.iter().map(|n| span(n.as_bytes())).collect::<Vec<_>>();
    let mut binding = binding(log, jl.bytes);
    binding.record = OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(&[1]),
        time: span(&[0, 0, 0, 1]),
        tags: tags.as_ptr(),
        count: 16,
    };
    let mut queue = outbox_api::new_queue(outbox_api::queue_config(1), 7, 1);
    let q = queue.region();
    let packet_bytes = report(false);
    let packet = input(&packet_bytes);
    let (mut candidate_memory, candidate_length) = candidate_plans::workspace();
    let candidate_arena = candidate_memory.as_mut_ptr().cast();
    let candidate_members = [candidate_plans::member(0, 0)];
    let candidate_plan = [OpenIec61850ArenaCandidateReportPlan {
        header: candidate_plans::header(1),
        members: candidate_members.as_ptr(),
        count: 1,
        not_before: 1,
        deadline: 100,
    }];
    let candidate_reports = OpenIec61850ArenaCandidateReportPublication {
        arena: candidate_arena,
        length: candidate_length,
        outbox: q,
        plans: candidate_plan.as_ptr(),
        count: 1,
    };
    let dispatch = || unsafe {
        if candidate {
            openiec61850_arena_server_dispatch_candidate_model(
                server,
                length,
                1,
                model,
                layout.bytes,
                policy(127, 11),
                binding,
                candidate_reports,
            )
        } else {
            openiec61850_arena_server_dispatch_published_model(
                server,
                length,
                1,
                model,
                layout.bytes,
                policy(127, 11),
                binding,
                publication(q, &packet),
            )
        }
    };
    assert_eq!(no_alloc(dispatch), 4);
    assert_eq!(poll(server, length, &mut driver).saved_reply, 1);
    let token = outbox_api::head(q).0.token;
    assert_eq!(usage(log, jl.bytes), 1);
    assert_eq!(outbox_api::head(q).0.reports, 1);
    assert_eq!(no_alloc(dispatch), 6);
    driver.blocked = false;
    let mut wire = drain_server(server, length, &mut driver);
    let mut reports = 0;
    let mut completed = false;
    for _ in 0..100_000 {
        if let Some(BorrowedMmsEvent::Data(data)) =
            peer.poll_next(&mut wire, context()).unwrap().event
        {
            if decode_write_response_borrowed(data).is_ok() {
                completed = true;
                break;
            }
            assert_eq!(data, pressure);
            reports += 1;
            assert!(reports <= injected);
        }
    }
    assert!(completed);
    assert_eq!(reports, injected);
    assert_eq!(
        peer.accept_received_write_response::<Infallible>(
            1,
            Some(16),
            VariableAccessLimits::default()
        )
        .unwrap()
        .0,
        99
    );
    assert_eq!(usage(log, jl.bytes), 1);
    assert_eq!(outbox_api::head(q).0.token, token);
    for index in 0..16 {
        assert_eq!(copied(model, layout.bytes, index), [0x83, 1, 0]);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_candidate_reports_deinit(candidate_arena, candidate_length)
        }),
        0
    );
    outbox_api::deinit_queue(q);
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_deinit(log, jl.bytes) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_model_deinit(model, layout.bytes) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(server, length) },
        0
    );
}
