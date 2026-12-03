//! Counted native final-candidate derivation, alias refusal and source lifetime fixtures.
#![allow(
    clippy::too_many_lines,
    reason = "Original native owners survive late mapping refusal and complete commit"
)]
use super::*;
pub(super) fn config() -> OpenIec61850ArenaCandidateReportConfig {
    OpenIec61850ArenaCandidateReportConfig {
        maximum_reports: 2,
        maximum_members: 2,
        maximum_value_bytes: 128,
        maximum_packet_bytes: 256,
        maximum_data_set_members: 2,
        maximum_fields: 16,
        maximum_depth: 8,
        maximum_nodes: 64,
        maximum_work: 4096,
        allow_branch_structure: 0,
    }
}
pub(super) fn workspace() -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_candidate_reports_layout(config(), &raw mut layout)
        }),
        0
    );
    assert!(layout.alignment <= core::mem::align_of::<u128>());
    let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_candidate_reports_init(
                bytes.as_mut_ptr().cast(),
                layout.bytes,
                config(),
            )
        }),
        0
    );
    (bytes, layout.bytes)
}
pub(super) fn header(count: usize) -> OpenIec61850ArenaCandidateReportHeader {
    OpenIec61850ArenaCandidateReportHeader {
        report_id: span(b"write"),
        class_: 1,
        options: [0; 2],
        sequence: 0,
        timestamp: span(&[]),
        data_set: span(&[]),
        buffer_overflow: 0,
        entry_id: span(&[]),
        configuration_revision: 0,
        subsequence: 0,
        more_segments: 0,
        member_count: count,
    }
}
pub(super) fn member(index: usize, source: usize) -> OpenIec61850ArenaCandidateReportMember {
    OpenIec61850ArenaCandidateReportMember {
        index,
        source,
        alternate_access: span(&[]),
        has_reference: 0,
        reference: span(&[]),
        has_reason: 0,
        reason: 0,
    }
}
fn array_model() -> (Vec<u128>, usize) {
    let c = super::super::super::config();
    let mut layout = OpenIec61850ArenaModelLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_model_layout(c, &raw mut layout) },
        0
    );
    let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
    let integer = BorrowedTypeDescription::Integer(16);
    let schema = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&integer),
    };
    let mut encoded_type = [0; 128];
    let nt = encode_type_into(
        BorrowedType::from_node(&schema),
        TypeLimits::default(),
        &mut encoded_type,
    )
    .unwrap();
    let old = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let mut encoded = [0; 128];
    let n = encode_data_into(
        BorrowedData::Array(BorrowedDataValues::from_slice(&old)),
        &mut encoded,
    )
    .unwrap();
    let rows = [b"a", b"b"].map(|name| OpenIec61850ArenaModelVariable {
        scope: 0,
        writable: 1,
        domain: span(&[]),
        item: span(name),
        schema: span(&encoded_type[..nt]),
        value: span(&encoded[..n]),
    });
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_init(
                bytes.as_mut_ptr().cast(),
                layout.bytes,
                c,
                rows.as_ptr(),
                rows.len(),
            )
        }),
        0
    );
    (bytes, layout.bytes)
}
#[test]
fn native_candidate_scalar_and_parent_are_derived_after_late_refusal() {
    for named in [false, true] {
        candidate_lifecycle(named);
    }
}
fn candidate_lifecycle(use_named_set: bool) {
    let (mut connection, length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut memory, model_length) = array_model();
    let model = memory.as_mut_ptr().cast();
    let (mut log, log_length) = journal(0);
    let log = log.as_mut_ptr().cast();
    let (mut work, work_length) = workspace();
    let work = work.as_mut_ptr().cast();
    let mut queue = outbox_api::new_queue(
        OpenIec61850ArenaReportOutboxConfig {
            maximum_members: 2,
            ..outbox_api::queue_config(2)
        },
        7,
        1,
    );
    let q = queue.region();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, length, &mut driver, &mut peer, true);
    let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
    let variables = names.map(|name| BorrowedVariableSpecification {
        name,
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(1),
        )),
    });
    let set = ObjectName::AssociationSpecific(b"ds");
    if use_named_set {
        peer.queue_define_named_variable_list::<Infallible>(
            60,
            50,
            BorrowedNamedVariableList {
                name: set,
                variables: BorrowedVariables::from_slice(&variables),
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
        driver.backend.rx = drain(&mut peer, 1);
        until(server, length, &mut driver, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_model(
                    server,
                    length,
                    1,
                    model,
                    model_length,
                    policy(127, 11),
                )
            }),
            0
        );
        let mut wire = drain_server(server, length, &mut driver);
        assert!(matches!(
            super::super::super::super::super::event(&mut peer, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        peer.accept_received_define_named_variable_list_response::<Infallible>(1)
            .unwrap();
    }
    let proposed = [BorrowedData::Integer(20), BorrowedData::Integer(40)];
    let mut selected = [0; 32];
    let ns = BorrowedAlternateAccess::Selection(AlternateAccessStep::Index(1))
        .encode_field_into(VariableAccessLimits::default(), &mut selected)
        .unwrap();
    let tags = [span(b"a"), span(b"b")];
    let mut journal = binding(log, log_length);
    journal.record = OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(&[1]),
        time: span(&[0, 0, 0, 1]),
        tags: tags.as_ptr(),
        count: 2,
    };
    let mut committed = OpenIec61850ArenaReportToken::default();
    for attempt in 0..2u32 {
        peer.queue_write::<Infallible>(
            70 + attempt,
            50,
            BorrowedWriteRequest {
                variables: if use_named_set {
                    BorrowedVariableAccess::VariableListName(set)
                } else {
                    BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                        &variables,
                    ))
                },
                values: BorrowedDataValues::from_slice(&proposed),
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
        driver.backend.rx = drain(&mut peer, 1);
        until(server, length, &mut driver, 2);
        let members = [
            OpenIec61850ArenaCandidateReportMember {
                alternate_access: span(&selected[..ns]),
                ..member(0, 1)
            },
            member(1, if attempt == 0 { 99 } else { 0 }),
        ];
        let plans = [OpenIec61850ArenaCandidateReportPlan {
            header: header(2),
            members: members.as_ptr(),
            count: 2,
            not_before: 1,
            deadline: 100,
        }];
        let p = OpenIec61850ArenaCandidateReportPublication {
            arena: work,
            length: work_length,
            outbox: q,
            plans: plans.as_ptr(),
            count: 1,
        };
        let calls = driver.backend.calls;
        let alias = OpenIec61850ArenaCandidateReportPublication {
            arena: model,
            length: model_length,
            ..p
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_candidate_model(
                    server,
                    length,
                    1,
                    model,
                    model_length,
                    policy(127, 11),
                    journal,
                    alias,
                )
            }),
            1
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_candidate_model(
                    server,
                    length,
                    1,
                    model,
                    model_length,
                    policy(127, 11),
                    journal,
                    p,
                )
            }),
            0
        );
        assert_eq!(driver.backend.calls, calls);
        let mut wire = drain_server(server, length, &mut driver);
        let BorrowedMmsEvent::Data(data) =
            super::super::super::super::super::event(&mut peer, &mut wire)
        else {
            panic!()
        };
        if attempt == 0 {
            assert_eq!(decode_confirmed_error(data).unwrap().invoke_id, 70);
            peer.accept_received_negative_response::<Infallible>(1)
                .unwrap();
            assert_eq!(usage(log, log_length), 0);
            assert_eq!(outbox_api::head(q).0.present, 0);
        } else {
            assert_eq!(decode_write_response_borrowed(data).unwrap().0, 71);
            peer.accept_received_write_response::<Infallible>(
                1,
                Some(2),
                VariableAccessLimits::default(),
            )
            .unwrap();
            let (head, bytes) = outbox_api::head(q);
            committed = head.token;
            assert_eq!(committed.serial, 1);
            let envelope=openiec61850_mms::variable_access::information_report::decode_information_report_borrowed(&bytes,openiec61850_mms::variable_access::information_report::InformationReportLimits::default()).unwrap();
            let report = CallerIedReport::decode(envelope, ReportClass::Unbuffered, 2).unwrap();
            let mut values = report.members();
            assert_eq!(
                values.next().unwrap().value,
                BorrowedAccessResult::Success(BorrowedData::Integer(40))
            );
            let BorrowedAccessResult::Success(BorrowedData::Array(values)) =
                values.next().unwrap().value
            else {
                panic!()
            };
            assert_eq!(
                values.iter().collect::<Vec<_>>(),
                [BorrowedData::Integer(1), BorrowedData::Integer(20)]
            );
            assert_eq!(usage(log, log_length), 1);
        }
    }
    selected.fill(0); // No source path or plan pointer survives dispatch.
    assert_eq!(outbox_api::head(q).0.token, committed);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_candidate_reports_deinit(work, work_length) }),
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_candidate_reports_deinit(work, work_length) },
        6
    );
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
#[test]
fn candidate_layout_and_failed_init_preserve_outputs_and_allow_retry() {
    let mut out = OpenIec61850ArenaReportOutboxLayout {
        bytes: 99,
        alignment: 99,
    };
    for bad in [
        OpenIec61850ArenaCandidateReportConfig {
            maximum_reports: 0,
            ..config()
        },
        OpenIec61850ArenaCandidateReportConfig {
            maximum_members: usize::MAX,
            ..config()
        },
        OpenIec61850ArenaCandidateReportConfig {
            allow_branch_structure: 2,
            ..config()
        },
    ] {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_candidate_reports_layout(bad, &raw mut out) }),
            1
        );
        assert_eq!((out.bytes, out.alignment), (99, 99));
    }
    assert_eq!(
        unsafe { openiec61850_arena_candidate_reports_layout(config(), &raw mut out) },
        0
    );
    let mut bytes = vec![0u128; out.bytes.div_ceil(16)];
    let arena = bytes.as_mut_ptr().cast::<c_void>();
    assert_eq!(
        unsafe { openiec61850_arena_candidate_reports_init(arena, out.bytes - 1, config()) },
        1
    );
    assert_eq!(
        unsafe { openiec61850_arena_candidate_reports_init(arena, out.bytes, config()) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_candidate_reports_init(arena, out.bytes, config()) },
        6
    );
    assert_eq!(
        unsafe { openiec61850_arena_candidate_reports_deinit(arena, out.bytes) },
        0
    );
}
