//! Final-candidate projection, common producer parity and whole derived-batch rollback.
#![allow(
    clippy::too_many_lines,
    reason = "Keep original prepared source/workspaces through late refusal and publication"
)]
use super::*;
fn mapping(index: usize, source: usize) -> CallerMmsReportMemberMapping<'static> {
    CallerMmsReportMemberMapping {
        index,
        source,
        selection: None,
        reference: Some("LD/a"),
        reason: Some(0x40),
    }
}
fn plan<'a>(members: &'a [CallerMmsReportMemberMapping<'a>]) -> CallerMmsCandidateReportPlan<'a> {
    CallerMmsCandidateReportPlan {
        header: CallerIedReportHeader {
            options: [0x54, 0],
            ..header(0, false)
        },
        members,
        not_before: 1,
        deadline: 100,
    }
}
#[test]
fn candidate_projection_shares_range_continuations_and_explicit_branch_profile() {
    struct Permit;
    impl CallerMmsAccessPolicy for Permit {
        fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
            true
        }
        fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
            true
        }
    }
    let integer = BorrowedTypeDescription::Integer(16);
    let inner = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&integer),
    };
    let schema = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&inner),
    };
    let old = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let old_rows = [BorrowedData::Array(BorrowedDataValues::from_slice(&old)); 2];
    let mut bytes = [0; 128];
    let length = encode_data_into(
        BorrowedData::Array(BorrowedDataValues::from_slice(&old_rows)),
        &mut bytes,
    )
    .unwrap();
    let value = CallerMmsValue::attach(
        &mut bytes,
        length,
        Some(BorrowedType::from_node(&schema)),
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let mut rows = [CallerMmsVariable::new(NAMES[0], value, true)];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let first = [BorrowedData::Integer(10), BorrowedData::Integer(20)];
    let last = [BorrowedData::Integer(30), BorrowedData::Integer(40)];
    let parents = [
        BorrowedData::Array(BorrowedDataValues::from_slice(&first)),
        BorrowedData::Array(BorrowedDataValues::from_slice(&last)),
    ];
    let proposed = [BorrowedData::Array(BorrowedDataValues::from_slice(
        &parents,
    ))];
    let mut raw = [0; 128];
    let mut scratch = [CallerMmsWriteBuffer::new(&mut raw)];
    let prepared = model
        .prepare_selected_authorized_write(
            BorrowedVariables::from_names(&NAMES[..1]),
            BorrowedDataValues::from_slice(&proposed),
            CallerMmsWriteLimits::default(),
            &mut scratch,
            &mut Permit,
        )
        .unwrap();
    let range = [
        AlternateAccessStep::IndexRange {
            low_index: 0,
            number_of_elements: 2,
        },
        AlternateAccessStep::Index(1),
    ];
    let selection = Some(BorrowedAlternateAccess::Path(
        BorrowedAccessPath::from_slice(&range),
    ));
    let mut output = [0xa5; 128];
    let count = prepared
        .encode_candidate_projection_into(0, selection, CallerMmsReadLimits::default(), &mut output)
        .unwrap();
    let BorrowedData::Array(values) = decode_data_borrowed(&output[..count]).unwrap() else {
        panic!()
    };
    assert_eq!(values.iter().collect::<Vec<_>>(), [first[1], last[1]]);
    assert!(output[count..].iter().all(|b| *b == 0xa5));
    for capacity in 0..count {
        output.fill(0xa5);
        assert!(
            prepared
                .encode_candidate_projection_into(
                    0,
                    selection,
                    CallerMmsReadLimits::default(),
                    &mut output[..capacity]
                )
                .is_err()
        );
        assert_eq!(output, [0xa5; 128]);
    }
    let a = [AlternateAccessStep::Index(0), AlternateAccessStep::Index(0)];
    let b = [AlternateAccessStep::Index(1), AlternateAccessStep::Index(1)];
    let branches = [
        BorrowedAccessBranch {
            component_name: Some(b"a"),
            path: BorrowedAccessPath::from_slice(&a),
        },
        BorrowedAccessBranch {
            component_name: Some(b"b"),
            path: BorrowedAccessPath::from_slice(&b),
        },
    ];
    let selection = Some(BorrowedAlternateAccess::Branches(
        BorrowedAccessBranches::from_slice(&branches),
    ));
    assert!(
        prepared
            .encode_candidate_projection_into(
                0,
                selection,
                CallerMmsReadLimits::default(),
                &mut output
            )
            .is_err()
    );
    assert_eq!(output, [0xa5; 128]);
    let count = prepared
        .encode_candidate_projection_into(
            0,
            selection,
            CallerMmsReadLimits {
                allow_branch_structure: true,
                ..CallerMmsReadLimits::default()
            },
            &mut output,
        )
        .unwrap();
    let BorrowedData::Structure(values) = decode_data_borrowed(&output[..count]).unwrap() else {
        panic!()
    };
    assert_eq!(values.iter().collect::<Vec<_>>(), [first[0], last[1]]);
    drop(prepared);
    assert_eq!(
        model.get(NAMES[0]).unwrap().value().unwrap(),
        BorrowedData::Array(BorrowedDataValues::from_slice(&old_rows))
    );
}
#[test]
fn derived_segment_values_survive_later_model_and_packet_workspace_reuse() {
    fixture(|model| {
        let names = members();
        let variables = BorrowedVariables::from_slice(&names);
        let proposed = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut raw = [[0; 32]; 2];
        let mut scratch = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let prepared = model
            .prepare_selected_authorized_write(
                variables,
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut ProbePolicy::default(),
            )
            .unwrap();
        let first = [CallerMmsReportMemberMapping {
            selection: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Index(1),
            )),
            ..mapping(0, 1)
        }];
        let last = [mapping(1, 0)];
        let plans = [
            CallerMmsCandidateReportPlan {
                header: CallerIedReportHeader {
                    options: [0x54, 0x40],
                    ..header(0, true)
                },
                ..plan(&first)
            },
            CallerMmsCandidateReportPlan {
                header: CallerIedReportHeader {
                    options: [0x54, 0x40],
                    ..header(1, false)
                },
                ..plan(&last)
            },
        ];
        let mut value_bytes = [[0xa5; 32]; 2];
        let mut value_scratch = value_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut packet_bytes = [[0xa5; 256]; 2];
        let mut packets = packet_bytes
            .each_mut()
            .map(|b| CallerMmsWriteBuffer::new(b));
        let mut queue_bytes = [[0; 256]; 2];
        let mut slots = queue_bytes
            .each_mut()
            .map(|b| CallerReportOutboxSlot::new(b));
        let mut outbox = CallerReportOutbox::new(&mut slots, outbox_limits(2), 7, 1).unwrap();
        let mut journal_bytes = [0; 256];
        let mut journal_slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
        let mut journal = CallerJournalStore::attach(
            LOG,
            &mut journal_slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let receipt = prepared
            .publish_logged_candidate_reports(
                &mut journal,
                record(),
                &mut outbox,
                &plans,
                CallerMmsReadLimits::default(),
                CallerIedReportEncodeLimits::default(),
                &mut value_scratch,
                &mut packets,
                &mut [0],
                &mut [0; 2],
                1,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            (receipt.first.serial, receipt.last.serial, journal.len()),
            (1, 2, 1)
        );
        for packet in packets {
            packet.into_storage().0.fill(0);
        }
        for value in value_scratch {
            value.into_storage().0.fill(0);
        }
        let later = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
        model
            .write_selected_authorized_atomic(
                variables,
                BorrowedDataValues::from_slice(&later),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut ProbePolicy::default(),
            )
            .unwrap();
        for index in 0..2 {
            let head = outbox.front().unwrap();
            let envelope = decode_information_report_borrowed(
                head.encoded,
                InformationReportLimits::default(),
            )
            .unwrap();
            let report = CallerIedReport::decode(envelope, ReportClass::Unbuffered, 2).unwrap();
            let member = report.members().next().unwrap();
            assert_eq!(member.index, index);
            assert_eq!(member.reference, Some("LD/a"));
            assert_eq!(member.reason, Some(0x40));
            if index == 0 {
                assert_eq!(
                    member.value,
                    BorrowedAccessResult::Success(BorrowedData::Integer(129))
                );
            } else {
                let BorrowedAccessResult::Success(BorrowedData::Array(values)) = member.value
                else {
                    panic!()
                };
                assert_eq!(
                    values.iter().collect::<Vec<_>>(),
                    [BorrowedData::Integer(1), proposed[0]]
                );
            }
            let token = head.token;
            outbox.retire(token).unwrap();
        }
        for (index, proposed) in proposed.iter().enumerate() {
            let value = journal
                .entry_at(0)
                .unwrap()
                .variables
                .iter()
                .nth(index)
                .unwrap()
                .value;
            let BorrowedData::Array(values) = value else {
                panic!()
            };
            assert_eq!(
                values.iter().collect::<Vec<_>>(),
                [BorrowedData::Integer(1), *proposed]
            );
        }
    });
}
#[test]
fn malformed_late_mapping_and_every_short_packet_preserve_complete_output() {
    fixture(|model| {
        let before = snapshot(model);
        let names = members();
        let proposed = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut raw = [[0; 32]; 2];
        let mut scratch = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let prepared = model
            .prepare_selected_authorized_write(
                BorrowedVariables::from_slice(&names),
                BorrowedDataValues::from_slice(&proposed),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut ProbePolicy::default(),
            )
            .unwrap();
        let good = [mapping(0, 0), mapping(1, 1)];
        let mut value_bytes = [[0xa5; 32]; 2];
        let mut values = value_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut output = [0xa5; 256];
        let count = prepared
            .encode_candidate_report_into(
                plan(&good),
                CallerMmsReadLimits::default(),
                CallerIedReportEncodeLimits::default(),
                &mut values,
                &mut [0],
                &mut output,
            )
            .unwrap();
        for capacity in 0..count {
            output.fill(0xa5);
            assert!(
                prepared
                    .encode_candidate_report_into(
                        plan(&good),
                        CallerMmsReadLimits::default(),
                        CallerIedReportEncodeLimits::default(),
                        &mut values,
                        &mut [0],
                        &mut output[..capacity]
                    )
                    .is_err()
            );
            assert_eq!(output, [0xa5; 256]);
        }
        for bad in [
            CallerMmsReportMemberMapping {
                source: 99,
                ..good[1]
            },
            CallerMmsReportMemberMapping {
                index: 0,
                ..good[1]
            },
            CallerMmsReportMemberMapping {
                index: 2,
                ..good[1]
            },
            CallerMmsReportMemberMapping {
                reference: None,
                ..good[1]
            },
            CallerMmsReportMemberMapping {
                reason: Some(0x80),
                ..good[1]
            },
            CallerMmsReportMemberMapping {
                selection: Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::Index(99),
                )),
                ..good[1]
            },
        ] {
            output.fill(0xa5);
            assert!(
                prepared
                    .encode_candidate_report_into(
                        plan(&[good[0], bad]),
                        CallerMmsReadLimits::default(),
                        CallerIedReportEncodeLimits::default(),
                        &mut values,
                        &mut [0],
                        &mut output
                    )
                    .is_err()
            );
            assert_eq!(output, [0xa5; 256]);
        }
        output.fill(0xa5);
        assert!(
            prepared
                .encode_candidate_report_into(
                    plan(&good),
                    CallerMmsReadLimits {
                        max_projection_work: 0,
                        ..CallerMmsReadLimits::default()
                    },
                    CallerIedReportEncodeLimits::default(),
                    &mut values,
                    &mut [0],
                    &mut output
                )
                .is_err()
        );
        assert_eq!(output, [0xa5; 256]);
        drop(prepared);
        assert_eq!(snapshot(model), before);
    });
}
#[test]
fn derived_batch_refuses_late_projection_or_outbox_pressure_without_publication() {
    for failure in 0..3 {
        fixture(|model| {
            let before = snapshot(model);
            let names = members();
            let proposed = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
            let mut raw = [[0; 32]; 2];
            let mut scratch = raw.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            let prepared = model
                .prepare_selected_authorized_write(
                    BorrowedVariables::from_slice(&names),
                    BorrowedDataValues::from_slice(&proposed),
                    CallerMmsWriteLimits::default(),
                    &mut scratch,
                    &mut ProbePolicy::default(),
                )
                .unwrap();
            let first = [mapping(0, 0)];
            let last = [CallerMmsReportMemberMapping {
                source: if failure == 0 { 99 } else { 1 },
                ..mapping(1, 1)
            }];
            let plans = [plan(&first), plan(&last)];
            let mut value_bytes = [[0; 32]; 1];
            let mut values = value_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            let mut packet_bytes = [[0; 256]; 2];
            let mut packets = packet_bytes
                .each_mut()
                .map(|b| CallerMmsWriteBuffer::new(b));
            let mut queue_bytes = [[0; 256]; 2];
            let mut slots = queue_bytes
                .each_mut()
                .map(|b| CallerReportOutboxSlot::new(b));
            let mut outbox = CallerReportOutbox::new(
                &mut slots,
                outbox_limits(if failure == 1 { 1 } else { 2 }),
                7,
                1,
            )
            .unwrap();
            let mut journal_bytes = [0; 256];
            let mut journal_slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
            let mut journal = CallerJournalStore::attach(
                LOG,
                &mut journal_slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            let mut lengths = [0; 2];
            assert!(
                prepared
                    .publish_logged_candidate_reports(
                        &mut journal,
                        record(),
                        &mut outbox,
                        &plans,
                        CallerMmsReadLimits::default(),
                        CallerIedReportEncodeLimits::default(),
                        &mut values,
                        &mut packets,
                        &mut [0],
                        &mut lengths[..if failure == 2 { 1 } else { 2 }],
                        1
                    )
                    .is_err()
            );
            assert_eq!(snapshot(model), before);
            assert!(journal.is_empty());
            assert!(outbox.is_empty());
            let token = outbox
                .enqueue_encoded(&packet(), ReportClass::Unbuffered, 1, 1, 100)
                .unwrap();
            assert_eq!(token.serial, 1);
        });
    }
}
