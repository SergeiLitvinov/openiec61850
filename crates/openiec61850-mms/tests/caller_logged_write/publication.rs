//! Original prepared-candidate and three-participant publication fixtures.
use super::*;
use openiec61850_mms::caller_ied::report::*;
use openiec61850_mms::variable_access::information_report::*;
#[path = "candidate_reports.rs"]
mod candidate_reports;
#[path = "events.rs"]
mod events;
fn header(subsequence: u16, more_segments: bool) -> CallerIedReportHeader<'static> {
    CallerIedReportHeader {
        report_id: "write-event",
        class: ReportClass::Unbuffered,
        options: [0x40, 0x40],
        sequence: Some(255),
        timestamp: None,
        data_set: None,
        buffer_overflow: None,
        entry_id: None,
        configuration_revision: None,
        subsequence: Some(subsequence),
        more_segments,
        member_count: 2,
    }
}
fn outbox_limits(count: usize) -> CallerReportOutboxLimits {
    CallerReportOutboxLimits {
        maximum_reports: count,
        maximum_report_bytes: 256,
        maximum_total_bytes: count * 256,
        encoding: CallerIedReportEncodeLimits::default(),
    }
}
fn packet() -> Vec<u8> {
    let mut bytes = [0; 256];
    let n = encode_ied_report_into(
        header(0, false),
        &[],
        &mut [0],
        outbox_limits(1).encoding,
        &mut bytes,
    )
    .unwrap();
    bytes[..n].to_vec()
}
#[test]
fn prepared_journal_owns_input_and_aborted_append_preserves_retained_history() {
    let mut bytes = [[0xa5; 128]; 2];
    let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
    let mut journal =
        CallerJournalStore::attach(LOG, &mut slots, CallerJournalStoreLimits::default()).unwrap();
    let mut source = vec![0x83, 1, 0x7f];
    let values = [(&b"a"[..], source.as_slice())];
    let pending = journal
        .prepare_append(
            BorrowedJournalDataEntry {
                entry_id: b"one",
                time: &[0, 0, 0, 1],
                variables: BorrowedJournalEncodedVariables::from_slice(&values),
            },
            1,
        )
        .unwrap();
    assert_eq!(pending.retained_count(), 0);
    let original = pending.encoded().to_vec();
    source.fill(0); // No original data pointer survives preparation.
    assert_eq!(pending.encoded(), original);
    pending.commit();
    assert_eq!(journal.len(), 1);
    assert_eq!(
        journal
            .entry_at(0)
            .unwrap()
            .variables
            .iter()
            .next()
            .unwrap()
            .value,
        BorrowedData::Boolean(true)
    );
    let pending = journal
        .prepare_append(
            BorrowedJournalDataEntry {
                entry_id: b"two",
                time: &[0, 0, 0, 2],
                variables: BorrowedJournalEncodedVariables::from_slice(&[(
                    &b"a"[..],
                    &[0x83, 1, 0][..],
                )]),
            },
            2,
        )
        .unwrap();
    assert_eq!(pending.retained_count(), 1);
    drop(pending);
    assert_eq!(journal.len(), 1);
    assert_eq!(journal.entry_at(0).unwrap().cursor.entry_id, b"one");
    assert_eq!(
        journal
            .entry_at(0)
            .unwrap()
            .variables
            .iter()
            .next()
            .unwrap()
            .value,
        BorrowedData::Boolean(true)
    );
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Same original prepared candidate views must survive atomic publication and exact journal/report readback"
)]
fn prepared_write_can_abort_and_candidate_views_publish_full_final_parents() {
    fixture(|model| {
        let before = snapshot(model);
        let members = members();
        let variables = BorrowedVariables::from_slice(&members);
        let values = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut storage = [[0; 32]; 2];
        let mut scratch = storage.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut policy = ProbePolicy::default();
        let prepared = model
            .prepare_selected_authorized_write(
                variables,
                BorrowedDataValues::from_slice(&values),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut policy,
            )
            .unwrap();
        assert_eq!(prepared.len(), 2);
        assert!(!prepared.is_empty());
        assert_eq!(prepared.variable(1).unwrap().name, NAMES[1]);
        assert!(prepared.candidate(2).is_none());
        drop(prepared);
        assert_eq!(snapshot(model), before);
        let prepared = model
            .prepare_selected_authorized_write(
                variables,
                BorrowedDataValues::from_slice(&values),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut policy,
            )
            .unwrap();
        let candidates = [
            prepared.candidate(0).unwrap(),
            prepared.candidate(1).unwrap(),
        ];
        let report_members = [0, 1].map(|index| CallerReportMember {
            index,
            reference: None,
            reason: None,
            value: BorrowedAccessResult::Success(candidates[index]),
        });
        let entries = [
            CallerReportOutboxEntry {
                payload: CallerReportOutboxPayload::Produce {
                    header: header(0, true),
                    members: &report_members[..1],
                },
                not_before: 1,
                deadline: 100,
            },
            CallerReportOutboxEntry {
                payload: CallerReportOutboxPayload::Produce {
                    header: header(1, false),
                    members: &report_members[1..],
                },
                not_before: 1,
                deadline: 100,
            },
        ];
        let mut journal_bytes = [0; 256];
        let mut journal_slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
        let mut journal = CallerJournalStore::attach(
            LOG,
            &mut journal_slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let mut packets = [[0; 256]; 2];
        let mut slots = packets.each_mut().map(|b| CallerReportOutboxSlot::new(b));
        let mut outbox = CallerReportOutbox::new(&mut slots, outbox_limits(2), 7, 1).unwrap();
        let receipt = prepared
            .publish_logged_reports(
                &mut journal,
                record(),
                CallerMmsReportPublication {
                    outbox: &mut outbox,
                    entries: &entries,
                    inclusion: &mut [0],
                    lengths: &mut [0; 2],
                    now: 1,
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!((receipt.first.serial, receipt.last.serial), (1, 2));
        assert_eq!((journal.len(), outbox.len()), (1, 2));
        for index in 0..2 {
            let parent = model.get(NAMES[index]).unwrap().value().unwrap();
            assert_eq!(parent, candidates[index]);
            assert_eq!(
                journal
                    .entry_at(0)
                    .unwrap()
                    .variables
                    .iter()
                    .nth(index)
                    .unwrap()
                    .value,
                parent
            );
            let BorrowedData::Array(children) = parent else {
                panic!()
            };
            assert_eq!(
                children.iter().collect::<Vec<_>>(),
                [BorrowedData::Integer(1), values[index]]
            );
            let head = outbox.front().unwrap();
            let envelope = decode_information_report_borrowed(
                head.encoded,
                InformationReportLimits::default(),
            )
            .unwrap();
            let report = CallerIedReport::decode(envelope, ReportClass::Unbuffered, 2).unwrap();
            assert_eq!(report.subsequence, Some(u16::try_from(index).unwrap()));
            assert_eq!(
                report.members().next().unwrap().value,
                BorrowedAccessResult::Success(parent)
            );
            let token = head.token;
            outbox.retire(token).unwrap();
        }
    });
}
#[test]
fn journal_and_late_report_failures_preserve_all_original_participants() {
    for failure in 0..5 {
        fixture(|model| {
            let before = snapshot(model);
            let members = members();
            let values = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
            let mut storage = [[0; 32]; 2];
            let mut scratch = storage.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            let mut journal_bytes = [[0; 256]; 2];
            let mut journal_slots = journal_bytes
                .each_mut()
                .map(|b| CallerJournalRecordSlot::new(b));
            let mut journal = CallerJournalStore::attach(
                LOG,
                &mut journal_slots,
                CallerJournalStoreLimits {
                    max_record_bytes: if failure == 0 { 2 } else { 256 },
                    ..CallerJournalStoreLimits::default()
                },
            )
            .unwrap();
            let mut bytes = [[0xa5; 256]; 3];
            let mut slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
            let mut outbox = CallerReportOutbox::new(
                &mut slots,
                outbox_limits(if failure == 1 { 2 } else { 3 }),
                7,
                if failure == 4 { u64::MAX - 1 } else { 1 },
            )
            .unwrap();
            let original = packet();
            let token = outbox
                .enqueue_encoded(&original, ReportClass::Unbuffered, 1, 1, 100)
                .unwrap();
            let prepared = model
                .prepare_selected_authorized_write(
                    BorrowedVariables::from_slice(&members),
                    BorrowedDataValues::from_slice(&values),
                    CallerMmsWriteLimits::default(),
                    &mut scratch,
                    &mut ProbePolicy::default(),
                )
                .unwrap();
            let good = CallerReportOutboxEntry {
                payload: CallerReportOutboxPayload::Encoded {
                    bytes: &original,
                    class: ReportClass::Unbuffered,
                },
                not_before: 1,
                deadline: 100,
            };
            let second = if failure == 2 {
                CallerReportOutboxEntry {
                    payload: CallerReportOutboxPayload::Encoded {
                        bytes: &[0],
                        class: ReportClass::Unbuffered,
                    },
                    ..good
                }
            } else if failure == 3 {
                CallerReportOutboxEntry {
                    deadline: 1,
                    ..good
                }
            } else {
                good
            };
            assert!(
                prepared
                    .publish_logged_reports(
                        &mut journal,
                        record(),
                        CallerMmsReportPublication {
                            outbox: &mut outbox,
                            entries: &[good, second],
                            inclusion: &mut [],
                            lengths: &mut [0; 2],
                            now: 1,
                        }
                    )
                    .is_err()
            );
            assert_eq!(snapshot(model), before);
            assert!(journal.is_empty());
            assert_eq!(outbox.len(), 1);
            assert_eq!(outbox.front().unwrap().token, token);
            assert_eq!(outbox.front().unwrap().encoded, original);
            outbox.retire(token).unwrap();
            let next = outbox
                .enqueue_encoded(&original, ReportClass::Unbuffered, 1, 1, 100)
                .unwrap();
            assert_eq!(next.serial, token.serial + 1);
        });
    }
}
#[test]
fn no_report_trigger_still_commits_model_and_journal_without_queue_observation() {
    fixture(|model| {
        let members = members();
        let values = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let mut storage = [[0; 32]; 2];
        let mut scratch = storage.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut bytes = [0; 256];
        let mut slots = [CallerReportOutboxSlot::new(&mut bytes)];
        let mut outbox = CallerReportOutbox::new(&mut slots, outbox_limits(1), 7, 1).unwrap();
        let mut journal_bytes = [0; 256];
        let mut journal_slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
        let mut journal = CallerJournalStore::attach(
            LOG,
            &mut journal_slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let prepared = model
            .prepare_selected_authorized_write(
                BorrowedVariables::from_slice(&members),
                BorrowedDataValues::from_slice(&values),
                CallerMmsWriteLimits::default(),
                &mut scratch,
                &mut ProbePolicy::default(),
            )
            .unwrap();
        assert_eq!(
            prepared
                .publish_logged_reports(
                    &mut journal,
                    record(),
                    CallerMmsReportPublication {
                        outbox: &mut outbox,
                        entries: &[],
                        inclusion: &mut [],
                        lengths: &mut [],
                        now: 90,
                    }
                )
                .unwrap(),
            None
        );
        assert_eq!(journal.len(), 1);
        assert!(outbox.is_empty());
        outbox
            .enqueue_encoded(&packet(), ReportClass::Unbuffered, 1, 1, 100)
            .unwrap();
    });
}
