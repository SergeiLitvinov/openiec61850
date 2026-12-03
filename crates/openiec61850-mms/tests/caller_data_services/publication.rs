//! Typed reply preflight and original named/explicit Write with all-or-none publication.
#![allow(
    clippy::too_many_lines,
    reason = "One original service runtime is checked before and after late refusal and commit"
)]
use super::*;
use openiec61850_mms::{caller_ied::report::*, journal::*};
#[test]
fn typed_published_write_retains_original_reply_and_all_stores_on_pressure() {
    for named in [false, true] {
        fixture_with_list(None, named, |services, calls| {
            let mut bytes = [0; 256];
            let mut slots = [CallerReportOutboxSlot::new(&mut bytes)];
            let mut outbox = CallerReportOutbox::new(
                &mut slots,
                CallerReportOutboxLimits {
                    maximum_reports: 1,
                    maximum_report_bytes: 256,
                    maximum_total_bytes: 256,
                    encoding: CallerIedReportEncodeLimits::default(),
                },
                7,
                1,
            )
            .unwrap();
            let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
            let report_members = [0, 1].map(|index| CallerReportMember {
                index,
                reference: None,
                reason: None,
                value: BorrowedAccessResult::Success(values[index]),
            });
            let entries = [CallerReportOutboxEntry {
                payload: CallerReportOutboxPayload::Produce {
                    header: CallerIedReportHeader {
                        report_id: "event",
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
                        member_count: 2,
                    },
                    members: &report_members,
                },
                not_before: 1,
                deadline: 100,
            }];
            let prior = outbox
                .enqueue_batch(&entries, &mut [0], &mut [0], 1)
                .unwrap();
            let mut journal_bytes = [0; 128];
            let mut journal_slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
            let mut journal = CallerJournalStore::attach(
                ObjectName::VmdSpecific(b"log"),
                &mut journal_slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            let mut request = write(&NAMES, &values);
            if named {
                request.value = BorrowedMmsRequest::Write(BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::VariableListName(
                        ObjectName::AssociationSpecific(b"ds"),
                    ),
                    values: BorrowedDataValues::from_slice(&values),
                });
            }
            let mut output = [0x66; 256];
            assert!(
                services
                    .handle_service_published(
                        request,
                        &mut output[..1],
                        &mut journal,
                        journal_record(),
                        CallerMmsReportPublication {
                            outbox: &mut outbox,
                            entries: &entries,
                            inclusion: &mut [0],
                            lengths: &mut [0],
                            now: 1,
                        }
                    )
                    .is_err()
            );
            assert_eq!(calls.get(), 0);
            assert!(matches!(
                services.handle_service_published(
                    request,
                    &mut output,
                    &mut journal,
                    journal_record(),
                    CallerMmsReportPublication {
                        outbox: &mut outbox,
                        entries: &entries,
                        inclusion: &mut [0],
                        lengths: &mut [0],
                        now: 1,
                    }
                ),
                Err(CallerMmsDataServiceError::Publication(
                    CallerMmsPublicationError::Reports(CallerReportOutboxError::Capacity)
                ))
            ));
            assert_eq!(output, [0x66; 256]);
            assert!(journal.is_empty());
            assert_eq!(outbox.front().unwrap().token, prior.first);
            for name in NAMES {
                assert_eq!(
                    services.model().get(name).unwrap().value().unwrap(),
                    BorrowedData::Integer(1)
                );
            }
            outbox.retire(prior.first).unwrap();
            let metadata_calls = Cell::new(0);
            let mut directory = [0; 2];
            let mut read_policy = JournalPolicy::default();
            let mut inclusion = [0];
            let mut lengths = [0];
            let mut runtime = services.with_discovery_journal_publication(
                &mut directory,
                CallerMmsDirectoryLimits::default(),
                &mut journal,
                &mut read_policy,
                |_| None,
                |_| {
                    metadata_calls.set(metadata_calls.get() + 1);
                    Some(journal_record())
                },
                CallerMmsReportPublication {
                    outbox: &mut outbox,
                    entries: &entries,
                    inclusion: &mut inclusion,
                    lengths: &mut lengths,
                    now: 1,
                },
            );
            let BorrowedMmsRequest::Write(write) = request.value else {
                panic!()
            };
            let mut input = [0; 256];
            let used = encode_write_request_into(129, write, &mut input).unwrap();
            let length = runtime
                .adapter()
                .handle_pdu(&input[..used], &mut output)
                .unwrap();
            assert_eq!(metadata_calls.get(), 1);
            let (id, results) = decode_write_response_borrowed(&output[..length]).unwrap();
            assert_eq!(id, 129);
            assert!(results.iter().all(|r| r == WriteResult::Success));
            drop(runtime);
            assert_eq!((journal.len(), outbox.len()), (1, 1));
            assert_eq!(outbox.front().unwrap().token.serial, prior.first.serial + 1);
            for (index, name) in NAMES.iter().enumerate() {
                assert_eq!(
                    services.model().get(*name).unwrap().value().unwrap(),
                    values[index]
                );
                assert_eq!(
                    journal
                        .entry_at(0)
                        .unwrap()
                        .variables
                        .iter()
                        .nth(index)
                        .unwrap()
                        .value,
                    values[index]
                );
            }
        });
    }
}
