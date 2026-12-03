//! Several original journal owners: shared and independent destinations publish as one unit.
use super::*;
#[test]
fn routed_shared_and_independent_journals_refuse_late_duplicate_and_retry_without_partial_state() {
    routed_original_owners(false);
}
#[test]
fn process_read_only_inputs_share_original_rcbs_and_routed_journals_atomically() {
    routed_original_owners(true);
}
fn routed_original_owners(process: bool) {
    fixture(!process, |model| {
        streams(true, 7, |streams| {
            let mut bytes = [[[0; 256]; 2]; 2];
            let mut slots = bytes
                .each_mut()
                .map(|row| row.each_mut().map(|b| CallerJournalRecordSlot::new(b)));
            let mut journals = slots
                .iter_mut()
                .zip([b"first".as_slice(), b"second"])
                .map(|(slots, name)| {
                    CallerJournalStore::attach(
                        ObjectName::VmdSpecific(name),
                        slots,
                        CallerJournalStoreLimits::default(),
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            let seed = [(b"seed".as_slice(), [0x83, 1, 0].as_slice())];
            journals[1]
                .append(
                    BorrowedJournalDataEntry {
                        entry_id: b"one",
                        time: &[0, 0, 0, 0],
                        variables: BorrowedJournalEncodedVariables::from_slice(&seed),
                    },
                    0,
                )
                .unwrap();
            let mut controls = core::array::from_fn::<_, 3, _>(|_| {
                let mut c = CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x40).unwrap());
                c.configure(0, true, c.triggers()).unwrap();
                c
            });
            let original = NAMES.map(|n| model.get(n).unwrap().encoded().to_vec());
            for failure in [Some(false), Some(true), None] {
                let result = route(
                    model,
                    streams,
                    &mut journals,
                    &mut controls,
                    failure,
                    process,
                );
                assert_eq!(result.is_ok(), failure.is_none());
                if failure.is_some() {
                    assert_eq!(journals[0].len(), 0);
                    assert_eq!(journals[1].len(), 1);
                    assert_eq!(
                        NAMES.map(|n| model.get(n).unwrap().encoded().to_vec()),
                        original
                    );
                    for c in &controls {
                        assert_eq!(c.entries(), 0);
                        assert_eq!(c.last_now(), Some(0));
                    }
                    for r in streams.iter() {
                        assert_eq!(r.changes().pending_count(), 0);
                    }
                }
            }
            assert_eq!(journals[0].len(), 2);
            assert_eq!(journals[1].len(), 2);
            assert_eq!(journals[0].entry_at(0).unwrap().cursor.entry_id, b"one");
            assert_eq!(journals[0].entry_at(1).unwrap().cursor.entry_id, b"two");
            assert_eq!(journals[1].entry_at(0).unwrap().cursor.entry_id, b"one");
            assert_eq!(journals[1].entry_at(1).unwrap().cursor.entry_id, b"three");
            for c in controls {
                assert_eq!(c.entries(), 1);
                assert_eq!(c.last_now(), Some(1));
            }
            assert_eq!(streams[0].changes().ready_at(), Some(6));
            assert_eq!(streams[1].changes().ready_at(), Some(8));
        });
    });
}
fn route(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    streams: &mut [CallerMmsReportRuntime<'_, '_, '_>; 2],
    journals: &mut [CallerJournalStore<'_, '_, '_>],
    controls: &mut [CallerMmsLogControl; 3],
    failure: Option<bool>,
    process: bool,
) -> Result<usize, CallerMmsReportRuntimeError> {
    let binding = bindings();
    let mut members = [mappings(); 5];
    let mut previous = [[0; 64]; 5];
    let mut candidate = [[0; 64]; 5];
    let mut data = [[[0; 64]; 2]; 5];
    let mut values = data
        .each_mut()
        .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
    let mut staging = members
        .iter_mut()
        .zip(previous.iter_mut())
        .zip(candidate.iter_mut())
        .zip(values.iter_mut())
        .map(
            |(((members, previous), candidate), values)| CallerMmsReportEventStaging {
                bindings: &binding,
                members,
                previous,
                candidate,
                values,
                projection: CallerMmsReadLimits::default(),
            },
        );
    let mut reports = streams
        .iter_mut()
        .map(|r| CallerMmsReportEventTarget::new(r, staging.next().unwrap()))
        .collect::<Vec<_>>();
    let mut cells = [[None; 2]; 2];
    let mut destinations = journals
        .iter_mut()
        .zip(cells.iter_mut())
        .map(|(journal, pending)| CallerMmsLogJournalDestination { journal, pending })
        .collect::<Vec<_>>();
    let mut logs = controls
        .iter_mut()
        .enumerate()
        .map(|(index, control)| CallerMmsRoutedLogEventTarget {
            destination: if index < 2 {
                0
            } else if failure == Some(false) {
                9
            } else {
                1
            },
            producer: CallerMmsSharedLogEventTarget {
                control,
                staging: staging.next().unwrap(),
                record: Some(CallerMmsJournalRecord {
                    entry_id: match index {
                        0 => b"one",
                        1 => b"two",
                        _ => {
                            if failure == Some(true) {
                                b"one"
                            } else {
                                b"three"
                            }
                        }
                    },
                    ..record()
                }),
            },
        })
        .collect::<Vec<_>>();
    let mut controls = [None, None, None];
    let mut batches = [None, None];
    let result = super::super::changes::with_assignments(model, [10, 20], process, |p| {
        p.stage_report_events_routed_logs(
            if failure.is_some() { 9 } else { 1 },
            &mut reports,
            &mut destinations,
            &mut logs,
            CallerMmsRoutedLogPending {
                controls: &mut controls,
                journals: &mut batches,
            },
        )
    });
    assert!(controls.iter().all(Option::is_none));
    assert!(batches.iter().all(Option::is_none));
    result
}
