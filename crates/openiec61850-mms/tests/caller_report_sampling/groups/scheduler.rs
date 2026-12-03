//! Fair original periodic producers across shared and independent bounded journals.
use super::*;

fn controls() -> [CallerMmsLogControl; 3] {
    core::array::from_fn(|i| {
        let triggers = TriggerOptions::from_wire(0x48).unwrap();
        let mut control = if i == 0 {
            CallerMmsLogControl::new_with_reason_code(2, triggers)
        } else {
            CallerMmsLogControl::new(2, triggers)
        };
        control.configure_period(0, Some(5)).unwrap();
        control.configure(0, true, control.triggers()).unwrap();
        control
    })
}

fn assert_journal_page(journal: &CallerJournalStore<'_, '_, '_>, id: &[u8], include_reason: bool) {
    let query = BorrowedJournalQuery {
        name: journal.name(),
        start: None,
        stop: None,
        after: None,
        variables: BorrowedJournalFilters::from_slice(&[]),
    };
    let limits = JournalLimits::default();
    let mut wire = [0; 256];
    let n = journal
        .encode_read_response_into(7, query, |_| Some(1), limits, &mut wire)
        .unwrap();
    let (_, page) = decode_read_journal_borrowed(&wire[..n], limits).unwrap();
    assert_eq!(page.entries.len(), 1);
    let entry = page.entries.iter().next().unwrap();
    assert_eq!(entry.cursor.entry_id, id);
    assert_eq!(entry.variables.len(), 2);
    let original = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let expected = [
        BorrowedData::Integer(2),
        BorrowedData::Array(BorrowedDataValues::from_slice(&original)),
    ];
    for (i, var) in entry.variables.iter().enumerate() {
        assert_eq!(var.tag, record().tags[i]);
        if include_reason {
            let BorrowedData::Structure(fields) = var.value else {
                panic!("expected reason")
            };
            assert_eq!(fields.len(), 2);
            let mut fields = fields.iter();
            assert_eq!(fields.next(), Some(expected[i]));
            assert!(
                matches!(fields.next(), Some(BorrowedData::BitString(bits)) if bits.bytes == [8] && bits.unused_bits == 2)
            );
        } else {
            assert_eq!(var.value, expected[i]);
        }
    }
}
#[test]
fn fair_periodic_shared_journal_pressure_yields_and_lower_time_retry_keeps_original_history() {
    fixture(true, |model| {
        let mut shared_bytes = [[0; 256]; 1];
        let mut independent_bytes = [[0; 256]; 1];
        let mut shared_slots = shared_bytes
            .each_mut()
            .map(|b| CallerJournalRecordSlot::new(b));
        let mut independent_slots = independent_bytes
            .each_mut()
            .map(|b| CallerJournalRecordSlot::new(b));
        let mut shared = CallerJournalStore::attach(
            ObjectName::VmdSpecific(b"shared"),
            &mut shared_slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let mut independent = CallerJournalStore::attach(
            ObjectName::VmdSpecific(b"other"),
            &mut independent_slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let mut controls = controls();
        let bindings = members();
        let mut bytes = [[[0; 64]; 2]; 3];
        let mut values = bytes
            .each_mut()
            .map(|pair| pair.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
        let mut index = 0;
        let mut targets = controls
            .each_mut()
            .into_iter()
            .zip(values.each_mut())
            .map(|(control, values)| {
                let i = index;
                index += 1;
                CallerMmsLogSnapshotTarget {
                    control,
                    destination: usize::from(i == 2),
                    snapshot: CallerMmsLogSnapshot {
                        members: &bindings,
                        projection: CallerMmsReadLimits::default(),
                        values,
                        record: CallerMmsJournalRecord {
                            entry_id: if i == 1 { b"two" } else { b"one" },
                            ..record()
                        },
                    },
                }
            })
            .collect::<Vec<_>>();
        let mut journals = [&mut shared, &mut independent];
        let mut scheduler = CallerMmsLogScheduler::new(3).unwrap();
        assert_eq!(
            scheduler.wake_at(targets.iter().map(|t| &*t.control)),
            Ok(Some(5))
        );
        assert_eq!(
            scheduler.poll_next(4, model, &mut journals, &mut targets),
            Ok(None)
        );
        assert!(
            targets
                .iter()
                .all(|target| target.control.last_now() == Some(0))
        );
        assert_eq!(
            scheduler.poll_next(5, model, &mut journals, &mut targets),
            Ok(Some(0))
        );
        assert!(matches!(
            scheduler.poll_next(9, model, &mut journals, &mut targets),
            Err(CallerMmsLogScheduleError::Sample { index: 1, .. })
        ));
        assert_eq!(targets[1].control.last_now(), Some(0));
        assert_eq!(targets[1].control.integrity_at(), Some(5));
        // A failed future observation neither pins the scheduler nor starves the other store.
        assert_eq!(
            scheduler.poll_next(5, model, &mut journals, &mut targets),
            Ok(Some(2))
        );
        assert_eq!(journals[0].len(), 1);
        assert_eq!(journals[1].len(), 1);
        assert_journal_page(journals[0], b"one", true);
        assert_journal_page(journals[1], b"one", false);
        assert_eq!(journals[0].remove_oldest(1), 1);
        assert_eq!(
            scheduler.poll_next(5, model, &mut journals, &mut targets),
            Ok(Some(1))
        );
        assert!(targets.iter().all(|target| target.control.entries() == 1));
        assert_journal_page(journals[0], b"two", false);
        assert_eq!(
            scheduler.wake_at(targets.iter().map(|t| &*t.control)),
            Ok(Some(10))
        );
        assert_eq!(
            scheduler.poll_next(5, model, &mut journals, &mut targets),
            Ok(None)
        );
        assert_eq!(
            scheduler.poll_next(4, model, &mut journals, &mut targets),
            Err(CallerMmsLogScheduleError::Clock)
        );
        // Wrong inactive routes are rejected before any scheduling/idle observation.
        targets[2].destination = 2;
        assert_eq!(
            scheduler.poll_next(100, model, &mut journals, &mut targets),
            Err(CallerMmsLogScheduleError::Configuration)
        );
        targets[2].destination = 1;
        assert_eq!(
            scheduler.poll_next(6, model, &mut journals, &mut targets),
            Ok(None)
        );
        for target in &mut targets {
            let triggers = target.control.triggers();
            target.control.configure(6, false, triggers).unwrap();
        }
        assert_eq!(
            scheduler.wake_at(targets.iter().map(|t| &*t.control)),
            Ok(None)
        );
        assert_eq!(
            scheduler.poll_next(7, model, &mut journals, &mut targets),
            Ok(None)
        );
        assert!(targets.iter().all(|target| target.control.entries() == 1));
    });
}

#[test]
fn fair_log_selection_bounds_and_all_control_clocks_preserve_cursor_before_selection() {
    assert!(CallerMmsLogScheduler::new(0).is_err());
    assert!(CallerMmsLogScheduler::new(65).is_err());
    let mut controls = controls();
    let mut scheduler = CallerMmsLogScheduler::new(2).unwrap();
    assert!(matches!(
        scheduler.prepare_next(100, &controls),
        Err(CallerMmsLogScheduleError::Configuration)
    ));
    assert_eq!(
        scheduler.wake_at(&controls),
        Err(CallerMmsLogScheduleError::Configuration)
    );
    assert_eq!(
        scheduler.prepare_next(5, &controls[..2]).unwrap().index(),
        Some(0)
    );
    controls[1]
        .configure(9, true, controls[1].triggers())
        .unwrap();
    assert!(matches!(
        scheduler.prepare_next(5, &controls[..2]),
        Err(CallerMmsLogScheduleError::Control { index: 1, .. })
    ));
    assert_eq!(
        scheduler.prepare_next(9, &controls[..2]).unwrap().index(),
        Some(1)
    );
    // Dropped turns do not observe time or consume original deadlines.
    assert!(
        controls
            .iter()
            .all(|control| control.entries() == 0 && control.integrity_at() == Some(5))
    );
    assert_eq!(
        scheduler.prepare_next(9, &controls[..2]).unwrap().index(),
        Some(0)
    );
    scheduler
        .prepare_next(9, core::iter::empty())
        .unwrap()
        .commit();
    assert!(matches!(
        scheduler.prepare_next(8, core::iter::empty()),
        Err(CallerMmsLogScheduleError::Clock)
    ));
}
