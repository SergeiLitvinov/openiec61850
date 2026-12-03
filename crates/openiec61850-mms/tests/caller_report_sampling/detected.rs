//! Integrated event detection/atomic process/history staging into the original RCB window.
use super::*;
use super::{
    changes::{mappings, record, with_assignments},
    runtime::with_runtime,
};
use openiec61850_mms::journal::*;
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 1,
    generation: 10,
};
fn detected(
    process: bool,
    runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    now: u64,
    proposed: [i64; 2],
    bindings: &[CallerMmsEventBinding<'_>],
    journal: Option<(
        &mut CallerJournalStore<'_, '_, '_>,
        CallerMmsJournalRecord<'_>,
    )>,
) -> Result<usize, CallerMmsReportRuntimeError> {
    with_assignments(model, proposed, process, |prepared| {
        let mut members = mappings();
        let mut previous = [0; 64];
        let mut candidate = [0; 64];
        let mut bytes = [[0; 64]; 2];
        let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        runtime.stage_detected_changes(
            now,
            prepared,
            CallerMmsReportEventStaging {
                bindings,
                members: &mut members,
                previous: &mut previous,
                candidate: &mut candidate,
                values: &mut values,
                projection: CallerMmsReadLimits::default(),
            },
            journal,
        )
    })
}
#[test]
fn detected_changes_validate_disabled_bindings_and_atomically_admit_history_and_fixed_windows() {
    detected_original_runtime(false);
}
#[test]
fn process_read_only_inputs_use_original_report_lifecycle_and_history_admission() {
    detected_original_runtime(true);
}
fn detected_original_runtime(process: bool) {
    fixture(!process, |model| {
        with_runtime(ReportClass::Unbuffered, 5, |runtime| {
            let mut bindings = mappings().map(|member| CallerMmsEventBinding {
                member,
                declaration: TriggerOptions::from_wire(0x50).unwrap(),
                updated: true,
            });
            let original = NAMES.map(|name| model.get(name).unwrap().encoded().to_vec());
            bindings[1].member.source = 99;
            assert!(matches!(
                detected(process, runtime, model, 0, [10, 20], &bindings, None),
                Err(CallerMmsReportRuntimeError::Events(_))
            ));
            assert_eq!(
                NAMES.map(|name| model.get(name).unwrap().encoded().to_vec()),
                original
            );
            bindings[1].member.source = 1;
            let mut bytes = [[0; 256]; 2];
            let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
            let mut journal = CallerJournalStore::attach(
                ObjectName::VmdSpecific(b"log"),
                &mut slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            assert_eq!(
                detected(
                    process,
                    runtime,
                    model,
                    0,
                    [10, 20],
                    &bindings,
                    Some((&mut journal, record()))
                )
                .unwrap(),
                0
            );
            assert_eq!(journal.len(), 1);
            assert_eq!(runtime.changes().pending_count(), 0);
            let before = NAMES.map(|name| model.get(name).unwrap().encoded().to_vec());
            runtime.reserve(OWNER).unwrap();
            runtime.enable(OWNER, 0).unwrap();
            assert!(
                detected(
                    process,
                    runtime,
                    model,
                    1,
                    [30, 40],
                    &bindings,
                    Some((&mut journal, record()))
                )
                .is_err()
            );
            assert_eq!(runtime.changes().pending_count(), 0);
            assert_eq!(journal.len(), 1);
            assert_eq!(
                NAMES.map(|name| model.get(name).unwrap().encoded().to_vec()),
                before
            );
            let next = CallerMmsJournalRecord {
                entry_id: b"two",
                time: &[0, 0, 0, 2],
                time_key: 2,
                ..record()
            };
            assert_eq!(
                detected(
                    process,
                    runtime,
                    model,
                    1,
                    [30, 40],
                    &bindings,
                    Some((&mut journal, next))
                )
                .unwrap(),
                2
            );
            assert_eq!(journal.len(), 2);
            assert_eq!(runtime.changes().ready_at(), Some(6));
            assert_eq!(runtime.changes().reason_bits(), 0x50);
            assert_eq!(
                detected(process, runtime, model, 2, [30, 40], &bindings, None).unwrap(),
                2
            );
            assert_eq!(runtime.changes().ready_at(), Some(6));
            let before = NAMES.map(|name| model.get(name).unwrap().encoded().to_vec());
            assert!(detected(process, runtime, model, 6, [50, 60], &bindings, None).is_err());
            assert_eq!(
                NAMES.map(|name| model.get(name).unwrap().encoded().to_vec()),
                before
            );
            assert_eq!(runtime.changes().ready_at(), Some(6));
            assert_eq!(runtime.clock().sequence(), 9);
        });
    });
}
