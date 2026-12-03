//! Counted native fair periodic scheduling with original shared journal/workspace owners.
use super::*;
#[test]
fn native_fair_log_poll_shares_original_workspaces_and_yields_failed_history_without_io() {
    let (mut model_bytes, ml) = model_api::model();
    let model = model_bytes.as_mut_ptr().cast();
    let mut controls = [log_workspace(), log_workspace(), log_workspace()];
    let mut journals = [journal_api::journal(0), journal_api::journal(0)];
    let (mut work, wl) = snapshots_api::workspace();
    let workspace = work.as_mut_ptr().cast();
    let members = snapshots_api::snapshot_members();
    let tags = [span(b"a"), span(b"b")];
    let targets = core::array::from_fn::<_, 3, _>(|index| {
        let control = controls[index].0.as_mut_ptr().cast();
        let length = controls[index].1;
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_log_control_period(control, length, 0, 5) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_configure(control, length, 0, 1, 0x48)
            }),
            0
        );
        let destination = usize::from(index == 2);
        let mut journal = journal_api::binding(
            journals[destination].0.as_mut_ptr().cast(),
            journals[destination].1,
        );
        journal.record = OpenIec61850ArenaJournalRecordInput {
            present: 1,
            time_key: 1,
            entry_id: span(b"one"),
            time: span(&[0, 0, 0, 1]),
            tags: tags.as_ptr(),
            count: 2,
        };
        OpenIec61850ArenaLogSnapshotTarget {
            control,
            control_length: length,
            snapshot: OpenIec61850ArenaLogSnapshot {
                arena: workspace,
                length: wl,
                members: members.as_ptr(),
                count: 2,
                journal,
            },
        }
    });
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_scheduler_layout(&raw mut layout) }),
        0
    );
    let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
    let scheduler = bytes.as_mut_ptr().cast();
    for (length, maximum) in [(layout.bytes - 1, 3), (layout.bytes, 0), (layout.bytes, 65)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_scheduler_init(scheduler, length, maximum)
            }),
            1
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_scheduler_init(scheduler, layout.bytes, 3) }),
        0
    );
    let poll = |now,
                input: &[OpenIec61850ArenaLogSnapshotTarget],
                out: &mut OpenIec61850ArenaLogPollResult| {
        no_alloc(|| unsafe {
            openiec61850_arena_log_scheduler_poll(
                scheduler,
                layout.bytes,
                model,
                ml,
                now,
                input.as_ptr(),
                input.len(),
                out,
            )
        })
    };
    let mut out = OpenIec61850ArenaLogPollResult {
        selected: 77,
        index: 77,
    };
    let duplicate = [targets[0], targets[0], targets[2]];
    assert_eq!(poll(100, &duplicate, &mut out), 1);
    let mut malformed = targets;
    malformed[2].snapshot.members = targets[0].control.cast();
    assert_eq!(poll(100, &malformed, &mut out), 1);
    assert_eq!((out.selected, out.index), (77, 77));
    assert_eq!(poll(4, &targets, &mut out), 0);
    assert_eq!((out.selected, out.index), (0, 0));
    assert_eq!(poll(5, &targets, &mut out), 0);
    assert_eq!((out.selected, out.index), (1, 0));
    // Producer one duplicates an ID in the shared history; producer two still gets a turn.
    out = OpenIec61850ArenaLogPollResult {
        selected: 77,
        index: 77,
    };
    assert_eq!(poll(9, &targets, &mut out), 4);
    assert_eq!((out.selected, out.index), (77, 77));
    assert_eq!(
        log_state(targets[1].control, targets[1].control_length).last_now,
        0
    );
    assert_eq!(poll(5, &targets, &mut out), 0);
    assert_eq!((out.selected, out.index), (1, 2));
    let mut repaired = targets;
    repaired[1].snapshot.journal.record.entry_id = span(b"two");
    assert_eq!(poll(5, &repaired, &mut out), 0);
    assert_eq!((out.selected, out.index), (1, 1));
    assert_eq!(poll(5, &repaired, &mut out), 0);
    assert_eq!(out.selected, 0);
    out = OpenIec61850ArenaLogPollResult {
        selected: 77,
        index: 77,
    };
    assert_eq!(poll(4, &repaired, &mut out), 6);
    assert_eq!((out.selected, out.index), (77, 77));
    repaired[0].snapshot.journal.record.entry_id = span(b"three");
    repaired[1].snapshot.journal.record.entry_id = span(b"four");
    repaired[2].snapshot.journal.record.entry_id = span(b"two");
    // The cursor resumes after producer one: two commits, then both full-store turns yield.
    assert_eq!(poll(10, &repaired, &mut out), 0);
    assert_eq!((out.selected, out.index), (1, 2));
    assert_eq!(poll(10, &repaired, &mut out), 4);
    assert_eq!(poll(10, &repaired, &mut out), 4);
    assert_eq!((out.selected, out.index), (1, 2));
    for (index, target) in targets.iter().enumerate() {
        assert_eq!(
            log_state(target.control, target.control_length).entries,
            if index == 2 { 2 } else { 1 }
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_scheduler_poll(
                scheduler,
                layout.bytes,
                model,
                ml,
                10,
                targets.as_ptr(),
                3,
                scheduler.cast(),
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_scheduler_deinit(scheduler, layout.bytes) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_scheduler_deinit(scheduler, layout.bytes) }),
        6
    );
    assert_eq!(poll(11, &targets, &mut out), 6);
    for target in targets {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_deinit(target.control, target.control_length)
            }),
            0
        );
    }
    for (mut bytes, length) in journals {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_deinit(bytes.as_mut_ptr().cast(), length)
            }),
            0
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_snapshot_reports_deinit(workspace, wl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
}
