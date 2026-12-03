//! Counted native mixed-stream/LCB/history group admission and partial-frame recovery.
use super::super::super::model_api::journal_api;
use super::*;
#[path = "catalog_snapshot.rs"]
mod catalog_snapshot;
#[path = "publication_scheduler.rs"]
mod mixed_scheduler;
#[path = "named_rcb_snapshot.rs"]
mod named_rcb_snapshot;
#[path = "named_snapshot.rs"]
mod named_snapshot;
#[path = "log_scheduler.rs"]
mod scheduler;
#[cfg(feature = "hosted")]
#[path = "scl_plan.rs"]
mod scl_plan;
pub(super) fn group_workspace() -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_event_group_layout(2, &raw mut layout) }),
        0
    );
    let mut memory = vec![0; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_event_group_init(memory.as_mut_ptr().cast(), layout.bytes, 2)
        }),
        0
    );
    (memory, layout.bytes)
}
pub(super) fn log_workspace() -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_layout(&raw mut layout) }),
        0
    );
    let mut memory = vec![0; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_init(memory.as_mut_ptr().cast(), layout.bytes, 2, 0x40)
        }),
        0
    );
    (memory, layout.bytes)
}
pub(super) fn log_state(arena: *mut c_void, length: usize) -> OpenIec61850ArenaLogState {
    let mut state = OpenIec61850ArenaLogState::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_state(arena, length, &raw mut state) }),
        0
    );
    state
}
#[test]
fn native_periodic_log_copies_current_dataset_and_retains_deadline_on_full_history() {
    let (mut memory, ml) = model_api::model();
    let model = memory.as_mut_ptr().cast();
    let (mut history, jl) = journal_api::journal(0);
    let journal = history.as_mut_ptr().cast();
    let (mut logs, ll) = log_workspace();
    let log = logs.as_mut_ptr().cast();
    let (mut scratch, wl) = snapshots_api::workspace();
    let workspace = scratch.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_period(log, ll, 0, 5) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, ll, 0, 1, 0x48) }),
        0
    );
    let members = snapshots_api::snapshot_members();
    let tags = [span(b"a"), span(b"b")];
    let mut j = journal_api::binding(journal, jl);
    j.record = OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(b"one"),
        time: span(&[0, 0, 0, 1]),
        tags: tags.as_ptr(),
        count: 2,
    };
    let mut snapshot = OpenIec61850ArenaLogSnapshot {
        arena: workspace,
        length: wl,
        members: members.as_ptr(),
        count: 2,
        journal: j,
    };
    for (now, id, key, status, committed) in [
        (4, b"one".as_slice(), 1, 0, 0),
        (5, b"one", 1, 0, 1),
        (10, b"two", 2, 0, 1),
        (19, b"three", 3, 4, 77),
    ] {
        snapshot.journal.record.entry_id = span(id);
        snapshot.journal.record.time_key = key;
        let mut out = 77;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_log_control_poll_snapshot(
                    model,
                    ml,
                    log,
                    ll,
                    now,
                    snapshot,
                    &raw mut out,
                )
            }),
            status
        );
        assert_eq!(out, committed);
    }
    let mut schedule = OpenIec61850ArenaLogSchedule::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_schedule(log, ll, &raw mut schedule) }),
        0
    );
    assert_eq!((schedule.period, schedule.armed, schedule.due), (5, 1, 15));
    assert_eq!(log_state(log, ll).entries, 2);
    assert_eq!(log_state(log, ll).last_now, 10);
    let mut removed = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_remove_oldest(journal, jl, 1, &raw mut removed)
        }),
        0
    );
    let mut out = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_poll_snapshot(
                model,
                ml,
                log,
                ll,
                15,
                snapshot,
                &raw mut out,
            )
        }),
        0
    );
    assert_eq!(out, 1);
    assert_eq!(log_state(log, ll).entries, 3);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_poll_snapshot(
                model,
                ml,
                log,
                ll,
                16,
                snapshot,
                log.cast(),
            )
        }),
        1
    );
    assert_eq!(unsafe { openiec61850_arena_log_control_deinit(log, ll) }, 0);
    assert_eq!(
        unsafe { openiec61850_arena_snapshot_reports_deinit(workspace, wl) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_deinit(journal, jl) },
        0
    );
    assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
}
#[test]
fn native_group_and_log_layout_lifecycle_refuse_before_state_or_output_changes() {
    let mut layout = OpenIec61850ArenaReportOutboxLayout {
        bytes: 77,
        alignment: 77,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_event_group_layout(0, &raw mut layout) }),
        1
    );
    assert_eq!(layout.bytes, 77);
    assert_eq!(
        unsafe { openiec61850_arena_event_group_layout(2, &raw mut layout) },
        0
    );
    let mut group = vec![0u128; layout.bytes.div_ceil(16)];
    let g = group.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_event_group_init(g, layout.bytes - 1, 2) }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_event_group_init(g, layout.bytes, 2) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_event_group_init(g, layout.bytes, 2) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_event_group_deinit(g, layout.bytes) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_event_group_deinit(g, layout.bytes) }),
        6
    );
    let (mut memory, length) = log_workspace();
    let log = memory.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_state(log, length, log.cast()) }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, length, 1, 1, 0x40) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, length, 2, 0, 0x10) }),
        6
    );
    let state = log_state(log, length);
    assert_eq!(
        (state.enabled, state.triggers, state.last_now),
        (1, 0x40, 1)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, length, 0, 0, 0x40) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_deinit(log, length) }),
        0
    );
    let mut state = OpenIec61850ArenaLogState {
        entries: 77,
        ..Default::default()
    };
    assert_eq!(
        unsafe { openiec61850_arena_log_control_state(log, length, &raw mut state) },
        6
    );
    assert_eq!(state.entries, 77);
}
#[test]
fn native_group_mixed_streams_and_independent_log_triggers_commit_once_or_preserve_every_owner() {
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut memory, ml) = model_api::model();
    let model = memory.as_mut_ptr().cast();
    let mut c = rcb_config();
    c.buffer_time_ms = 5;
    let (mut a, al) = rcb(c);
    let ar = a.as_mut_ptr().cast();
    c.class_ = 2;
    c.sequence = 65535;
    let (mut b, bl) = rcb(c);
    let br = b.as_mut_ptr().cast();
    let (mut aw, awl) = workspace();
    let (mut bw, bwl) = workspace();
    let abindings = bindings();
    let mut bbindings = bindings();
    let mut streams = [
        OpenIec61850ArenaEventStream {
            arena: ar,
            length: al,
            events: OpenIec61850ArenaEventStaging {
                arena: aw.as_mut_ptr().cast(),
                length: awl,
                bindings: abindings.as_ptr(),
                count: 1,
            },
        },
        OpenIec61850ArenaEventStream {
            arena: br,
            length: bl,
            events: OpenIec61850ArenaEventStaging {
                arena: bw.as_mut_ptr().cast(),
                length: bwl,
                bindings: bbindings.as_ptr(),
                count: 1,
            },
        },
    ];
    let (mut group_memory, gl) = group_workspace();
    let group = OpenIec61850ArenaEventGroup {
        arena: group_memory.as_mut_ptr().cast(),
        length: gl,
        streams: streams.as_ptr(),
        count: 2,
    };
    let mut e = Endpoints {
        lcb_catalogs: None,
        lcb_catalog: None,
        lcb_group: None,
        lcb: None,
        association: 11,
        journal: None,
        group: Some(group),
        log: None,
        server,
        server_length: sl,
        model,
        model_length: ml,
        rcb: ar,
        rcb_length: al,
        events: streams[0].events,
    };
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let duplicate = [streams[0], streams[0]];
    let bad = OpenIec61850ArenaEventGroup {
        streams: duplicate.as_ptr(),
        ..group
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_event_group(
                server,
                sl,
                1,
                model,
                ml,
                OpenIec61850ArenaModelPolicy::default(),
                bad,
                ptr::null(),
                ptr::null(),
            )
        }),
        1
    );
    let commands = [OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 }];
    for (r, l) in [(ar, al), (br, bl)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(r, l, OWNER, 0, commands.as_ptr(), 1)
            }),
            0
        );
    }
    let denied = exchange(&e, &mut driver, &mut peer, &write(1, false), 0, true);
    assert_eq!(decode_confirmed_error(&denied).unwrap().invoke_id, 1);
    assert!(current(&e));
    bbindings[0].member.source = 99;
    streams[1].events.bindings = bbindings.as_ptr();
    e.group = Some(OpenIec61850ArenaEventGroup {
        streams: streams.as_ptr(),
        ..group
    });
    let refused = exchange(&e, &mut driver, &mut peer, &write(2, false), 2, true);
    assert_eq!(decode_confirmed_error(&refused).unwrap().invoke_id, 2);
    assert!(current(&e));
    assert_eq!(info(ar, al).pending_members, 0);
    assert_eq!(info(br, bl).pending_members, 0);
    bbindings[0].member.source = 0;
    streams[1].events.bindings = bbindings.as_ptr();
    e.group = Some(OpenIec61850ArenaEventGroup {
        streams: streams.as_ptr(),
        ..group
    });
    let reply = exchange(&e, &mut driver, &mut peer, &write(3, false), 2, true);
    assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 3);
    assert!(!current(&e));
    assert_eq!(info(ar, al).pending_members, 1);
    assert_eq!(info(br, bl).pending_members, 1);
    let (mut history, jl) = journal_api::journal(0);
    let journal = history.as_mut_ptr().cast();
    let (mut log_memory, ll) = log_workspace();
    let log = log_memory.as_mut_ptr().cast();
    let (mut lw, lwl) = workspace();
    let mut lb = bindings();
    lb[0].declaration = 0x40;
    e.log = Some(OpenIec61850ArenaLogBinding {
        arena: log,
        length: ll,
        events: OpenIec61850ArenaEventStaging {
            arena: lw.as_mut_ptr().cast(),
            length: lwl,
            bindings: lb.as_ptr(),
            count: 1,
        },
    });
    e.journal = Some(journal_api::binding(journal, jl));
    let reply = exchange(&e, &mut driver, &mut peer, &write(4, true), 2, true);
    assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 4);
    assert_eq!(journal_api::usage(journal, jl), 0);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, ll, 1, 1, 0x40) }),
        0
    );
    let tags = [span(b"a")];
    let record = OpenIec61850ArenaJournalRecordInput {
        present: 1,
        time_key: 1,
        entry_id: span(b"one"),
        time: span(&[0, 0, 0, 1]),
        tags: tags.as_ptr(),
        count: 1,
    };
    let mut binding = journal_api::binding(journal, jl);
    binding.record = record;
    e.journal = Some(binding);
    let reply = exchange(&e, &mut driver, &mut peer, &write(5, true), 2, true);
    assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 5);
    assert_eq!(journal_api::usage(journal, jl), 0);
    for (id, value) in [(6, false), (7, true)] {
        binding.record = OpenIec61850ArenaJournalRecordInput {
            entry_id: if id == 6 { span(b"one") } else { span(b"two") },
            time_key: if id == 6 { 1 } else { 2 },
            ..record
        };
        e.journal = Some(binding);
        let reply = exchange(&e, &mut driver, &mut peer, &write(id, value), 2, true);
        assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, id);
    }
    assert_eq!(journal_api::usage(journal, jl), 2);
    assert_eq!(log_state(log, ll).entries, 2);
    binding.record = OpenIec61850ArenaJournalRecordInput {
        entry_id: span(b"three"),
        time_key: 3,
        ..record
    };
    e.journal = Some(binding);
    let full = exchange(&e, &mut driver, &mut peer, &write(8, false), 2, true);
    assert_eq!(decode_confirmed_error(&full).unwrap().invoke_id, 8);
    assert!(current(&e));
    assert_eq!(log_state(log, ll).entries, 2);
    e.journal = Some(journal_api::binding(journal, jl));
    let reply = exchange(&e, &mut driver, &mut peer, &write(9, true), 2, true);
    assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 9);
    assert_eq!(journal_api::usage(journal, jl), 2);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, ll, 1, 0, 0x40) }),
        0
    );
    let reply = exchange(&e, &mut driver, &mut peer, &write(10, false), 2, true);
    assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 10);
    assert!(!current(&e));
    assert_eq!(log_state(log, ll).entries, 2);
    for (r, l, sequence) in [(ar, al, 255), (br, bl, 65535)] {
        let state = info(r, l);
        assert_eq!(state.sequence, sequence);
        assert_eq!(state.wake_at, 6);
        assert_eq!(state.pending_members, 1);
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_event_group_deinit(group.arena, gl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_deinit(log, ll) }),
        0
    );
    for (r, l) in [(ar, al), (br, bl)] {
        assert_eq!(unsafe { openiec61850_arena_server_rcb_deinit(r, l) }, 0);
    }
    for (r, l) in [
        (streams[0].events.arena, awl),
        (streams[1].events.arena, bwl),
        (lw.as_mut_ptr().cast(), lwl),
    ] {
        assert_eq!(unsafe { openiec61850_arena_events_deinit(r, l) }, 0);
    }
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_deinit(journal, jl) },
        0
    );
    assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
    assert_eq!(unsafe { openiec61850_arena_server_deinit(server, sl) }, 0);
}

#[cfg(feature = "hosted")]
#[path = "catalog_resize.rs"]
mod catalog_resize;
#[path = "producer_reconfiguration.rs"]
mod producer_reconfiguration;
#[path = "reconfiguration.rs"]
mod reconfiguration;

#[path = "event_group/named_group.rs"]
mod named_group;
