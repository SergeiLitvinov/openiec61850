//! Counted common native arbitration, global engineering preflight and original receipts.
use super::*;
#[test]
fn native_mixed_urcb_and_log_share_workspace_and_preserve_original_owners() {
    exercise(1);
}
#[test]
fn native_mixed_brcb_and_log_share_workspace_and_preserve_original_owners() {
    exercise(2);
}
fn exercise(class: u32) {
    let (mut model_bytes, ml) = model_api::model();
    let model = model_bytes.as_mut_ptr().cast();
    let (mut logs, ll) = log_workspace();
    let log = logs.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_period(log, ll, 0, 5) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_configure(log, ll, 0, 1, 0x48) }),
        0
    );
    let mut config = rcb_config();
    config.class_ = class;
    config.options = [0x5c, 0xc0];
    config.sequence = if class == 1 { 255 } else { 65535 };
    let (mut rcb_bytes, rl) = rcb(config);
    let report = rcb_bytes.as_mut_ptr().cast();
    let commands = [
        OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 },
        OpenIec61850ArenaServerRcbCommand { kind: 3, value: 1 },
    ];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_control(report, rl, OWNER, 1, commands.as_ptr(), 2)
        }),
        0
    );
    let (mut history, jl) = journal_api::journal(0);
    let journal = history.as_mut_ptr().cast();
    let (mut scratch, wl) = snapshots_api::workspace();
    let members = snapshots_api::snapshot_members();
    let plans = snapshots_api::plans(&members);
    let mut queue = snapshots_api::queue(2);
    let q = queue.region();
    let publication = snapshots_api::publication(scratch.as_mut_ptr().cast(), wl, q, &plans);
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
    let snapshot = OpenIec61850ArenaLogSnapshot {
        arena: scratch.as_mut_ptr().cast(),
        length: wl,
        members: members.as_ptr(),
        count: 2,
        journal: j,
    };
    let mut targets = [
        OpenIec61850ArenaPublicationTarget {
            kind: 1,
            control: log,
            control_length: ll,
            owner: OWNER,
            log: snapshot,
            report: publication,
        },
        OpenIec61850ArenaPublicationTarget {
            kind: 2,
            control: report,
            control_length: rl,
            owner: OWNER,
            log: snapshot,
            report: publication,
        },
    ];
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_publication_scheduler_layout(&raw mut layout) }),
        0
    );
    let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
    let scheduler = bytes.as_mut_ptr().cast();
    for (length, maximum) in [(layout.bytes - 1, 2), (layout.bytes, 0), (layout.bytes, 65)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_publication_scheduler_init(scheduler, length, maximum)
            }),
            1
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_publication_scheduler_init(scheduler, layout.bytes, 2)
        }),
        0
    );
    let poll = |now,
                targets: &[OpenIec61850ArenaPublicationTarget],
                out: &mut OpenIec61850ArenaPublicationPollResult| {
        no_alloc(|| unsafe {
            openiec61850_arena_publication_scheduler_poll(
                scheduler,
                layout.bytes,
                model,
                ml,
                now,
                targets.as_ptr(),
                targets.len(),
                out,
            )
        })
    };
    let mut out = OpenIec61850ArenaPublicationPollResult {
        kind: 77,
        index: 77,
        ..Default::default()
    };
    let mut invalid = targets;
    invalid[1].owner.generation += 1;
    assert_eq!(poll(100, &invalid, &mut out), 6);
    invalid = targets;
    invalid[1].report.count = 1; // Incomplete inactive report geometry must not consume a log turn.
    assert_eq!(poll(100, &invalid, &mut out), 1);
    let mut aliased = plans;
    aliased[1].header.timestamp = OpenIec61850Bytes {
        data: log.cast(),
        length: 4,
    };
    invalid = targets;
    invalid[1].report.plans = aliased.as_ptr();
    assert_eq!(poll(100, &invalid, &mut out), 1);
    invalid = targets;
    invalid[1].kind = 3;
    assert_eq!(poll(100, &invalid, &mut out), 1);
    assert_eq!(poll(100, &[targets[0], targets[0]], &mut out), 1);
    assert_eq!((out.kind, out.index), (77, 77));
    assert_eq!(log_state(log, ll).entries, 0);
    assert_eq!(info(report, rl).sequence, config.sequence);
    assert_eq!(poll(5, &targets, &mut out), 0);
    assert_eq!((out.kind, out.index, out.report.kind), (1, 0, 0));
    assert_eq!(poll(5, &targets, &mut out), 0);
    assert_eq!(
        (out.kind, out.index, out.report.kind, out.report.reason),
        (2, 1, 1, 4)
    );
    assert_eq!(out.report.batch.reports, 2);
    let saved = out.report.batch.first;
    assert_eq!(poll(10, &targets, &mut out), 4); // Duplicate retained log ID yields to the RCB.
    assert_eq!(out.report.batch.first, saved);
    assert_eq!(poll(11, &targets, &mut out), 4); // Full report destination preserves integrity.
    assert_eq!(info(report, rl).sequence, 0);
    assert_eq!(
        (log_state(log, ll).entries, log_state(log, ll).last_now),
        (1, 5)
    );
    retire_reports(q, class, config.sequence, 4);
    targets[0].log.journal.record.entry_id = span(b"two");
    assert_eq!(poll(11, &targets, &mut out), 0);
    assert_eq!((out.kind, out.index), (1, 0));
    assert_eq!(poll(11, &targets, &mut out), 0);
    assert_eq!((out.kind, out.index, out.report.reason), (2, 1, 8));
    assert_eq!(out.report.batch.first.serial, 3);
    assert_eq!(info(report, rl).sequence, 1);
    retire_reports(q, class, 0, 8);
    assert_eq!(poll(11, &targets, &mut out), 0);
    assert_eq!((out.kind, out.index, out.report.kind), (0, 0, 0));
    assert_eq!(journal_api::usage(journal, jl), 2);
    assert_eq!(log_state(log, ll).entries, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_publication_scheduler_poll(
                scheduler,
                layout.bytes,
                model,
                ml,
                11,
                targets.as_ptr(),
                2,
                journal.cast(),
            )
        }),
        1
    );
    out.kind = 77;
    assert_eq!(poll(10, &targets, &mut out), 6);
    assert_eq!(out.kind, 77);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_publication_scheduler_deinit(scheduler, layout.bytes)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_publication_scheduler_deinit(scheduler, layout.bytes)
        }),
        6
    );
    assert_eq!(poll(12, &targets, &mut out), 6);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_log_control_deinit(log, ll) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(report, rl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_journal_store_deinit(journal, jl) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_snapshot_reports_deinit(snapshot.arena, wl) }),
        0
    );
    outbox_api::deinit_queue(q);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
        0
    );
}
fn retire_reports(queue: OpenIec61850ArenaReportOutboxRef, class: u32, sequence: u32, reason: u8) {
    for _ in 0..2 {
        let (head, bytes) = outbox_api::head(queue);
        let report = openiec61850_mms::caller_ied::report::CallerIedReport::decode(
            openiec61850_mms::variable_access::information_report::decode_information_report_borrowed(
                &bytes, openiec61850_mms::variable_access::information_report::InformationReportLimits::default(),
            ).unwrap(), if class == 1 { ReportClass::Unbuffered } else { ReportClass::Buffered }, 2,
        ).unwrap();
        assert_eq!(report.report_id, "report");
        assert_eq!(report.data_set, Some("LD/set"));
        assert_eq!(report.sequence, Some(u16::try_from(sequence).unwrap()));
        assert_eq!(report.members().next().unwrap().reason, Some(reason));
        outbox_api::retire(queue, head.token);
    }
}
#[test]
fn native_common_poll_publishes_original_buftm_values_after_live_model_changes() {
    for class in [1, 2] {
        let (mut connection, sl) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut model_bytes, ml) = model_api::model();
        let model = model_bytes.as_mut_ptr().cast();
        let mut config = rcb_config();
        config.class_ = class;
        config.buffer_time_ms = 5;
        let (mut control_bytes, rl) = rcb(config);
        let r = control_bytes.as_mut_ptr().cast();
        let command = OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(r, rl, OWNER, 0, &raw const command, 1)
            }),
            0
        );
        let (mut event_bytes, el) = workspace();
        let bindings = bindings();
        let e = Endpoints {
            lcb_catalogs: None,
            lcb_catalog: None,
            lcb_group: None,
            lcb: None,
            association: OWNER.id,
            journal: None,
            group: None,
            log: None,
            server,
            server_length: sl,
            model,
            model_length: ml,
            rcb: r,
            rcb_length: rl,
            events: OpenIec61850ArenaEventStaging {
                arena: event_bytes.as_mut_ptr().cast(),
                length: el,
                bindings: bindings.as_ptr(),
                count: 1,
            },
        };
        let (mut lower, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut lower, &mut upper, true);
        let mut driver = driver();
        connect_server(server, sl, &mut driver, &mut peer, true);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_model_named_list_namespace(model, ml, 717) }),
            0
        );
        let named_identity = super::named_rcb_snapshot::define(
            &e,
            &mut driver,
            &mut peer,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"set",
            },
            232,
        );
        decode_write_response_borrowed(&exchange(
            &e,
            &mut driver,
            &mut peer,
            &write(230, false),
            2,
            true,
        ))
        .unwrap();
        assert_eq!(info(r, rl).pending_members, 1);
        decode_write_response_borrowed(&exchange(
            &e,
            &mut driver,
            &mut peer,
            &write(231, true),
            2,
            false,
        ))
        .unwrap();
        assert!(current(&e));
        let (mut scratch, wl) = snapshots_api::workspace();
        let members = snapshots_api::snapshot_members();
        let mut plans = snapshots_api::plans(&members);
        plans[0].members = members.as_ptr();
        plans[0].count = 2;
        plans[0].header.more_segments = 0;
        let mut queue = snapshots_api::queue(1);
        let q = queue.region();
        let publication =
            snapshots_api::publication(scratch.as_mut_ptr().cast(), wl, q, &plans[..1]);
        let named = OpenIec61850ArenaNamedSnapshotPublication {
            identity: named_identity,
            publication,
        };
        let mut refused = OpenIec61850ArenaServerRcbSample {
            kind: 77,
            ..Default::default()
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample_named_snapshot(
                    r,
                    rl,
                    OWNER,
                    100,
                    model,
                    ml,
                    named,
                    &raw mut refused,
                )
            }),
            6
        );
        assert_eq!(
            (
                refused.kind,
                info(r, rl).pending_members,
                info(r, rl).sequence
            ),
            (77, 1, config.sequence)
        );
        let target = OpenIec61850ArenaPublicationTarget {
            kind: 2,
            control: r,
            control_length: rl,
            owner: OWNER,
            report: publication,
            log: OpenIec61850ArenaLogSnapshot {
                arena: ptr::null_mut(),
                length: 0,
                members: ptr::null(),
                count: 0,
                journal: journal_api::binding(ptr::null_mut(), 0),
            },
        };
        let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_publication_scheduler_layout(&raw mut layout)
            }),
            0
        );
        let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
        let scheduler = bytes.as_mut_ptr().cast();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_publication_scheduler_init(scheduler, layout.bytes, 1)
            }),
            0
        );
        let mut out = OpenIec61850ArenaPublicationPollResult::default();
        let calls = driver.backend.calls;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_publication_scheduler_poll(
                    scheduler,
                    layout.bytes,
                    model,
                    ml,
                    6,
                    &raw const target,
                    1,
                    &raw mut out,
                )
            }),
            0
        );
        assert_eq!(driver.backend.calls, calls);
        assert_eq!((out.kind, out.report.kind, out.report.reason), (2, 2, 0x50));
        assert_eq!(info(r, rl).pending_members, 0);
        let (head, bytes) = outbox_api::head(q);
        let report = openiec61850_mms::caller_ied::report::CallerIedReport::decode(
            openiec61850_mms::variable_access::information_report::decode_information_report_borrowed(
                &bytes, openiec61850_mms::variable_access::information_report::InformationReportLimits::default(),
            ).unwrap(), if class == 1 { ReportClass::Unbuffered } else { ReportClass::Buffered }, 2,
        ).unwrap();
        assert_eq!(
            report.members().next().unwrap().value,
            BorrowedAccessResult::Success(BorrowedData::Boolean(false))
        );
        outbox_api::retire(q, head.token);
        let gi = OpenIec61850ArenaServerRcbCommand { kind: 3, value: 1 };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(r, rl, OWNER, 6, &raw const gi, 1)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample_named_snapshot(
                    r,
                    rl,
                    OWNER,
                    6,
                    model,
                    ml,
                    named,
                    &raw mut refused,
                )
            }),
            0
        );
        assert_eq!((refused.kind, refused.reason), (1, 4));
        let (head, bytes) = outbox_api::head(q);
        let report = openiec61850_mms::caller_ied::report::CallerIedReport::decode(
            openiec61850_mms::variable_access::information_report::decode_information_report_borrowed(
                &bytes, openiec61850_mms::variable_access::information_report::InformationReportLimits::default(),
            ).unwrap(), if class == 1 { ReportClass::Unbuffered } else { ReportClass::Buffered }, 2,
        ).unwrap();
        assert_eq!(
            report.members().next().unwrap().value,
            BorrowedAccessResult::Success(BorrowedData::Boolean(true))
        );
        outbox_api::retire(q, head.token);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_publication_scheduler_deinit(scheduler, layout.bytes)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(r, rl) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_snapshot_reports_deinit(publication.arena, wl)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_events_deinit(e.events.arena, el) }),
            0
        );
        outbox_api::deinit_queue(q);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_model_deinit(model, ml) }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
            0
        );
    }
}
