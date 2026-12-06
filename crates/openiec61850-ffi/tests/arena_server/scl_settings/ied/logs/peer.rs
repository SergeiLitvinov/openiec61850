//! Independent C client over original native SGCB/report/shared-journal owners.
use super::*;
#[path = "history_peer.rs"]
mod history;
#[path = "named_sources.rs"]
mod named_sources;
#[path = "reengineering_peer.rs"]
mod reengineering;
#[path = "source_views.rs"]
mod source_views;
use crate::server_arena::native_tcp::{Io, Peer, associate, receive, transmit};
pub(super) fn probe_named(
    r: &mut Router,
    l: &mut Logs,
    logs: OpenIec61850ArenaIedLogs,
    settings: OpenIec61850ArenaIedSettings,
    reports: OpenIec61850ArenaIedReports,
    publication: OpenIec61850ArenaIedSettingLogs,
    identity: OpenIec61850ArenaNamedListIdentity,
) {
    named_sources::probe(r, l, logs, settings, reports, publication, identity, true);
}
use std::{
    net::TcpListener,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub(super) unsafe extern "C" fn time_key(
    _: *mut c_void,
    data: *const u8,
    count: usize,
    out: *mut u64,
) -> i32 {
    if count != 4 && count != 6 {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let bytes = unsafe { core::slice::from_raw_parts(data, count) };
    unsafe {
        if count == 6 && bytes[4..] != [0, 0] {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        out.write(u64::from(u32::from_be_bytes(
            bytes[..4].try_into().unwrap(),
        )));
    }
    0
}

struct Delivery {
    snapshot: Vec<u128>,
    snapshot_length: usize,
    queue: crate::server_arena::outbox_api::Memory,
    generated: usize,
}
impl Delivery {
    fn new(index: usize) -> Self {
        let config = OpenIec61850ArenaCandidateReportConfig {
            maximum_reports: 1,
            maximum_members: 2,
            maximum_value_bytes: 1024,
            maximum_packet_bytes: 4096,
            maximum_data_set_members: 2,
            maximum_fields: 32,
            maximum_depth: 16,
            maximum_nodes: 1024,
            maximum_work: 4096,
            allow_branch_structure: 0,
        };
        let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_snapshot_reports_layout(config, &raw mut layout)
            }),
            0
        );
        let mut snapshot = vec![0u128; layout.bytes.div_ceil(16)];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_snapshot_reports_init(
                    snapshot.as_mut_ptr().cast(),
                    layout.bytes,
                    config,
                )
            }),
            0
        );
        let mut q = crate::server_arena::outbox_api::queue_config(2);
        q.maximum_report_bytes = 4096;
        q.maximum_total_bytes = 8192;
        q.maximum_members = 2;
        q.maximum_fields = 32;
        q.maximum_value_bytes = 1024;
        Self {
            snapshot,
            snapshot_length: layout.bytes,
            queue: crate::server_arena::outbox_api::new_queue(q, 9100 + index as u64, 1),
            generated: 0,
        }
    }
    fn sample(
        &mut self,
        r: &mut Router,
        index: usize,
        association: OpenIec61850ArenaServerRcbAssociation,
        now: u64,
    ) {
        let mut state = OpenIec61850ArenaServerRcbState::default();
        let report = &mut r.reports[index];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_state(
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    &raw mut state,
                )
            }),
            0
        );
        if state.enabled == 0 || state.pending_members == 0 {
            return;
        }
        let members = snapshot_members();
        let id = (1 + self.generated as u64).to_be_bytes();
        let plan = OpenIec61850ArenaSnapshotPlan {
            header: OpenIec61850ArenaCandidateReportHeader {
                report_id: span(b"placeholder"),
                class_: if index == 0 { 1 } else { 2 },
                options: [0; 2],
                sequence: 0,
                timestamp: span(&[]),
                data_set: span(&[]),
                buffer_overflow: 0,
                entry_id: span(if index == 0 { &[] } else { &id }),
                configuration_revision: 0,
                subsequence: 0,
                more_segments: 0,
                member_count: 2,
            },
            members: members.as_ptr(),
            count: 2,
            reason: 0,
            not_before: now,
            deadline: now + 10_000,
        };
        let mut sampled = OpenIec61850ArenaServerRcbSample::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_sample(
                    report.arena.as_mut_ptr().cast(),
                    report.layout.rcb.bytes,
                    association,
                    now,
                    r.runtime.model.as_mut_ptr().cast(),
                    r.runtime.model_length,
                    OpenIec61850ArenaSnapshotPublication {
                        arena: self.snapshot.as_mut_ptr().cast(),
                        length: self.snapshot_length,
                        outbox: self.queue.region(),
                        plans: &raw const plan,
                        count: 1,
                    },
                    &raw mut sampled,
                )
            }),
            0,
            "sample report={index}"
        );
        if sampled.kind != 0 {
            assert_eq!(sampled.kind, 2);
            assert_eq!(sampled.reason, if index == 0 { 0x40 } else { 0x10 });
            self.generated += 1;
        }
    }
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_snapshot_reports_deinit(
                    self.snapshot.as_mut_ptr().cast(),
                    self.snapshot_length,
                )
            }),
            0
        );
        let q = self.queue.region();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_report_outbox_deinit(q.arena, q.length) }),
            0
        );
    }
}

fn snapshot_members() -> [OpenIec61850ArenaSnapshotMember; 2] {
    core::array::from_fn(|i| OpenIec61850ArenaSnapshotMember {
        index: i,
        scope: 1,
        domain: span(if i == 0 { b"A" } else { b"B" }),
        item: span(if i == 0 {
            b"LLN0$SG$Setting$setVal"
        } else {
            b"LLN0$SG$Other$setVal"
        }),
        alternate_access: span(&[]),
        has_reference: 0,
        reference: span(&[]),
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "Each original independent owner stays explicit"
)]
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "Independent transport and history test dimensions"
)]
pub(super) fn run(
    r: &mut Router,
    l: &mut Logs,
    logs: OpenIec61850ArenaIedLogs,
    settings: OpenIec61850ArenaIedSettings,
    reports: OpenIec61850ArenaIedReports,
    publication: OpenIec61850ArenaIedSettingLogs,
    fragmented: bool,
    persistent: bool,
    qualified: bool,
    reengineer: bool,
) {
    let profile = if fragmented { "fragmented" } else { "normal" };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let executable =
        std::env::var_os("OPENIEC61850_SETTING_EVENTS_CLIENT").expect("upstream client path");
    let mut command = Command::new(executable);
    command.args([
        listener.local_addr().unwrap().port().to_string(),
        profile.into(),
    ]);
    if reengineer {
        command.arg("--reengineer");
    } else if persistent {
        command.arg("--history");
    }
    command.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let mut child = Peer(command.spawn().unwrap());
    let start = Instant::now();
    let mut deliveries = [Delivery::new(0), Delivery::new(1)];
    let mut identity = OpenIec61850ArenaNamedListIdentity::default();
    if qualified {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_named_list_identity(
                    r.runtime.model.as_mut_ptr().cast(),
                    r.runtime.model_length,
                    OpenIec61850ArenaListName {
                        scope: 2,
                        domain: b"GRID".as_ptr(),
                        domain_length: 4,
                        item: b"LLN0$values".as_ptr(),
                        item_length: 11,
                    },
                    17,
                    &raw mut identity,
                )
            }),
            0
        );
        named_sources::probe(r, l, logs, settings, reports, publication, identity, false);
    }
    let mut identities = [identity; 2];
    let mut history = persistent.then(history::History::new);
    if let Some(history) = &mut history {
        history.identity = qualified.then_some(identity);
    }
    let mut report_entries: [OpenIec61850ArenaIedReportEndpoint; 2] =
        unsafe { core::slice::from_raw_parts(reports.endpoints, 2) }
            .try_into()
            .unwrap();
    if let Some(history) = &mut history {
        report_entries[1].history = history.region;
        report_entries[1].principal = span(b"settings-reader");
        history.probe(r, &mut deliveries[1]);
    }
    let mut reports = OpenIec61850ArenaIedReports {
        endpoints: report_entries.as_ptr(),
        ..reports
    };
    let mut scheduler_layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_layout(2, &raw mut scheduler_layout)
        }),
        0
    );
    let mut scheduler = vec![0u128; scheduler_layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_init(
                scheduler.as_mut_ptr().cast(),
                scheduler_layout.bytes,
                2,
            )
        }),
        0
    );
    let paired = std::env::var_os("OPENIEC_EVENT_OBSERVER").is_some();
    let mut requests = 0;
    let mut sent = 0;
    for generation in 1..=2 {
        if let Some(history) = &mut history {
            history.connection_delivered = 0;
        }
        let socket = loop {
            if let Ok((socket, _)) = listener.accept() {
                break socket;
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "accept {profile}"
            );
            let status = child.0.try_wait().unwrap();
            assert!(
                status.is_none(),
                "premature client exit {status:?}, generation={generation}, requests={requests}"
            );
            std::thread::sleep(Duration::from_millis(1));
        };
        socket.set_nonblocking(true).unwrap();
        socket.set_nodelay(true).unwrap();
        let mut io = Io {
            socket,
            fragmented,
            sends: 0,
            written: 0,
            eof: false,
        };
        let association = owner(generation);
        let mut policy = policy();
        policy.controls.association = association;
        if persistent {
            // Invalid journal cursors use the application's explicit Confirmed Error mapping.
            policy.data.has_error = 1;
            policy.data.error_class = 7;
            policy.data.error_value = 3;
        }
        let mut installed: [OpenIec61850ArenaLcbJournal; 2] =
            unsafe { core::slice::from_raw_parts(logs.group.endpoints, 2) }
                .try_into()
                .unwrap();
        for e in &mut installed {
            e.endpoint.policy.association = association;
        }
        let mut installed_logs = logs;
        installed_logs.group.endpoints = installed.as_ptr();
        let mut source_views = source_views::Views::new(publication, association);
        if reengineer {
            source_views.derive(settings, generation == 2);
        }
        let active_publication = source_views.publication();
        let mut config = crate::server_arena::config();
        config.deadline_ms = 60_000;
        config.policy.services_supported_unused_bits = 3;
        let mut layout = OpenIec61850ArenaServerLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_layout(config, &raw mut layout) }),
            0
        );
        let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
        let server = memory.as_mut_ptr().cast();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_init(
                    server,
                    layout.bytes,
                    config,
                    span(&[0xff, 0]),
                    span(&[0x0c, 0, 0, 0, 0, 0, 0, 0, 0x40, 1, 0]),
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_extended_peer_size_offers(server, layout.bytes, 1)
            }),
            0
        );
        loop {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "exchange {profile}"
            );
            let now = 100 + u64::try_from(start.elapsed().as_millis()).unwrap();
            let mut event = OpenIec61850ArenaServerEvent::default();
            let status = unsafe {
                openiec61850_arena_server_poll(
                    server,
                    layout.bytes,
                    OpenIec61850ArenaServerIo {
                        context: ptr::from_mut(&mut io).cast(),
                        receive: Some(receive),
                        transmit: Some(transmit),
                    },
                    now,
                    0,
                    &raw mut event,
                )
            };
            if io.eof || event.eof != 0 {
                break;
            }
            assert_eq!(status, 0, "poll {profile}");
            assert_eq!(event.terminal, 0);
            match event.kind {
                1 => {
                    associate(server, layout.bytes, now);
                    if generation == 2 && reengineer {
                        loop {
                            let mut drained = OpenIec61850ArenaServerEvent::default();
                            assert_eq!(
                                no_alloc(|| unsafe {
                                    openiec61850_arena_server_drain_transmit(
                                        server,
                                        layout.bytes,
                                        OpenIec61850ArenaServerIo {
                                            context: ptr::from_mut(&mut io).cast(),
                                            receive: None,
                                            transmit: Some(transmit),
                                        },
                                        now,
                                        0,
                                        &raw mut drained,
                                    )
                                }),
                                0
                            );
                            if drained.transmit_idle != 0 {
                                break;
                            }
                        }
                        let history = history.as_mut().unwrap();
                        let previous = identities[0];
                        let next = reengineering::publish(
                            r,
                            l,
                            &mut deliveries,
                            history.region,
                            logs,
                            settings,
                            publication,
                            reports,
                            server,
                            layout.bytes,
                            previous,
                            now,
                        );
                        history.previous_identity = Some(previous);
                        history.identity = Some(next);
                        identities = [next; 2];
                        report_entries = r.reports.each_mut().map(Report::entry);
                        report_entries[1].history = history.region;
                        report_entries[1].principal = span(b"settings-reader");
                        reports.endpoints = report_entries.as_ptr();
                    }
                }
                2 => {
                    // The final six requests are the async journal pair, one
                    // cursor read and three BRCB writes. Hold the first reply
                    // until the second complete request is visible on TCP.
                    if !paired
                        && persistent
                        && generation == 2
                        && requests == if reengineer { 40 } else { 38 }
                    {
                        let mut incoming = [0u8; 512];
                        let deadline = Instant::now() + Duration::from_secs(2);
                        loop {
                            assert!(
                                Instant::now() < deadline,
                                "second journal request before first reply"
                            );
                            match io.socket.peek(&mut incoming) {
                                Ok(n) if n >= 4 => {
                                    assert_eq!(&incoming[..2], &[3, 0]);
                                    let length =
                                        usize::from(u16::from_be_bytes([incoming[2], incoming[3]]));
                                    assert!((7..=incoming.len()).contains(&length));
                                    if n >= length {
                                        let packet = &incoming[..length];
                                        assert!(packet.windows(8).any(|part| part == b"firstlog"));
                                        assert!(
                                            packet.windows(4).any(|part| part == b"\x81\x02B0")
                                        );
                                        break;
                                    }
                                }
                                Ok(0) => panic!("peer closed before the second journal request"),
                                Ok(_) => {}
                                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                                Err(error) => panic!("{error}"),
                            }
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        println!("JOURNAL PAIR PENDING profile={profile}");
                    }
                    if qualified {
                        let dispatch = if reengineer {
                            openiec61850_arena_server_dispatch_ied_qualified_settings_logs
                        } else {
                            openiec61850_arena_server_dispatch_ied_named_settings_logs
                        };
                        assert_eq!(
                            no_alloc(|| unsafe {
                                dispatch(
                                    server,
                                    layout.bytes,
                                    r.runtime.model.as_mut_ptr().cast(),
                                    r.runtime.model_length,
                                    r.controls.as_mut_ptr().cast(),
                                    r.control_length,
                                    r.work.as_mut_ptr().cast(),
                                    r.work_length,
                                    reports,
                                    settings,
                                    installed_logs,
                                    OpenIec61850ArenaIedNamedSettingLogs {
                                        publication: active_publication,
                                        data_sets: identities.as_ptr(),
                                        count: 2,
                                    },
                                    policy,
                                    now,
                                )
                            }),
                            0,
                            "named dispatch {profile} requests={requests}"
                        );
                    } else {
                        assert_eq!(
                            no_alloc(|| unsafe {
                                openiec61850_arena_server_dispatch_ied_settings_logs(
                                    server,
                                    layout.bytes,
                                    r.runtime.model.as_mut_ptr().cast(),
                                    r.runtime.model_length,
                                    r.controls.as_mut_ptr().cast(),
                                    r.control_length,
                                    r.work.as_mut_ptr().cast(),
                                    r.work_length,
                                    reports,
                                    settings,
                                    installed_logs,
                                    active_publication,
                                    policy,
                                    now,
                                )
                            }),
                            0,
                            "dispatch {profile} generation={generation} requests={requests}"
                        );
                    }
                    requests += 1;
                }
                _ => {}
            }
            if event.phase == 3 {
                for (i, delivery) in deliveries.iter_mut().enumerate() {
                    if i == 1
                        && let Some(history) = &mut history
                    {
                        history.capture(r, delivery, now);
                    } else {
                        delivery.sample(r, i, association, now);
                    }
                }
                let queues = deliveries.each_mut().map(|d| d.queue.region());
                let mut result = OpenIec61850ArenaReportSchedule::default();
                let status = no_alloc(|| unsafe {
                    openiec61850_arena_report_scheduler_step(
                        scheduler.as_mut_ptr().cast(),
                        scheduler_layout.bytes,
                        server,
                        layout.bytes,
                        now,
                        queues.as_ptr(),
                        2,
                        &raw mut result,
                    )
                });
                assert!(status == 0 || status == 4 && result.kind == 3);
                assert_ne!(result.kind, 2, "expired report");
                sent += usize::from(result.kind == 1);
                if let Some(history) = &mut history {
                    history.deliver(r, server, layout.bytes, association, now, generation);
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let now = 100 + u64::try_from(start.elapsed().as_millis()).unwrap();
        for e in unsafe { core::slice::from_raw_parts(settings.endpoints, settings.count) } {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_scl_setting_command(
                        e.arena,
                        e.length,
                        association,
                        now,
                        3,
                        0,
                    )
                }),
                0
            );
        }
        for (index, report) in r.reports.iter_mut().enumerate() {
            if index == 1
                && let Some(history) = &mut history
            {
                history.disconnect(report, association, now);
                continue;
            }
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_rcb_disconnect(
                        report.arena.as_mut_ptr().cast(),
                        report.layout.rcb.bytes,
                        association,
                        now,
                    )
                }),
                0
            );
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_clear_association(
                    r.runtime.model.as_mut_ptr().cast(),
                    r.runtime.model_length,
                    association.id,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, layout.bytes) }),
            0
        );
    }
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        deliveries.each_ref().map(|d| d.generated),
        if persistent { [2, 0] } else { [2, 2] }
    );
    assert_eq!(sent, if persistent { 2 } else { 4 });
    assert_eq!(
        [r.callbacks[0].calls, r.callbacks[1].calls],
        if persistent { [2, 2] } else { [2, 1] }
    );
    assert_eq!(
        journal_api::usage(l.journals[0].0.as_mut_ptr().cast(), l.journals[0].1),
        4
    );
    assert_eq!(
        journal_api::usage(l.journals[1].0.as_mut_ptr().cast(), l.journals[1].1),
        if persistent { 4 } else { 2 }
    );
    for delivery in &mut deliveries {
        delivery.clear();
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_deinit(
                scheduler.as_mut_ptr().cast(),
                scheduler_layout.bytes,
            )
        }),
        0
    );
    if let Some(history) = &mut history {
        history.finish(r, 100 + u64::try_from(start.elapsed().as_millis()).unwrap());
        if reengineer {
            println!(
                "NATIVE REENGINEERED SETTING HISTORY PASS profile={profile} connections=2 requests={requests} activations=4 reports=6 records=8 captured=4 replayed=3 qualified=4 epochs=2"
            );
        } else if qualified {
            println!(
                "NATIVE NAMED SETTING HISTORY PASS profile={profile} connections=2 requests={requests} activations=4 reports=6 records=8 captured=4 replayed=3 qualified=4 model_namespace=7001"
            );
        } else {
            println!(
                "NATIVE SETTING HISTORY PASS profile={profile} connections=2 requests={requests} activations=4 reports=6 records=8 captured=4 replayed=3"
            );
        }
    } else {
        println!(
            "NATIVE SETTING EVENTS PASS profile={profile} connections=2 requests={requests} activations=3 reports=4 records=6"
        );
    }
}
