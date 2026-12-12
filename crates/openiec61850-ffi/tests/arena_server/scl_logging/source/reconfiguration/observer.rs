//! Serialized MMS observer of the actual model used by the service transaction.
use super::*;
use crate::server_arena::native_tcp::{Io, Peer, associate, receive, transmit};
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::{Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

pub(super) fn start(profile: Option<bool>, live: bool, model: *mut c_void, ml: usize) -> Observer {
    let (Some(fragmented), Some(path)) = (profile, std::env::var_os("OPENIEC_GRAPH_OBSERVER"))
    else {
        return Box::new(|_, _| {});
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut peer = Peer(
        Command::new(path)
            .arg(listener.local_addr().unwrap().port().to_string())
            .arg(if live { "4" } else { "3" })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = peer.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for message in BufReader::new(stdout).lines() {
            tx.send(message.unwrap()).unwrap();
        }
    });
    let start = Instant::now();
    let socket = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(start.elapsed() < Duration::from_secs(10));
                std::thread::yield_now();
            }
            Err(e) => panic!("{e}"),
        }
    };
    socket.set_nonblocking(true).unwrap();
    socket.set_nodelay(true).unwrap();
    let mut driver = Io {
        socket,
        fragmented,
        sends: 0,
        written: 0,
        eof: false,
    };
    let mut config = crate::server_arena::config();
    config.deadline_ms = 60000;
    config.policy.services_supported_unused_bits = 3;
    let mut layout = OpenIec61850ArenaServerLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_server_layout(config, &raw mut layout) },
        0
    );
    let len = layout.bytes;
    let mut memory = vec![0u128; len.div_ceil(16)];
    let server = memory.as_mut_ptr().cast();
    assert_eq!(
        unsafe {
            openiec61850_arena_server_init(
                server,
                len,
                config,
                span(&[0xff, 0]),
                span(&[0x4e, 8, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
            )
        },
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_server_extended_peer_size_offers(server, len, 1) },
        0
    );
    Box::new(move |phase, mut active| {
        let server = memory.as_mut_ptr().cast();
        writeln!(peer.0.stdin.as_mut().unwrap(), "{phase}").unwrap();
        loop {
            match rx.try_recv() {
                Ok(message) => {
                    assert_eq!(message, format!("OBSERVED {phase}"));
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => (),
                Err(e) => panic!("{e}"),
            }
            let now = 3;
            assert!(start.elapsed() < Duration::from_secs(60));
            let io = OpenIec61850ArenaServerIo {
                context: ptr::from_mut(&mut driver).cast(),
                receive: Some(receive),
                transmit: Some(transmit),
            };
            let mut event = OpenIec61850ArenaServerEvent::default();
            assert_eq!(
                unsafe { openiec61850_arena_server_poll(server, len, io, now, 0, &raw mut event) },
                0
            );
            assert_eq!(event.eof, 0);
            match event.kind {
                1 => associate(server, len, now),
                2 if active.is_some() => active
                    .as_mut()
                    .unwrap()
                    .dispatch(phase, server, len, model, ml, now),
                0 if phase == 8 && event.transmit_idle != 0 => active
                    .as_mut()
                    .unwrap()
                    .deliver(server, len, model, ml, now),
                2 => {
                    let policy = OpenIec61850ArenaModelPolicy {
                        association: 17,
                        permissions: 113,
                        has_error: 1,
                        error_class: 7,
                        error_value: 3,
                        ..Default::default()
                    };
                    assert_eq!(
                        unsafe {
                            openiec61850_arena_server_dispatch_model(
                                server, len, now, model, ml, policy,
                            )
                        },
                        0
                    );
                }
                _ => std::thread::yield_now(),
            }
        }
        if phase == 7 {
            active.as_ref().unwrap().pending();
        }
        if phase == 9 {
            active.as_ref().unwrap().finish();
        }
        if phase == 5 {
            drop(peer.0.stdin.take());
            assert!(peer.0.wait().unwrap().success());
            println!(
                "INDEPENDENT GRAPH PASS fragmented={fragmented} live={live} checkpoints=6 active=1"
            );
        }
    })
}

type Observer = Box<dyn FnMut(u8, Option<&mut Active>)>;
const ASSOC: OpenIec61850ArenaServerRcbAssociation = OpenIec61850ArenaServerRcbAssociation {
    id: 17,
    generation: 3,
};
pub(super) struct Active {
    owners: OpenIec61850ArenaModelServiceOwners,
    report: OpenIec61850ArenaIedReportEndpoint,
    wl: usize,
    rl: usize,
    work: Vec<u128>,
    reports: Vec<u128>,
    calls: usize,
    queued: u8,
}
unsafe extern "C" fn operate(
    ctx: *mut c_void,
    op: *const OpenIec61850ArenaServerControlGroupOperation,
) -> u16 {
    let op = unsafe { &*op };
    assert_eq!(op.operation.control_number, 39);
    unsafe {
        *ctx.cast::<usize>() += 1;
    }
    0
}
impl Active {
    pub(super) fn new(
        owners: OpenIec61850ArenaModelServiceOwners,
        report: OpenIec61850ArenaIedReportEndpoint,
    ) -> Self {
        let config = OpenIec61850ArenaServerIedWorkspaceConfig {
            maximum_members: 32,
            maximum_value_bytes: 1024,
            maximum_pdu: 4096,
        };
        let rc = OpenIec61850ArenaIedReportsWorkspaceConfig {
            maximum_reports: 1,
            maximum_members: 32,
        };
        let mut l = OpenIec61850ArenaServerIedWorkspaceLayout::default();
        unsafe {
            assert_eq!(
                openiec61850_arena_server_ied_workspace_layout(config, &raw mut l),
                0
            );
            let wl = l.bytes;
            let mut work = vec![0u128; l.bytes.div_ceil(16)];
            assert_eq!(
                openiec61850_arena_server_ied_workspace_init(
                    work.as_mut_ptr().cast(),
                    l.bytes,
                    config
                ),
                0
            );
            assert_eq!(
                openiec61850_arena_ied_reports_workspace_layout(rc, &raw mut l),
                0
            );
            let mut reports = vec![0u128; l.bytes.div_ceil(16)];
            assert_eq!(
                openiec61850_arena_ied_reports_workspace_init(
                    reports.as_mut_ptr().cast(),
                    l.bytes,
                    rc
                ),
                0
            );
            Self {
                owners,
                report,
                wl,
                rl: l.bytes,
                work,
                reports,
                calls: 0,
                queued: 0,
            }
        }
    }
    fn dispatch(
        &mut self,
        phase: u8,
        s: *mut c_void,
        l: usize,
        m: *mut c_void,
        ml: usize,
        now: u64,
    ) {
        let owners = self.owners;
        let policy = OpenIec61850ArenaServerIedPolicy {
            data: OpenIec61850ArenaModelPolicy {
                association: 17,
                permissions: 127,
                has_error: 1,
                error_class: 7,
                error_value: 3,
                ..Default::default()
            },
            controls: OpenIec61850ArenaServerControlGroupPolicy {
                association: ASSOC,
                permissions: 31,
                member_error: 3,
                context: ptr::from_mut(&mut self.calls).cast(),
                operate: Some(operate),
                activation_time: None,
            },
            composition: 31,
        };
        let w = self.work.as_mut_ptr().cast();
        let wl = self.wl;
        let result = unsafe {
            let reports = OpenIec61850ArenaIedReports {
                workspace: self.reports.as_mut_ptr().cast(),
                workspace_length: self.rl,
                endpoints: &raw const self.report,
                count: 1,
            };
            openiec61850_arena_server_dispatch_ied_settings(
                s,
                l,
                m,
                ml,
                owners.controls,
                owners.controls_length,
                w,
                wl,
                reports,
                OpenIec61850ArenaIedSettings {
                    permissions: 127,
                    ..owners.settings
                },
                policy,
                now,
            )
        };
        assert_eq!(result, 0, "active phase {phase}");
    }
    fn pending(&self) {
        assert_eq!((self.calls, self.queued), (1, 0));
        let mut info = OpenIec61850ArenaBrcbHistoryInfo::default();
        assert_eq!(
            unsafe { openiec61850_arena_brcb_history_inspect(self.report.history, &raw mut info) },
            0
        );
        assert_eq!((info.enabled, info.records), (1, 2));
    }
    fn deliver(&mut self, s: *mut c_void, l: usize, m: *mut c_void, ml: usize, now: u64) {
        let owners = self.owners;
        unsafe {
            match self.queued {
                0 => {
                    self.pending();
                    assert_eq!(
                        openiec61850_arena_server_control_group_complete(
                            owners.controls,
                            owners.controls_length,
                            m,
                            ml,
                            0,
                            ASSOC,
                            39,
                            1,
                            0
                        ),
                        0
                    );
                    let mut i = usize::MAX;
                    assert_eq!(
                        openiec61850_arena_server_control_group_queue_information(
                            owners.controls,
                            owners.controls_length,
                            s,
                            l,
                            ASSOC,
                            2,
                            &raw mut i
                        ),
                        0
                    );
                    assert_eq!(i, 0);
                }
                1 => {
                    let mut r = OpenIec61850ArenaBrcbDelivery::default();
                    let mut state = OpenIec61850ArenaServerRcbState::default();
                    assert_eq!(
                        openiec61850_arena_server_rcb_state(
                            self.report.rcb,
                            self.report.rcb_length,
                            &raw mut state
                        ),
                        0
                    );
                    assert_eq!(
                        openiec61850_arena_server_queue_brcb_history(
                            s,
                            l,
                            now,
                            self.report.history,
                            ASSOC,
                            u16::from_be_bytes(state.options),
                            &raw mut r
                        ),
                        0
                    );
                    assert_eq!(r.entry_id, 12u64.to_be_bytes());
                }
                _ => return,
            }
        }
        self.queued += 1;
    }
    fn finish(&self) {
        assert_eq!((self.calls, self.queued), (1, 2));
        assert_eq!(
            unsafe {
                openiec61850_arena_server_control_group_disconnect(
                    self.owners.controls,
                    self.owners.controls_length,
                    ASSOC,
                )
            },
            0
        );
    }
}
