//! Original loopback peer driver; the public upstream C API runs in its separate executable.
#![allow(
    dead_code,
    unused_imports,
    reason = "Shared bounded caller protocol fixture"
)]
include!("../support/borrowed_mms.rs");
include!("../support/control_block_policy.rs");
use super::{
    INPUT, Policy, SG_A, SG_B, SG_BOOL, attribute, commands, dispatch, fixture, grouped_profile,
    local,
};
use openiec61850_mms::{
    server::{setting_group::*, *},
    variable_access::*,
};
use openiec61850_platform::{MonotonicClock, StdTcpStream, SystemMonotonicClock, TcpError};
use std::{
    net::TcpListener,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
struct NoLog;
impl CallerMmsLcbAccessPolicy for NoLog {}
#[test]
#[ignore = "Requires run-caller-settings-peer-test.py and separately built pinned C client"]
fn pinned_upstream_setting_groups_client() {
    println!(
        "CALLER-SGCB-GROUPS {}",
        std::env::var("OPENIEC61850_CALLER_SETTINGS_CARDINALITY")
            .unwrap_or_else(|_| "exact".into())
    );
    let peer =
        std::env::var_os("OPENIEC61850_CALLER_SETTINGS_CLIENT").expect("independent client path");
    for profile in ["group-steps", "group-aa", "group-domain", "group-vmd"] {
        run(std::path::Path::new(&peer), profile, false);
        if std::env::var_os("OPENIEC61850_PAIRED_GROUPS").is_some() {
            run(std::path::Path::new(&peer), profile, true);
            println!("SGCB {profile} REFUSAL AND RETRY PASS");
        }
    }
}
fn run(peer: &std::path::Path, profile: &str, refuse: bool) {
    fixture(|model, a, b| {
        grouped_profile(
            std::env::var("OPENIEC61850_CALLER_SETTINGS_CARDINALITY").as_deref() == Ok("runtime"),
            model,
            a,
            b,
            |group, model, devices, index| {
                dispatch(|d| {
                    let named = [
                        ObjectName::AssociationSpecific(b"group"),
                        ObjectName::DomainSpecific {
                            domain_id: b"A",
                            item_id: b"group",
                        },
                        ObjectName::VmdSpecific(b"group"),
                    ];
                    let state_names = [
                        ObjectName::AssociationSpecific(b"state"),
                        ObjectName::DomainSpecific {
                            domain_id: b"A",
                            item_id: b"state",
                        },
                        ObjectName::VmdSpecific(b"state"),
                    ];
                    let aa = commands();
                    let mut domain = aa;
                    domain.swap(0, 1);
                    let mut vmd = aa;
                    vmd[..3].rotate_left(1);
                    let status = [
                        SG_A,
                        SG_B,
                        SG_BOOL,
                        INPUT,
                        attribute(b"A", CallerSettingAttribute::Active),
                        attribute(b"B", CallerSettingAttribute::Active),
                    ];
                    let mut status_domain = status;
                    status_domain.swap(0, 1);
                    let mut status_vmd = status;
                    status_vmd[..3].rotate_left(1);
                    let definitions =
                        core::array::from_fn::<_, 6, _>(|i| BorrowedNamedVariableList {
                            name: if i < 3 { named[i] } else { state_names[i - 3] },
                            variables: BorrowedVariables::from_names(if i < 3 {
                                [&aa, &domain, &vmd][i].as_slice()
                            } else {
                                [&status, &status_domain, &status_vmd][i - 3].as_slice()
                            }),
                        });
                    let mut access = Policy::default();
                    local(model, &definitions, &mut access, |services| {
                        let mut report_endpoints: [CallerMmsRcbService<
                            '_,
                            '_,
                            '_,
                            '_,
                            '_,
                            '_,
                            CallerMmsRcbDenyAll,
                        >; 0] = [];
                        let mut reports = CallerMmsRcbGroupService {
                            endpoints: &mut report_endpoints,
                            workspace: CallerMmsRcbGroupWorkspace {
                                targets: &mut [],
                                commands: &mut [],
                                candidates: &mut [],
                                results: &mut [],
                            },
                        };
                        let mut log_endpoints: [CallerMmsLcbService<'_, '_, '_, '_, '_, '_, NoLog>;
                            0] = [];
                        let mut logs = CallerMmsLcbGroupService {
                            endpoints: &mut log_endpoints,
                            workspace: CallerMmsLcbGroupWorkspace {
                                targets: &mut [],
                                values: &mut [],
                                candidates: &mut [],
                                results: &mut [],
                            },
                        };
                        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                        listener.set_nonblocking(true).unwrap();
                        let mut command = Command::new(peer);
                        command
                            .args([
                                listener.local_addr().unwrap().port().to_string(),
                                profile.to_owned(),
                            ])
                            .stdout(Stdio::inherit())
                            .stderr(Stdio::inherit());
                        #[cfg(windows)]
                        {
                            use std::os::windows::process::CommandExt;
                            command.creation_flags(0x0800_0000);
                        }
                        if refuse {
                            devices[1].reject.set(true);
                            command.arg("--refuse");
                        }
                        let mut child = Guard(command.spawn().unwrap());
                        let start = Instant::now();
                        let socket = loop {
                            if let Ok((socket, _)) = listener.accept() {
                                break socket;
                            }
                            assert!(start.elapsed() < Duration::from_secs(5));
                            assert!(child.0.try_wait().unwrap().is_none());
                            std::thread::sleep(Duration::from_millis(1));
                        };
                        let mut socket = StdTcpStream::from_connected(socket).unwrap();
                        let clock = SystemMonotonicClock::default();
                        let cancel = NeverCancel;
                        let context =
                            OperationContext::new(clock.now_ms() + 12_000, &clock, &cancel);
                        let mut storage = Storage::new();
                        let mut upper = Upper::new();
                        let mut runner = server_with_session(
                            &mut storage,
                            &mut upper,
                            1024,
                            ServerPolicy {
                                parameter_cbb: BitString {
                                    unused_bits: 5,
                                    bytes: &[0xff, 0],
                                },
                                ..peer_policy(false, 4)
                            },
                            session_config(true),
                        );
                        runner
                            .acse_mut()
                            .presentation_mut()
                            .session_mut()
                            .cotp_mut()
                            .set_extended_peer_size_offers::<TcpError>(true)
                            .unwrap();
                        let mut reply = [0; 1024];
                        loop {
                            if let Some(status) = child.0.try_wait().unwrap() {
                                assert!(status.success(), "{profile}: {status}");
                                break;
                            }
                            assert!(
                                start.elapsed() < Duration::from_secs(12),
                                "peer timeout {profile}"
                            );
                            match runner.poll_next(&mut socket, context) {
                                Ok(turn) => match turn.event {
                                    Some(BorrowedMmsEvent::AssociationRequested { .. }) => runner
                                        .respond::<TcpError>(
                                            Some(&[3, 4]),
                                            None,
                                            BorrowedContextResults::from_slice(&results()),
                                            &response(AssociateResult::Accepted),
                                        )
                                        .unwrap(),
                                    Some(BorrowedMmsEvent::Data(_)) => {
                                        d.context.now = clock.now_ms();
                                        let limits =
                                            services.setting_data_limits(d.limits).services;
                                        let mut targets = [None; 16];
                                        let mut log_targets = [None; 16];
                                        let mut bytes = [[0; 512]; 16];
                                        let mut reads =
                                            bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                                        let mut results = [WriteResult::Success; 16];
                                        let mut workspace = CallerMmsProducerDataWorkspace {
                                            data: CallerMmsRcbDataWorkspace {
                                                targets: &mut targets,
                                                reads: &mut reads,
                                                results: &mut results,
                                            },
                                            logs: &mut log_targets,
                                        };
                                        let mut handler =
                                        |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
                                            if let Some(length)=services.handle_setting_producer_data(&mut reports,&mut logs,group,d,request,&mut workspace,&mut|failure:CallerMmsRcbDataFailure<'_>|{
                                                assert!(refuse && devices[1].reject.get(), "{failure:?}");
                                                assert_eq!(failure.index, if profile == "group-steps" {0} else {9});
                                                assert!(matches!(failure.error, CallerMmsRcbDataError::Setting(CallerSettingServiceError::Activation(_))), "{failure:?}");
                                                9
                                            },output)? {return Ok(length);}
                                            // Keep the existing protected ordinary/discovery fallback for unowned requests.
                                            services.setting_groups_service(group,d).handle_service(request,output).map_err(|error|match error {
                                            CallerMmsSettingDataError::Setting(error)=>CallerMmsRcbDataError::Setting(error),
                                            CallerMmsSettingDataError::Data(CallerMmsDataServiceError::Model(error))=>CallerMmsRcbDataError::Model(error),
                                            other @ CallerMmsSettingDataError::Data(_)=>panic!("unexpected delegated peer refusal {other:?}"),
                                        })
                                        };
                                        let mut adapter =
                                            CallerMmsServiceAdapter::new(&mut handler, limits);
                                        if let Err(error) = runner
                                            .dispatch_received_pdu::<TcpError, _>(
                                                &mut reply,
                                                &mut adapter,
                                            )
                                        {
                                            assert!(
                                                runner.prepared_response().is_some(),
                                                "dispatch {profile}: {error:?}"
                                            );
                                        }
                                        if refuse && devices[1].calls.get() == 1 {
                                            devices[1].reject.set(false);
                                        }
                                    }
                                    Some(BorrowedMmsEvent::ConcludeRequested) => {
                                        runner.respond_conclude::<TcpError>().unwrap();
                                    }
                                    Some(BorrowedMmsEvent::ReleaseRequested(_)) => runner
                                        .respond_release::<TcpError>(release_response(
                                            ReleaseResponseReason::Normal,
                                        ))
                                        .unwrap(),
                                    _ => {}
                                },
                                Err(error) => {
                                    for _ in 0..100 {
                                        if child.0.try_wait().unwrap().is_some() {
                                            break;
                                        }
                                        std::thread::sleep(Duration::from_millis(1));
                                    }
                                    assert!(
                                        child.0.try_wait().unwrap().is_some_and(|s| s.success()),
                                        "transport {profile}: {error:?}"
                                    );
                                    break;
                                }
                            }
                            if runner.prepared_response().is_some() {
                                let _ = runner.retry_prepared_response::<TcpError>();
                            }
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    });
                    assert_eq!(devices[0].calls.get(), 1);
                    assert_eq!(devices[1].calls.get(), if refuse { 2 } else { 1 });
                    assert_eq!(
                        index.get(),
                        Some(if refuse || profile == "group-steps" {
                            0
                        } else {
                            9
                        })
                    );
                });
            },
        );
    });
}
