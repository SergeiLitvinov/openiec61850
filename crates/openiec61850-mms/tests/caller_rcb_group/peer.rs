//! Original loopback driver; no external C implementation is linked into the Rust library.
#![allow(
    dead_code,
    unused_imports,
    reason = "Shared caller-owned protocol fixture"
)]
include!("../support/borrowed_mms.rs");
include!("../support/control_block_policy.rs");
use super::{OWNER, fixture, with_lists};
use core::cell::Cell;
use openiec61850_mms::error_pdu::ErrorClass;
use openiec61850_mms::{
    caller_ied::rcb::TriggerOptions,
    data::BorrowedData,
    journal::{CallerJournalRecordSlot, CallerJournalStore, CallerJournalStoreLimits},
    variable_access::{ObjectName, WriteResult},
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
struct LogPolicy;
impl CallerMmsLcbAccessPolicy for LogPolicy {
    fn authorize_batch(&mut self, _: CallerMmsLcbServiceContext, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: usize,
        _: CallerMmsLcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        true
    }
    fn authorize_configuration(&mut self, _: CallerMmsLcbServiceContext) -> bool {
        true
    }
    fn authorize_read_structure(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: usize,
        _: CallerMmsLcbReadTarget,
    ) -> bool {
        true
    }
}

#[test]
#[ignore = "Requires run-caller-rcb-peer-test.py and separately built pinned C client"]
fn pinned_upstream_rcb_group_client() {
    let peer =
        std::env::var_os("OPENIEC61850_CALLER_RCB_CLIENT").expect("independent C client path");
    for profile in [
        "cycle",
        "attributes",
        "rollback",
        "named-aa",
        "named-domain",
        "named-vmd",
        "mixed-data",
        "mixed-partial",
        "joint-producers",
    ] {
        run(std::path::Path::new(&peer), profile);
    }
}
fn run(peer: &std::path::Path, profile: &str) {
    fixture(|group, _| {
        with_lists(|lists, _, _| {
            struct DataPolicy;
            impl CallerMmsAccessPolicy for DataPolicy {
                fn authorize_batch(&mut self, r: CallerMmsAccessBatch<'_>) -> bool {
                    r.variables.len() >= 2
                }
                fn authorize_member(&mut self, r: CallerMmsAccessRequest<'_>) -> bool {
                    r.index == 0
                }
            }
            let ordinary = ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$ST$input",
            };
            let mut memory = [0; 64];
            memory[..3].copy_from_slice(&[0x85, 1, 1]);
            let schema = openiec61850_mms::variable_access::type_description::BorrowedTypeDescription::Integer(16);
            let mut rows = [CallerMmsVariable::new(ordinary, CallerMmsValue::attach(&mut memory,3,Some(openiec61850_mms::variable_access::type_description::BorrowedType::from_node(&schema)),openiec61850_mms::data::DataLimits::default(),openiec61850_mms::variable_access::type_description::TypeLimits::default()).unwrap(),true)];
            let mut model =
                CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
            let mut data_policy = DataPolicy;
            let mut candidates_memory = [0; 64];
            let mut candidates = [CallerMmsWriteBuffer::new(&mut candidates_memory)];
            let mut model_results = [WriteResult::Success; 8];
            let mut services = CallerMmsLocalDataServices::new(
                &mut model,
                lists,
                OWNER.id,
                &mut data_policy,
                CallerMmsDataServiceBuffers {
                    write_scratch: &mut candidates,
                    write_results: &mut model_results,
                },
                CallerMmsDataServiceLimits::default(),
            )
            .unwrap();
            let mut history = [0; 512];
            let mut records = [CallerJournalRecordSlot::new(&mut history)];
            let journal = CallerJournalStore::attach(
                ObjectName::DomainSpecific {
                    domain_id: b"LD",
                    item_id: b"LLN0$events",
                },
                &mut records,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            let mut control = CallerMmsLogControl::new(1, TriggerOptions::from_wire(0x48).unwrap());
            let mut log_policy = LogPolicy;
            let mut read_targets = [CallerMmsLcbReadTarget::Control];
            let mut endpoints = [CallerMmsLcbService::new(
                &mut control,
                &journal,
                CallerMmsLcbBinding {
                    domain: "LD",
                    logical_node: "LLN0",
                    name: "log1",
                    data_set: "LD/LLN0$values",
                    log_reference: "LD/LLN0$events",
                },
                CallerMmsLcbServiceContext {
                    association: OWNER,
                    now: 1,
                },
                CallerMmsLcbServiceWorkspace {
                    attributes: &mut [],
                    commands: &mut [],
                    results: &mut [],
                },
                &mut log_policy,
                ServerServiceLimits::default(),
            )
            .unwrap()
            .with_read_targets(&mut read_targets)];
            let mut logs = CallerMmsLcbGroupService {
                endpoints: &mut endpoints,
                workspace: CallerMmsLcbGroupWorkspace {
                    targets: &mut [],
                    values: &mut [],
                    candidates: &mut [],
                    results: &mut [],
                },
            };
            let partials = Cell::new(0);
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
            let context = OperationContext::new(clock.now_ms() + 12_000, &clock, &cancel);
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
            let errors = Cell::new(0);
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
                            let now = clock.now_ms();
                            group.set_context(CallerMmsRcbServiceContext {
                                association: OWNER,
                                now,
                            });
                            for endpoint in logs.endpoints.iter_mut() {
                                endpoint.set_context(CallerMmsLcbServiceContext {
                                    association: OWNER,
                                    now,
                                });
                            }
                            let before = errors.get();
                            {
                                let limits = group.service_limits().unwrap();
                                let mut targets = [None; 8];
                                let mut memory = [[0; 256]; 8];
                                let mut reads =
                                    memory.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                                let mut results = [WriteResult::Success; 8];
                                let mut log_targets = [None; 8];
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
                                        services.handle_producer_data(group,&mut logs,request,&mut workspace,&mut |f:CallerMmsRcbDataFailure<'_>| {
                                            if profile=="joint-producers" {
                                                assert_eq!(f.index,4);
                                                assert!(matches!(f.error,CallerMmsRcbDataError::Lcb(CallerMmsLcbServiceError::Control(CallerMmsLogControlError::Configuration))));
                                            } else {
                                                assert_eq!(profile,"mixed-partial");assert_eq!(f.index,3);
                                                assert!(matches!(f.error,CallerMmsRcbDataError::Rcb(CallerMmsRcbServiceError::Runtime(CallerMmsReportRuntimeError::Owner))));
                                            }
                                            partials.set(partials.get()+1);5
                                        },output)?.ok_or(CallerMmsRcbDataError::Rcb(CallerMmsRcbServiceError::Access))
                                    };
                                let mut mapper=|_:BorrowedServerRequest<'_>,error:&CallerMmsRcbDataError| {
                                    if profile == "attributes" {
                                        use openiec61850_mms::caller_ied::rcb::CallerRcbError;
                                        let expected = if errors.get() % 6 < 2 { CallerRcbError::ReadOnly } else { CallerRcbError::InvalidValue };
                                        assert!(matches!(error, CallerMmsRcbDataError::Rcb(CallerMmsRcbServiceError::Scalar(cause)) if *cause == expected), "unexpected attribute refusal {error:?}");
                                    } else {
                                        assert!(matches!(error,CallerMmsRcbDataError::Rcb(CallerMmsRcbServiceError::Runtime(CallerMmsReportRuntimeError::Owner))),"unexpected peer refusal {error:?}");
                                    }
                                    errors.set(errors.get()+1);Some(0)
                                };
                                let mut responder = CallerMmsErrorResponder::new(
                                    &mut handler,
                                    &mut mapper,
                                    &[ErrorClass { class: 7, value: 3 }],
                                    limits,
                                )
                                .unwrap();
                                if let Err(error) = runner.dispatch_received_pdu::<TcpError, _>(
                                    &mut reply,
                                    &mut responder.adapter(),
                                ) {
                                    assert!(
                                        runner.prepared_response().is_some(),
                                        "dispatch {profile}: {error:?}"
                                    );
                                }
                            }
                            if errors.get() != before {
                                assert!(
                                    group.endpoints.iter().all(|e| e.runtime().owner().is_none()
                                        && !e.runtime().clock().is_enabled())
                                );
                                assert!(group.workspace.candidates.iter().all(Option::is_none));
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
            assert_eq!(
                partials.get(),
                usize::from(profile == "mixed-partial" || profile == "joint-producers")
            );
            assert_eq!(
                services.model().get(ordinary).unwrap().value().unwrap(),
                BorrowedData::Integer(
                    if profile.starts_with("mixed-") || profile == "joint-producers" {
                        10
                    } else {
                        1
                    }
                )
            );
            assert!(journal.is_empty());
            assert_eq!(
                logs.endpoints[0].control().enabled(),
                profile == "joint-producers"
            );
            assert_eq!(
                errors.get(),
                if profile == "attributes" {
                    12
                } else {
                    usize::from(profile == "rollback")
                }
            );
            assert!(group.endpoints.iter().all(|e|e.runtime().owner()==Some(OWNER)&&e.runtime().clock().is_enabled()));
            assert_eq!(
                group
                    .disconnect(
                        CallerMmsReportAssociation {
                            generation: 2,
                            ..OWNER
                        },
                        0
                    )
                    .unwrap(),
                0
            );
            assert_eq!(group.disconnect(OWNER, clock.now_ms()).unwrap(), 2);
        });
    });
}
