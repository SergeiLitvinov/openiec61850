//! Original loopback driver; pinned C implementation runs only in a separate process.
#![allow(
    dead_code,
    unused_imports,
    reason = "Shared caller transport fixture for the external peer"
)]
include!("../support/borrowed_mms.rs");
include!("../support/control_block_policy.rs");
use super::{Actuator, dispatch, fixture};
use openiec61850_mms::{journal::*, server::setting_group::*, variable_access::*};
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
#[path = "peer/lifecycle.rs"]
mod lifecycle;
struct DataPolicy;
impl CallerMmsAccessPolicy for DataPolicy {
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}
impl CallerNamedListManagementPolicy for DataPolicy {}
fn run(peer: &std::path::Path, profile: &str) {
    if matches!(profile, "owners" | "expiry" | "reconnect") {
        return lifecycle::run(peer, profile);
    }

    super::fixture_profile(
        false,
        10_000,
        profile != "parent-basic",
        |runtime, model| {
            dispatch(|dispatch| {
                dispatch.handler.reject = profile == "application-refusal";
                dispatch.policy.parent = profile.starts_with("parent");
                dispatch.policy.metadata = profile.starts_with("parent");
                dispatch.limits.metadata = dispatch.policy.metadata;
                let mut list_memory = [[0; 1024]; 12];
                let mut list_slots = list_memory.each_mut().map(|b| CallerNamedListSlot::new(b));
                let mut lists = CallerNamedListRegistry::attach(
                    &mut list_slots,
                    CallerNamedListLimits::default(),
                )
                .unwrap();
                install_lists(&mut lists, model);
                install_mixed_lists(&mut lists, model);
                let mut bytes = [[0; 512]; 1];
                let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
                let mut journal = CallerJournalStore::attach(
                    ObjectName::VmdSpecific(b"history"),
                    &mut slots,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap();
                if profile == "history-pressure" {
                    journal
                        .append(
                            BorrowedJournalDataEntry {
                                entry_id: b"seed",
                                time: &[0, 0, 0, 0],
                                variables: BorrowedJournalEncodedVariables::from_slice(&[(
                                    b"seed",
                                    [0x83, 1, 0].as_slice(),
                                )]),
                            },
                            0,
                        )
                        .unwrap();
                }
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
                    settings_policy(dispatch.limits.metadata),
                    SessionRunnerConfig {
                        maximum_segment_payload: 1024,
                        ..session_config(true)
                    },
                );
                runner
                    .acse_mut()
                    .presentation_mut()
                    .session_mut()
                    .cotp_mut()
                    .set_extended_peer_size_offers::<TcpError>(true)
                    .unwrap();
                let mut reply = [0; 1024];
                let mut candidate_bytes = [[0; 256]; 3];
                let mut candidates = candidate_bytes
                    .each_mut()
                    .map(|b| CallerMmsWriteBuffer::new(b));
                loop {
                    if let Some(status) = child.0.try_wait().unwrap() {
                        assert!(status.success(), "peer {profile}: {status}");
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
                                dispatch.context.now = clock.now_ms();
                                let mut activation =
                                    |runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
                                     model: &mut CallerMmsModel<'_, '_, '_, '_>,
                                     request: CallerSettingActivationRequest,
                                     limits: &CallerSettingServiceLimits,
                                     handler: &mut Actuator| {
                                        if matches!(
                                            profile,
                                            "history" | "application-refusal" | "history-pressure"
                                        ) {
                                            runtime
                                                .activate_events::<3, _>(
                                                    model,
                                                    request.group,
                                                    request.context.now,
                                                    request.context.activation_utc,
                                                    limits.types,
                                                    limits.write,
                                                    &mut candidates,
                                                    handler,
                                                    &mut [],
                                                    Some((
                                                        &mut journal,
                                                        CallerMmsJournalRecord {
                                                            entry_id: b"activation",
                                                            time: &[0, 0, 0, 0],
                                                            time_key: 1,
                                                            tags: &[b"SG", b"Act", b"Time"],
                                                        },
                                                    )),
                                                )
                                                .map(|_| ())
                                        } else {
                                            runtime.activate_in_model::<3, _>(
                                                model,
                                                request.group,
                                                request.context.now,
                                                request.context.activation_utc,
                                                limits.types,
                                                handler,
                                            )
                                        }
                                    };
                                let mut data_memory = [[0; 512]; 2];
                                let mut data_scratch =
                                    data_memory.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                                let mut data_results = [WriteResult::Success; 2];
                                let mut policy = DataPolicy;
                                let mut data = CallerMmsLocalDataServices::new(
                                    model,
                                    &mut lists,
                                    super::OWNER.id,
                                    &mut policy,
                                    CallerMmsDataServiceBuffers {
                                        write_scratch: &mut data_scratch,
                                        write_results: &mut data_results,
                                    },
                                    CallerMmsDataServiceLimits::default(),
                                )
                                .unwrap();
                                let limits = data.setting_data_limits(dispatch.limits).services;
                                let mut service = data.setting_data_service::<3, _, _, _>(
                                    runtime,
                                    dispatch,
                                    &mut activation,
                                );
                                let mut adapter =
                                    CallerMmsServiceAdapter::new(&mut service, limits);
                                if let Err(error) = runner
                                    .dispatch_received_pdu::<TcpError, _>(&mut reply, &mut adapter)
                                {
                                    assert!(
                                        runner.prepared_response().is_some(),
                                        "dispatch {profile}: {error:?}"
                                    );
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
                let failed = matches!(profile, "application-refusal" | "history-pressure");
                assert_eq!(
                    runtime.core().state().active_group(),
                    if failed { 1 } else { 2 }
                );
                assert_eq!(
                    dispatch.handler.calls,
                    usize::from(profile != "history-pressure")
                );
                assert_eq!(
                    journal.len(),
                    usize::from(matches!(profile, "history" | "history-pressure"))
                );
                runtime.core_mut().disconnect(super::OWNER);
            });
        },
    );
}
#[test]
#[ignore = "Requires run-caller-settings-peer-test.py and separately built pinned C client"]
fn pinned_upstream_setting_client() {
    let peer =
        std::env::var_os("OPENIEC61850_CALLER_SETTINGS_CLIENT").expect("independent client path");
    for profile in [
        "model",
        "history",
        "application-refusal",
        "history-pressure",
        "selected",
        "named-aa",
        "named-domain",
        "named-vmd",
        "parent",
        "parent-basic",
        "owners",
        "expiry",
        "reconnect",
        "mixed",
        "mixed-aa",
        "mixed-domain",
        "mixed-vmd",
    ] {
        run(std::path::Path::new(&peer), profile);
    }
}

fn install_lists(
    lists: &mut CallerNamedListRegistry<'_, '_>,
    model: &CallerMmsModel<'_, '_, '_, '_>,
) {
    let selected = |name, component| BorrowedVariableSpecification {
        name,
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Component(component),
        )),
    };
    let commands = [
        super::scalar(super::NAMES[4]),
        selected(super::SE, b"v"),
        super::scalar(super::NAMES[5]),
        super::scalar(super::NAMES[3]),
    ];
    let editing = [selected(super::SE, b"v"), selected(super::SE, b"a")];
    let status = [
        super::scalar(super::NAMES[3]),
        selected(super::SG, b"v"),
        selected(super::SG, b"a"),
        super::scalar(super::NAMES[4]),
    ];
    for (item, members) in [
        (b"commands".as_slice(), commands.as_slice()),
        (b"editing", editing.as_slice()),
        (b"status", status.as_slice()),
    ] {
        for name in [
            ObjectName::AssociationSpecific(item),
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: item,
            },
            ObjectName::VmdSpecific(item),
        ] {
            // Same list spelling, deliberately different second-member schemas by scope.
            // A scope fallback cannot accidentally pass the independent Write/readback checks.
            let mut scoped_commands = commands;
            scoped_commands[1] = match name {
                ObjectName::AssociationSpecific(_) => commands[1],
                ObjectName::DomainSpecific { .. } => selected(super::SE, b"a"),
                ObjectName::VmdSpecific(_) => super::scalar(super::SE),
            };
            let domain_editing = [editing[1], editing[0]];
            let full_editing = [super::scalar(super::SE)];
            let domain_status = [status[2], status[3], status[0], status[1]];
            let vmd_status = [status[1], status[0], status[3], status[2]];
            let members = match (item, name) {
                (b"commands", _) => scoped_commands.as_slice(),
                (b"editing", ObjectName::DomainSpecific { .. }) => domain_editing.as_slice(),
                (b"editing", ObjectName::VmdSpecific(_)) => full_editing.as_slice(),
                (b"status", ObjectName::DomainSpecific { .. }) => domain_status.as_slice(),
                (b"status", ObjectName::VmdSpecific(_)) => vmd_status.as_slice(),
                _ => members,
            };
            lists
                .define_projected_bound(
                    model,
                    BorrowedNamedVariableList {
                        name,
                        variables: BorrowedVariables::from_slice(members),
                    },
                    matches!(name, ObjectName::AssociationSpecific(_)).then_some(super::OWNER.id),
                    true,
                    CallerMmsReadLimits::default(),
                )
                .unwrap();
        }
    }
}

fn install_mixed_lists(
    lists: &mut CallerNamedListRegistry<'_, '_>,
    model: &CallerMmsModel<'_, '_, '_, '_>,
) {
    let mixed = [
        super::scalar(super::name(b"LLN0$ST$spare")),
        super::scalar(super::NAMES[4]),
        super::scalar(super::SE),
        super::scalar(super::NAMES[5]),
        super::scalar(super::NAMES[3]),
        super::scalar(super::name(b"LLN0$ST$spare")),
    ];
    for (scope, name) in [
        ObjectName::AssociationSpecific(b"mixed"),
        super::name(b"mixed"),
        ObjectName::VmdSpecific(b"mixed"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut members = mixed;
        if scope == 1 {
            members.swap(0, 1);
        }
        if scope == 2 {
            members[..3].rotate_left(1);
        }
        lists
            .define_projected_bound(
                model,
                BorrowedNamedVariableList {
                    name,
                    variables: BorrowedVariables::from_slice(&members),
                },
                (scope == 0).then_some(super::OWNER.id),
                false,
                CallerMmsReadLimits::default(),
            )
            .unwrap();
    }
}

#[test]
#[ignore = "requires two pinned MMS clients"]
fn paired_setting_activation() {
    for client in [
        "OPENIEC61850_CALLER_SETTINGS_CLIENT",
        "OPENIEC61850_INDEPENDENT_SETTINGS_CLIENT",
    ] {
        let peer = std::env::var_os(client).expect("missing settings peer");
        for profile in [
            "model",
            "history",
            "application-refusal",
            "history-pressure",
            "owners",
            "expiry",
            "reconnect",
        ] {
            run(std::path::Path::new(&peer), profile);
        }
    }
}

fn settings_policy(metadata: bool) -> ServerPolicy<'static> {
    ServerPolicy {
        parameter_cbb: BitString {
            unused_bits: 5,
            bytes: &[0xff, 0],
        },
        ..peer_policy(metadata, 16)
    }
}
