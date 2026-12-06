//! Two original caller-owned stacks share one model/core, with explicit connection teardown.
use super::*;
fn owner(profile: &str, index: usize) -> CallerMmsReportAssociation {
    CallerMmsReportAssociation {
        id: if profile == "reconnect" {
            7
        } else {
            7 + u64::try_from(index).unwrap()
        },
        generation: if profile == "reconnect" {
            1 + u64::try_from(index).unwrap()
        } else {
            1
        },
    }
}
#[allow(
    clippy::large_stack_arrays,
    reason = "Keep two fixed independent caller protocol regions explicit in this loopback fixture"
)]
pub(super) fn run(peer: &std::path::Path, profile: &str) {
    super::super::fixture_profile(
        false,
        if profile == "expiry" { 1000 } else { 10_000 },
        true,
        |runtime, model| {
            dispatch(|dispatch| {
                let mut list_memory = [[0; 1024]; 9];
                let mut list_slots = list_memory.each_mut().map(|b| CallerNamedListSlot::new(b));
                let mut lists = CallerNamedListRegistry::attach(
                    &mut list_slots,
                    CallerNamedListLimits::default(),
                )
                .unwrap();
                install_lists(&mut lists, model);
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
                let clock = SystemMonotonicClock::default();
                let cancel = NeverCancel;
                let context = OperationContext::new(12_000, &clock, &cancel);
                let mut storages = [Storage::new(), Storage::new()];
                let [s0, s1] = storages.each_mut();
                let mut uppers = [Upper::new(), Upper::new()];
                let [u0, u1] = uppers.each_mut();
                let mut runners = [
                    server_with_session(
                        s0,
                        u0,
                        1024,
                        settings_policy(false),
                        SessionRunnerConfig {
                            maximum_segment_payload: 1024,
                            ..session_config(true)
                        },
                    ),
                    server_with_session(
                        s1,
                        u1,
                        1024,
                        settings_policy(false),
                        SessionRunnerConfig {
                            maximum_segment_payload: 1024,
                            ..session_config(true)
                        },
                    ),
                ];
                for runner in &mut runners {
                    runner
                        .acse_mut()
                        .presentation_mut()
                        .session_mut()
                        .cotp_mut()
                        .set_extended_peer_size_offers::<TcpError>(true)
                        .unwrap();
                }
                let mut sockets: [Option<StdTcpStream>; 2] = [None, None];
                let mut accepted = 0;
                let mut closed = 0;
                let mut retired_lists = 0;
                let mut fenced = false;
                let mut reply = [0; 1024];
                let mut negative_count = 0;
                loop {
                    if let Some(status) = child.0.try_wait().unwrap() {
                        assert!(status.success(), "peer {profile}: {status}");
                        if accepted == 2 && sockets.iter().all(Option::is_none) {
                            break;
                        }
                    }
                    assert!(
                        start.elapsed() < Duration::from_secs(12),
                        "peer timeout {profile}"
                    );
                    // Reusing a numeric ID requires completing all old association teardown first.
                    if accepted < 2
                        && !(profile == "reconnect" && accepted == 1 && sockets[0].is_some())
                    {
                        match listener.accept() {
                            Ok((socket, _)) => {
                                sockets[accepted] =
                                    Some(StdTcpStream::from_connected(socket).unwrap());
                                accepted += 1;
                            }
                            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
                        }
                    }
                    for index in 0..accepted {
                        let Some(socket) = sockets[index].as_mut() else {
                            continue;
                        };
                        let runner = &mut runners[index];
                        let identity = owner(profile, index);
                        let retire = match runner.poll_next(socket, context) {
                            Ok(turn) => {
                                let eof = turn.io.receive == Some(TpktReceiveStatus::EndOfStream);
                                match turn.event {
                                    Some(BorrowedMmsEvent::AssociationRequested { .. }) => runner
                                        .respond::<TcpError>(
                                            Some(&[3, 4]),
                                            None,
                                            BorrowedContextResults::from_slice(&results()),
                                            &response(AssociateResult::Accepted),
                                        )
                                        .unwrap(),
                                    Some(BorrowedMmsEvent::Data(_)) => {
                                        dispatch.context.association = identity;
                                        dispatch.context.now = clock.now_ms();
                                        let limits = dispatch.limits.services;
                                        let mut service = runtime.mms_service::<3, _, _>(
                                            model,
                                            Some(&lists),
                                            dispatch,
                                        );
                                        let mut mapping=|request:BorrowedServerRequest<'_>,error:&CallerSettingServiceError| {
                                        let mapped=super::super::negative_class(request,error);negative_count+=usize::from(mapped.is_some());mapped
                                    };
                                        let mut responder = CallerMmsErrorResponder::new(
                                            &mut service,
                                            &mut mapping,
                                            &super::super::NEGATIVE_CLASSES,
                                            limits,
                                        )
                                        .unwrap();
                                        runner
                                            .dispatch_received_pdu::<TcpError, _>(
                                                &mut reply,
                                                &mut responder.adapter(),
                                            )
                                            .unwrap();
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
                                }
                                eof
                            }
                            Err(error) => {
                                println!("CONNECTION {profile} {index} {error:?}");
                                true
                            }
                        };
                        if profile == "reconnect"
                            && index == 1
                            && !fenced
                            && runtime
                                .core()
                                .current_edit(clock.now_ms())
                                .is_some_and(|e| e.owner == identity)
                        {
                            assert!(
                                !runtime.core_mut().disconnect(owner(profile, 0)),
                                "old generation retired new private edit"
                            );
                            fenced = true;
                        }
                        if retire {
                            let retired = runtime.core_mut().disconnect(identity);
                            if index == 0 && matches!(profile, "owners" | "reconnect") {
                                assert!(retired, "EOF did not retire original private edit");
                            }
                            retired_lists += lists.clear_association(identity.id);
                            sockets[index] = None;
                            closed += 1;
                        } else if runner.prepared_response().is_some() {
                            runner.retry_prepared_response::<TcpError>().unwrap();
                        }
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                for item in [b"commands".as_slice(), b"editing", b"status"] {
                    assert!(
                        lists
                            .get(ObjectName::VmdSpecific(item), 7)
                            .unwrap()
                            .is_some()
                    );
                    assert!(
                        lists
                            .get(
                                ObjectName::DomainSpecific {
                                    domain_id: b"LD",
                                    item_id: item
                                },
                                7
                            )
                            .unwrap()
                            .is_some()
                    );
                    assert!(
                        lists
                            .get(ObjectName::AssociationSpecific(item), 7)
                            .unwrap()
                            .is_none()
                    );
                }
                assert_eq!(accepted, 2);
                assert_eq!(closed, 2);
                assert_eq!(retired_lists, 3);
                assert!(runtime.core().current_edit(clock.now_ms()).is_none());
                assert_eq!(runtime.core().state().active_group(), 2);
                assert_eq!(dispatch.handler.calls, 1);
                assert_eq!(dispatch.handler.last, 33);
                assert_eq!(negative_count, if profile == "expiry" { 3 } else { 2 });
                assert_eq!(fenced, profile == "reconnect");
            });
        },
    );
}
