//! Changed SGCB ranges and uncertain Confirm/Release retain the original operation facts.
use super::*;
use openiec61850_mms::caller_ied::settings::*;

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Correlated lifecycle failures share one unchanged association and mutation history"
)]
fn changed_ranges_and_failed_confirm_release_do_not_claim_cleanup_or_replay() {
    for mode in 0..10 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [0; 512];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let mut session = CallerSettingGroupSession::new(
            client,
            CallerSettingGroupReference::new("LD0/LLN0.SGCB").unwrap(),
            2,
            true,
            1,
            50,
        )
        .unwrap();
        for (index, edit) in [0, 0, 2].into_iter().enumerate() {
            session.advance::<Infallible>(1).unwrap();
            let reply = SettingSessionReply {
                groups: if mode == 8 && index == 0 {
                    1
                } else if mode == 0 && index == 2 {
                    3
                } else {
                    4
                },
                ..Default::default()
            };
            let result =
                setting_session_profile(&mut session, &mut right, edit, true, false, reply);
            if (mode == 8 && index == 0) || (mode == 0 && index == 2) {
                assert_eq!(
                    result,
                    Err(CallerSettingGroupSessionError::Profile(
                        SettingGroupError::Range
                    ))
                );
                assert_eq!(
                    session.recovery().status.unwrap().number_of_groups,
                    u32::try_from(reply.groups).unwrap()
                );
                assert_eq!(session.recovery().selection_possible, mode == 0);
                assert_eq!(session.recovery().pending, None);
                break;
            }
            result.unwrap();
        }
        if mode == 0 || mode == 8 {
            continue;
        }
        session
            .begin_stage::<Infallible>(1, "LD0/PTOC1.Str.setVal", None, BorrowedData::Unsigned(17))
            .unwrap();
        setting_session_response(&mut session, &mut right, 2, true, false).unwrap();
        let release = (4..=7).contains(&mode);
        let id = if release {
            session.begin_release::<Infallible>(1, 100).unwrap()
        } else {
            session.begin_confirm::<Infallible>(1).unwrap()
        };
        assert_eq!(id, 11);
        let reply = SettingSessionReply {
            negative: mode == 3 || mode == 5,
            response_id: (mode == 9).then_some(999),
            now: if mode == 7 { 100 } else { 1 },
            ..Default::default()
        };
        let result = setting_session_profile(
            &mut session,
            &mut right,
            2,
            true,
            mode == 2 || mode == 4,
            reply,
        );
        let expected = match mode {
            2 | 4 => Some(CallerSettingGroupSessionError::Denied(3)),
            3 | 5 => Some(CallerSettingGroupSessionError::Negative),
            7 => Some(CallerSettingGroupSessionError::Deadline),
            _ => None,
        };
        if let Some(error) = expected {
            assert_eq!(result, Err(error));
        } else if mode == 9 {
            assert!(matches!(
                result,
                Err(CallerSettingGroupSessionError::Client(_))
            ));
        } else {
            result.unwrap();
            session.advance::<Infallible>(1).unwrap();
            let reply = SettingSessionReply {
                groups: if mode == 1 { 3 } else { 4 },
                ..Default::default()
            };
            let result = setting_session_profile(
                &mut session,
                &mut right,
                if mode == 6 { 2 } else { 0 },
                true,
                false,
                reply,
            );
            assert_eq!(
                result,
                Err(if mode == 1 {
                    CallerSettingGroupSessionError::Profile(SettingGroupError::Range)
                } else {
                    CallerSettingGroupSessionError::Selection
                })
            );
        }
        let recovery = session.recovery();
        assert_eq!(recovery.phase, CallerSettingGroupPhase::Failed);
        assert!(recovery.selection_possible);
        assert_eq!(recovery.confirmed, mode == 1);
        assert_eq!(recovery.confirmation_possible, !release && mode != 1);
        assert_eq!(recovery.staged_possible, mode != 1);
        assert_eq!(recovery.writes_admitted, 1);
        assert_eq!(recovery.pending, if mode == 9 { Some(11) } else { None });
        let next = session.client().mms().invoke_sequence().unwrap().next_id();
        assert_eq!(
            session.begin_confirm::<Infallible>(1),
            Err(CallerSettingGroupSessionError::State)
        );
        assert_eq!(
            session.begin_release::<Infallible>(1, 100),
            Err(CallerSettingGroupSessionError::State)
        );
        assert_eq!(
            session.client().mms().invoke_sequence().unwrap().next_id(),
            next
        );
        session.abandon::<Infallible>().unwrap();
        assert_eq!(session.recovery().pending, None);
        assert_eq!(session.client().mms().pending_count(), 0);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LinkError;
impl core::fmt::Display for LinkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("injected transport failure")
    }
}
impl core::error::Error for LinkError {}
pub(super) struct LossStream {
    kind: u8,
    wire: Wire,
    calls: usize,
}
impl LossStream {
    pub(super) fn new(kind: u8, wire: Wire) -> Self {
        Self {
            kind,
            wire,
            calls: 0,
        }
    }
}
impl ByteStream for LossStream {
    type Error = LinkError;
    fn peer_metadata(&self) -> PeerMetadata {
        self.wire.peer_metadata()
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, LinkError> {
        self.calls += 1;
        match self.kind {
            0 => Ok(ReceiveStatus::WouldBlock),
            1 => Ok(ReceiveStatus::EndOfStream),
            3 => Err(LinkError),
            4 if self.wire.offset == self.wire.bytes.len() => Ok(ReceiveStatus::EndOfStream),
            _ => Ok(self.wire.receive(output).unwrap()),
        }
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, LinkError> {
        self.calls += 1;
        match self.kind {
            0 => Ok(TransmitStatus::WouldBlock),
            2 => Err(LinkError),
            _ => Ok(TransmitStatus::Data(input.len().min(1))),
        }
    }
    fn shutdown_write(&mut self) -> Result<(), LinkError> {
        panic!("No implicit shutdown")
    }
}
struct ProbeClock(u64);
impl openiec61850_platform::MonotonicClock for ProbeClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
struct ProbeCancel(bool);
impl openiec61850_platform::Cancellation for ProbeCancel {
    fn is_cancelled(&self) -> bool {
        self.0
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Each interrupted lifecycle phase checks original IDs, backend silence and unchanged mutation uncertainty"
)]
fn transport_failures_stop_sessions_without_retiring_unknown_mutations_or_replaying_io() {
    for phase in 0..6 {
        for fault in 0..10 {
            let (mut ls, mut rs, mut lu, mut ru) =
                (Storage::new(), Storage::new(), Upper::new(), Upper::new());
            let (mut left, mut right) = (
                client(&mut ls, &mut lu, true),
                server(&mut rs, &mut ru, true),
            );
            connect(&mut left, &mut right, true);
            let mut operations = [MmsOperationSlot::EMPTY; 1];
            let typed = BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut operations,
                CallerMmsInvokeSequence::new(7),
            )
            .unwrap();
            let mut item = [0; 512];
            let client =
                CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
            let mut session = CallerSettingGroupSession::new(
                client,
                CallerSettingGroupReference::new("LD0/LLN0.SGCB").unwrap(),
                2,
                true,
                1,
                50,
            )
            .unwrap();
            for edit in [0, 0, 2] {
                session.advance::<Infallible>(1).unwrap();
                setting_session_response(&mut session, &mut right, edit, true, false).unwrap();
            }
            let mut metadata = [0xa5; 256];
            match phase {
                1 => {
                    session
                        .begin_read::<Infallible>(
                            1,
                            "LD0/PTOC1.Str.setVal",
                            CallerSettingValueClass::Editing,
                            None,
                        )
                        .unwrap();
                }
                2..=4 => {
                    session
                        .begin_stage::<Infallible>(
                            1,
                            "LD0/PTOC1.Str.setVal",
                            None,
                            BorrowedData::Unsigned(17),
                        )
                        .unwrap();
                    if phase > 2 {
                        setting_session_response(&mut session, &mut right, 2, true, false).unwrap();
                        if phase == 3 {
                            session.begin_confirm::<Infallible>(1).unwrap();
                        } else {
                            session.begin_release::<Infallible>(1, 100).unwrap();
                        }
                    }
                }
                5 => {
                    session
                        .begin_value_binding::<Infallible>(
                            1,
                            "LD0/PTOC1.Str.setVal",
                            CallerSettingValueClass::Editing,
                            &mut metadata,
                            CallerSettingMetadataLimits {
                                types: TypeLimits::default(),
                                data: DataLimits::default(),
                                access: VariableAccessLimits::default(),
                                max_pdu_bytes: 256,
                            },
                        )
                        .unwrap()
                        .into_storage();
                }
                _ => {}
            }
            let before = session.recovery();
            let next = session.client().mms().invoke_sequence().unwrap().next_id();
            let wire = if fault == 8 {
                right.abort::<Infallible>(abort()).unwrap();
                drain(&mut right, 1)
            } else {
                Wire {
                    bytes: if fault == 4 {
                        vec![3, 0, 0, 20]
                    } else if fault == 5 {
                        vec![2, 0, 0, 7]
                    } else {
                        Vec::new()
                    },
                    chunk: 1,
                    ..Wire::default()
                }
            };
            let mut stream = LossStream::new(if fault == 9 { 0 } else { fault }, wire);
            if fault == 9 {
                session
                    .poll_next(
                        &mut stream,
                        OperationContext::new(2, &ProbeClock(1), &ProbeCancel(false)),
                    )
                    .unwrap();
                assert_eq!(session.recovery(), before);
                stream.calls = 0;
            }
            let clock = ProbeClock(match fault {
                6 => 100,
                9 => 2,
                _ => 1,
            });
            let cancel = ProbeCancel(fault == 7);
            let mut observed = false;
            for _ in 0..1024 {
                let result =
                    session.poll_next(&mut stream, OperationContext::new(100, &clock, &cancel));
                if fault == 0 || (phase == 0 && fault == 2) {
                    let turn = result.unwrap();
                    assert!(turn.event.is_none());
                    assert_eq!(turn.io.receive, Some(TpktReceiveStatus::WouldBlock));
                    assert_eq!(session.recovery(), before);
                    observed = true;
                    break;
                }
                match result {
                    Ok(turn) if fault == 1 => {
                        assert_eq!(turn.io.receive, Some(TpktReceiveStatus::EndOfStream));
                        observed = true;
                    }
                    Ok(turn) if matches!(turn.event, Some(BorrowedMmsEvent::Aborted(_))) => {
                        assert_eq!(fault, 8);
                        observed = true;
                    }
                    Err(error) => {
                        match fault {
                            2 | 3 => assert_eq!(
                                error,
                                CallerMmsPollError::Stream(TpktStreamError::Transport(LinkError))
                            ),
                            4 => assert!(matches!(
                                error,
                                CallerMmsPollError::Stream(
                                    TpktStreamError::TruncatedAtEndOfStream { .. }
                                )
                            )),
                            5 => assert_eq!(
                                error,
                                CallerMmsPollError::Stream(TpktStreamError::InvalidVersion(2))
                            ),
                            6 | 7 => assert!(matches!(
                                error,
                                CallerMmsPollError::Stream(TpktStreamError::Stopped(_))
                            )),
                            9 => {
                                assert_eq!(
                                    error,
                                    CallerMmsPollError::Stream(TpktStreamError::Stopped(
                                        openiec61850_platform::OperationStop::DeadlineElapsed
                                    ))
                                );
                                assert_eq!(stream.calls, 0);
                            }
                            _ => panic!("Unexpected fault {fault}: {error:?}"),
                        }
                        observed = true;
                    }
                    Ok(_) => {}
                }
                if observed {
                    break;
                }
            }
            assert!(observed, "phase {phase}, fault {fault}");
            if fault != 0 && !(phase == 0 && fault == 2) {
                let after = session.recovery();
                assert_eq!(after.phase, CallerSettingGroupPhase::Failed);
                assert_eq!(
                    after.pending,
                    if fault == 8 { None } else { before.pending }
                );
                assert_eq!(after.selection_possible, before.selection_possible);
                assert_eq!(after.staged_possible, before.staged_possible);
                assert_eq!(after.confirmation_possible, before.confirmation_possible);
                assert_eq!(after.writes_admitted, before.writes_admitted);
                assert!(!after.confirmed);
                let calls = stream.calls;
                assert!(matches!(
                    session.poll_next(&mut stream, context()),
                    Err(CallerMmsPollError::Protocol(TypedMmsClientError::Runner(
                        BorrowedMmsRunnerError::UnexpectedState
                    )))
                ));
                assert_eq!(stream.calls, calls);
                if fault == 6 || fault == 7 {
                    assert_eq!(calls, 0);
                }
                assert_eq!(
                    session.begin_confirm::<Infallible>(1),
                    Err(CallerSettingGroupSessionError::State)
                );
            }
            assert_eq!(
                session.client().mms().invoke_sequence().unwrap().next_id(),
                next
            );
            session.abandon::<Infallible>().unwrap();
            assert_eq!(session.client().mms().pending_count(), 0);
            assert_eq!(session.recovery().pending, None);
            assert_eq!(metadata, [0xa5; 256]);
            if fault == 1 || phase > 0 {
                let (client, _) = session.into_parts();
                let Err(rejected) = CallerSettingGroupSession::new(
                    client,
                    CallerSettingGroupReference::new("LD0/LLN0.SGCB").unwrap(),
                    2,
                    true,
                    1,
                    100,
                ) else {
                    panic!("Unsafe transport was reattached")
                };
                assert_eq!(rejected.reason(), &CallerSettingGroupSessionError::State);
            }
        }
    }
}

#[test]
fn invoke_exhaustion_after_staging_preserves_uncertainty_and_original_cleanup_deadline() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(u32::MAX - 3),
    )
    .unwrap();
    let mut item = [0; 512];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let mut session = CallerSettingGroupSession::new(
        client,
        CallerSettingGroupReference::new("LD0/LLN0.SGCB").unwrap(),
        2,
        true,
        1,
        50,
    )
    .unwrap();
    for edit in [0, 0, 2] {
        session.advance::<Infallible>(1).unwrap();
        setting_session_response(&mut session, &mut right, edit, true, false).unwrap();
    }
    assert_eq!(
        session
            .begin_stage::<Infallible>(1, "LD0/PTOC1.Str.setVal", None, BorrowedData::Unsigned(17))
            .unwrap(),
        u32::MAX
    );
    setting_session_response(&mut session, &mut right, 2, true, false).unwrap();
    let before = session.recovery();
    assert!(before.selection_possible && before.staged_possible);
    assert!(!before.confirmation_possible && !before.confirmed);
    let exhausted = CallerSettingGroupSessionError::Client(
        CallerIedClientError::<Infallible>::Mms(TypedMmsClientError::InvokeNamespaceExhausted),
    );
    assert_eq!(session.begin_confirm::<Infallible>(1), Err(exhausted));
    assert_eq!(session.recovery(), before);
    assert_eq!(
        session.begin_release::<Infallible>(1, 100),
        Err(CallerSettingGroupSessionError::Client(
            CallerIedClientError::<Infallible>::Mms(TypedMmsClientError::InvokeNamespaceExhausted)
        ))
    );
    assert_eq!(session.recovery(), before);
    assert_eq!(
        session.client().mms().invoke_sequence().unwrap().next_id(),
        None
    );
    assert_eq!(session.client().mms().pending_count(), 0);
    let clock = ProbeClock(50);
    let cancel = ProbeCancel(false);
    let mut stream = LossStream::new(0, Wire::default());
    assert!(matches!(
        session.poll_next(&mut stream, OperationContext::new(100, &clock, &cancel)),
        Err(CallerMmsPollError::Stream(TpktStreamError::Stopped(_)))
    ));
    assert_eq!(stream.calls, 0);
    assert_eq!(session.recovery().phase, CallerSettingGroupPhase::Failed);
    assert!(session.recovery().staged_possible);
    assert_eq!(session.recovery().writes_admitted, 1);
}
