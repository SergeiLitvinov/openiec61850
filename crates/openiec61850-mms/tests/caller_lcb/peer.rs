//! Separate upstream executable; the caller client keeps its original TCP/MMS owner.
use super::*;
use openiec61850_mms::journal::{
    BorrowedJournalFilters, BorrowedJournalQuery, JournalLimits, JournalStart, JournalStop,
    JournalVariableEncoding,
};
use openiec61850_platform::{MonotonicClock, StdTcpStream, SystemMonotonicClock};
struct ExpiredClock(u64);
impl MonotonicClock for ExpiredClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
fn abandon_before_ack(
    mut session: CallerLcbSession<'_, '_, '_, '_, '_>,
    stream: &mut StdTcpStream,
    guard: &Guard,
    mode: &str,
    context: OperationContext<'_>,
) {
    let id = session.next::<Infallible>(context.now_ms()).unwrap();
    let reason = match mode {
        "typed-source" => {
            guard.0.set(false);
            assert!(session.poll_next(stream, context).is_err());
            CallerLcbError::Source
        }
        "typed-deadline" => {
            let expired = ExpiredClock(context.deadline_ms());
            assert!(
                session
                    .poll_next(
                        stream,
                        OperationContext::new(context.deadline_ms(), &expired, &NeverCancel)
                    )
                    .is_err()
            );
            CallerLcbError::Deadline
        }
        "typed-loss" => {
            loop {
                assert!(context.checkpoint().is_ok());
                if let Ok(turn) = session.poll_next(stream, context) {
                    assert!(
                        !matches!(turn.event, Some(BorrowedMmsEvent::Data(_))),
                        "lost-ACK gate forwarded a complete ACK"
                    );
                }
                if session.progress().failure.is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            CallerLcbError::Transport
        }
        "typed-cancel-after-send" => {
            loop {
                if matches!(
                    session.poll_next(stream, context).unwrap().event,
                    Some(BorrowedMmsEvent::Data(_))
                ) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            CallerLcbError::Cancelled
        }
        "typed-cancel" => CallerLcbError::Cancelled,
        _ => panic!("unknown stop profile"),
    };
    assert_eq!(session.progress().pending, Some(id));
    session.cancel::<Infallible>().unwrap();
    let (caller, p) = session.into_recovery();
    assert_eq!(
        (
            p.failure,
            p.pending,
            p.admitted,
            p.acknowledged,
            p.succeeded,
            p.uncertain
        ),
        (Some(reason), None, 15, 0, 0, 15)
    );
    assert_eq!(p.deadline_ms, context.deadline_ms());
    assert_eq!(
        p.wire_started,
        if matches!(mode, "typed-loss" | "typed-cancel-after-send") {
            15
        } else {
            0
        }
    );
    assert_eq!(caller.mms().pending_count(), 0);
}
fn turn(
    session: &mut CallerLcbSession<'_, '_, '_, '_, '_>,
    stream: &mut StdTcpStream,
    context: OperationContext<'_>,
) -> CallerLcbProgress {
    let id = session.next::<Infallible>(context.now_ms()).unwrap();
    loop {
        assert!(context.checkpoint().is_ok());
        match session.poll_next(stream, context).unwrap().event {
            Some(BorrowedMmsEvent::Data(_)) => break,
            None => std::thread::sleep(std::time::Duration::from_millis(1)),
            other => panic!("unexpected peer turn {other:?}"),
        }
    }
    let accepted = session
        .accept::<Infallible>(context.now_ms(), MmsResponseLimits::default())
        .unwrap();
    assert_eq!(accepted.response.invoke_id, id);
    if let Some(observed) = accepted.observations() {
        for attribute in [CallerLcbAttribute::OldEntry, CallerLcbAttribute::NewEntry] {
            assert!(
                matches!(observed.field(attribute),CallerLcbField::Value(v) if matches!(v.data(),BorrowedData::OctetString(b) if b.len()==8))
            );
        }
    }
    accepted.progress
}
#[test]
#[ignore = "Requires run-lcb-peer-test.py and its separately built pinned peer"]
#[allow(
    clippy::too_many_lines,
    reason = "One original-association independent typed lifecycle, stop and journal workflow"
)]
fn pinned_upstream_typed_lcb() {
    let address: std::net::SocketAddr = std::env::var("OPENIEC61850_LCB_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let mode = std::env::var("OPENIEC61850_LCB_MODE").unwrap();
    assert!(
        [
            "typed-normal",
            "typed-enabled",
            "typed-deny-core",
            "typed-deny-optional",
            "typed-deny-period",
            "typed-empty",
            "typed-source",
            "typed-cancel",
            "typed-deadline",
            "typed-loss",
            "typed-cancel-after-send"
        ]
        .contains(&mode.as_str())
    );
    let clock = SystemMonotonicClock::default();
    let context = OperationContext::new(clock.now_ms() + 15_000, &clock, &NeverCancel);
    let mut stream = StdTcpStream::connect(address, context).unwrap();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut raw = client_with_deadline(&mut storage, &mut upper, true, context.deadline_ms());
    raw.begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    loop {
        assert!(context.checkpoint().is_ok());
        if matches!(
            raw.poll_next(&mut stream, context).unwrap().event,
            Some(BorrowedMmsEvent::Associated { .. })
        ) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        raw,
        &mut operations,
        CallerMmsInvokeSequence::new(10),
    )
    .unwrap();
    let mut item = [0; 64];
    let caller = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let guard = Guard(Cell::new(true));
    let intended = CallerLcbConfig {
        data_set: "PeerLD0/LLN0$alternate",
        log_reference: "PeerLD0/LLN0$secondlog",
        triggers: TriggerOptions::from_wire(0x40).unwrap(),
        period: 250,
    };
    let mut session = match CallerLcbSession::new(
        caller,
        CallerLcbReference::new("PeerLD0", "LLN0", "first").unwrap(),
        CallerLcbProfile {
            metadata: true,
            ..profile()
        },
        intended,
        CallerSettingEngineeringBinding::new(&guard, EVIDENCE),
        context.deadline_ms(),
    ) {
        Ok(s) => s,
        Err(e) => panic!("{:?}", e.reason),
    };
    let p = turn(&mut session, &mut stream, context);
    if mode == "typed-deny-core" {
        assert_eq!(p.phase, CallerLcbPhase::Failed);
        assert_eq!(
            p.failure,
            Some(CallerLcbError::Access {
                attribute: CallerLcbAttribute::DataSet,
                code: 3
            })
        );
        assert_eq!((p.pending, p.admitted), (None, 0));
        let _ = session.into_recovery();
    } else {
        assert_eq!(
            (p.phase, p.enabled, p.configuration_verified),
            (CallerLcbPhase::Ready, Some(mode == "typed-enabled"), false)
        );
        assert_eq!(
            p.metadata_access,
            if mode == "typed-deny-optional" { 4 } else { 0 }
        );
        if mode == "typed-enabled" {
            assert_eq!(
                session.command(CallerLcbCommand::Configure, context.now_ms()),
                Err(CallerLcbError::Enabled)
            );
            session
                .command(CallerLcbCommand::Disable, context.now_ms())
                .unwrap();
            turn(&mut session, &mut stream, context);
            turn(&mut session, &mut stream, context);
        }
        session
            .command(CallerLcbCommand::Configure, context.now_ms())
            .unwrap();
        if matches!(
            mode.as_str(),
            "typed-source"
                | "typed-cancel"
                | "typed-deadline"
                | "typed-loss"
                | "typed-cancel-after-send"
        ) {
            abandon_before_ack(session, &mut stream, &guard, &mode, context);
        } else {
            let p = turn(&mut session, &mut stream, context);
            if mode == "typed-deny-period" {
                assert_eq!(
                    p.failure,
                    Some(CallerLcbError::Access {
                        attribute: CallerLcbAttribute::Period,
                        code: 3
                    })
                );
                assert_eq!(
                    (p.pending, p.acknowledged, p.succeeded, p.uncertain),
                    (None, 15, 7, 0)
                );
                let _ = session.into_recovery();
            } else {
                assert_eq!(
                    (p.phase, p.acknowledged & 15, p.succeeded & 15, p.uncertain),
                    (CallerLcbPhase::VerifyConfiguration, 15, 15, 0)
                );
                assert!(turn(&mut session, &mut stream, context).configuration_verified);
                for command in [CallerLcbCommand::Enable, CallerLcbCommand::Disable] {
                    session.command(command, context.now_ms()).unwrap();
                    turn(&mut session, &mut stream, context);
                    let p = turn(&mut session, &mut stream, context);
                    assert_eq!(p.enabled, Some(command == CallerLcbCommand::Enable));
                    assert_eq!(p.uncertain, 0);
                }
                session
                    .command(CallerLcbCommand::Finish, context.now_ms())
                    .unwrap();
                let (mut caller, p) = session.into_recovery();
                assert_eq!(p.phase, CallerLcbPhase::Complete);
                // QueryLog is explicit and separate, on this same original association after Finish.
                guard.0.set(false);
                let journal = JournalLimits {
                    encoding: JournalVariableEncoding::ContextTagged,
                    ..Default::default()
                };
                let start = [0; 6];
                let stop = [0, 0, 7, 208, 0, 0];
                let id = caller
                    .mms_mut()
                    .queue_next::<Infallible>(
                        context.deadline_ms(),
                        BorrowedMmsRequest::ReadJournal {
                            query: BorrowedJournalQuery {
                                name: ObjectName::DomainSpecific {
                                    domain_id: b"PeerLD0",
                                    item_id: b"LLN0$secondlog",
                                },
                                start: Some(JournalStart::Time(&start)),
                                stop: Some(JournalStop::Time(&stop)),
                                variables: BorrowedJournalFilters::from_slice(&[]),
                                after: None,
                            },
                            limits: journal,
                        },
                        VariableAccessLimits::default(),
                    )
                    .unwrap();
                loop {
                    if matches!(
                        caller.poll_next(&mut stream, context).unwrap().event,
                        Some(BorrowedMmsEvent::Data(_))
                    ) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                let response = caller
                    .accept_response::<Infallible>(
                        context.now_ms(),
                        MmsResponseLimits {
                            journal,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                assert_eq!(response.invoke_id, id);
                let BorrowedMmsResponseValue::ReadJournal(page) = response.value else {
                    panic!("journal response")
                };
                assert!(!page.more_follows);
                assert_eq!(page.entries.len(), usize::from(mode != "typed-empty"));
                if let Some(entry) = page.entries.iter().next() {
                    assert_eq!(
                        (entry.cursor.time.len(), entry.cursor.entry_id.len()),
                        (6, 8)
                    );
                    assert_eq!(entry.variables.len(), 2);
                    let variable = entry.variables.iter().next().unwrap();
                    assert_eq!(variable.tag, b"Ind");
                    assert!(matches!(variable.value, BorrowedData::Boolean(true)));
                    let reason = entry.variables.iter().nth(1).unwrap();
                    assert_eq!(reason.tag, b"ReasonCode");
                    assert!(
                        matches!(reason.value,BorrowedData::BitString(b) if b.unused_bits==1 && b.bytes==[0x80])
                    );
                }
                caller.mms_mut().queue_conclude::<Infallible>().unwrap();
                loop {
                    if matches!(
                        caller.poll_next(&mut stream, context).unwrap().event,
                        Some(BorrowedMmsEvent::Concluded)
                    ) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                caller
                    .mms_mut()
                    .begin_release::<Infallible>(BorrowedReleaseRequest {
                        reason: Some(ReleaseRequestReason::Normal),
                        user_information: BorrowedExternals::from_slice(&[]),
                    })
                    .unwrap();
                while caller.mms().phase() != MmsPhase::Closed {
                    caller.poll_next(&mut stream, context).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        }
    }
    println!("RUST TYPED LCB PASS mode={mode} original=1 continuity=unknown");
}
