//! Original fragmented wire cases for explicit command ownership, not conformance.
use super::*;
use crate::ied::{
    IedClient,
    blocking::IedError,
    control::{
        CommandTermination, ControlAction as Action, ControlChecks, ControlCommand,
        ControlContinuation, ControlOpenEvent, ControlOrigin, ControlStepContinuation,
        ControlStepEvent as Event,
    },
};
use crate::variable_access::{
    information_report::{InformationReport, InformationReportLimits, encode_information_report},
    type_description::{self, TypeComponent, TypeDescription as T, TypeLimits, VariableAttributes},
};
type Step = ControlStepContinuation<std::io::Error>;
pub(super) fn schema() -> T {
    let field = |name: &[u8], description| TypeComponent {
        name: Some(name.to_vec()),
        description,
    };
    T::Structure(vec![
        field(b"ctlVal", T::Boolean),
        field(b"operTm", T::UtcTime),
        field(
            b"origin",
            T::Structure(vec![
                field(b"orCat", T::Integer(8)),
                field(b"orIdent", T::OctetString(-64)),
            ]),
        ),
        field(b"ctlNum", T::Unsigned(8)),
        field(b"T", T::UtcTime),
        field(b"Test", T::Boolean),
        field(b"Check", T::BitString(2)),
    ])
}
pub(super) fn command() -> ControlCommand<'static> {
    ControlCommand {
        value: Data::Boolean(true),
        origin: ControlOrigin {
            category: 1,
            identifier: b"operator",
        },
        timestamp: [0; 8],
        operate_at: None,
        test: false,
        checks: ControlChecks::default(),
    }
}
fn send(server: &mut MmsConnection<Pipe>, bytes: &[u8]) {
    server
        .runner_mut()
        .queue_data::<std::io::Error>(bytes)
        .unwrap();
}
pub(super) fn metadata(server: &mut MmsConnection<Pipe>, wire: &[u8]) {
    let (id, _) = type_description::decode_request(wire, TypeLimits::default()).unwrap();
    let mut response = Vec::new();
    type_description::encode_response(
        id,
        &VariableAttributes {
            deletable: false,
            description: schema(),
        },
        TypeLimits::default(),
        &mut response,
    )
    .unwrap();
    send(server, &response);
}
pub(super) fn opened(
    model: i64,
) -> (
    IedClient<Pipe>,
    MmsConnection<Pipe>,
    Rc<Stats>,
    ControlContinuation,
) {
    let (mms, mut server, counters) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut lookup = client.begin_control_open("LD/XCBR1.Pos", 70).unwrap();
    for _ in 0..10000 {
        if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
            if let Ok((id, _)) = decode_read_request(&wire) {
                send(
                    &mut server,
                    &read_response(id, vec![AccessResult::Success(Data::Integer(model))]),
                );
            } else {
                metadata(&mut server, &wire);
            }
        }
        match lookup.poll(&mut client, context(), 1).unwrap() {
            ControlOpenEvent::Complete(session) => return (client, server, counters, session),
            ControlOpenEvent::Progress | ControlOpenEvent::WouldBlock => {}
            ControlOpenEvent::InformationReport(_) => panic!("report during open"),
        }
    }
    panic!("open deadline");
}
fn take(
    step: &mut Step,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Vec<u8> {
    for _ in 0..10000 {
        assert!(matches!(
            step.poll(client, context(), 1).unwrap(),
            Event::Progress | Event::WouldBlock
        ));
        if let MmsPumpStatus::Event(MmsEvent::Data(wire)) = server.pump(context(), 1).unwrap() {
            return wire;
        }
    }
    panic!("request missing");
}
fn finish(
    step: &mut Step,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Result<(ControlContinuation, Option<CommandTermination>), IedError<std::io::Error>> {
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        match step.poll(client, context(), 1)? {
            Event::Complete {
                session,
                termination,
            } => return Ok((session, termination)),
            Event::Progress | Event::WouldBlock => {}
            Event::InformationReport(_) => panic!("unexpected unrelated report"),
        }
    }
    panic!("completion missing");
}
pub(super) fn ack(server: &mut MmsConnection<Pipe>, id: u32, result: WriteResult) {
    let mut bytes = Vec::new();
    crate::variable_access::encode_write_response(id, &[result], &mut bytes);
    send(server, &bytes);
}
fn write(
    step: &mut Step,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    field: &[u8],
    number: u64,
) -> u32 {
    let wire = take(step, client, server);
    metadata(server, &wire);
    let wire = take(step, client, server);
    let (id, request) = decode_write_request(&wire).unwrap();
    assert_eq!(
        request.variables,
        VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: field
        }])
    );
    let [Data::Structure(fields)] = request.values.as_slice() else {
        panic!("payload");
    };
    assert_eq!(fields[0], Data::Boolean(true));
    assert_eq!(
        fields[2],
        Data::Structure(vec![Data::Integer(1), Data::OctetString(b"operator")])
    );
    assert_eq!(fields[3], Data::Unsigned(number));
    id
}
pub(super) fn report(server: &mut MmsConnection<Pipe>, failure: bool) {
    report_with_activation(server, failure, &[0; 8]);
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "Preserve the call signature"
)]
fn report_with_activation(server: &mut MmsConnection<Pipe>, failure: bool, activation: &[u8; 8]) {
    let values = if failure {
        Data::Structure(vec![
            Data::VisibleString(b"LD/XCBR1$CO$Pos$Oper"),
            Data::Integer(1),
            Data::Structure(vec![Data::Integer(1), Data::OctetString(b"operator")]),
            Data::Unsigned(0),
            Data::Integer(23),
        ])
    } else {
        Data::Structure(vec![
            Data::Boolean(true),
            Data::UtcTime(activation),
            Data::Structure(vec![Data::Integer(1), Data::OctetString(b"operator")]),
            Data::Unsigned(0),
            Data::UtcTime(&[0; 8]),
            Data::Boolean(false),
            Data::BitString(crate::BitString {
                unused_bits: 6,
                bytes: &[0],
            }),
        ])
    };
    let name = if failure {
        ObjectName::VmdSpecific(b"LastApplError")
    } else {
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"XCBR1$CO$Pos$Oper",
        }
    };
    let mut bytes = Vec::new();
    encode_information_report(
        &InformationReport {
            variables: VariableAccess::ListOfVariables(vec![name]),
            results: vec![AccessResult::Success(values)],
        },
        InformationReportLimits::default(),
        &mut bytes,
    )
    .unwrap();
    send(server, &bytes);
}

#[test]
fn all_models_select_operate_ack_and_early_termination_preserve_command_ownership() {
    for model in 1..=4 {
        let (mut client, mut server, counters, mut session) = opened(model);
        let command = command();
        if model == 2 || model == 4 {
            let calls = counters.writes.get();
            let mut step = session
                .begin_step(&mut client, Action::Select, Some(&command), 70)
                .unwrap();
            assert!(!session.active());
            assert_eq!(counters.writes.get(), calls);
            assert!(
                session
                    .begin_step(&mut client, Action::Select, Some(&command), 70)
                    .is_err()
            );
            if model == 2 {
                let wire = take(&mut step, &mut client, &mut server);
                let (id, _) = decode_read_request(&wire).unwrap();
                send(
                    &mut server,
                    &read_response(
                        id,
                        vec![AccessResult::Success(Data::VisibleString(b"selected"))],
                    ),
                );
            } else {
                let id = write(&mut step, &mut client, &mut server, b"XCBR1$CO$Pos$SBOw", 0);
                ack(&mut server, id, WriteResult::Success);
            }
            session = finish(&mut step, &mut client, &mut server).unwrap().0;
            assert!(session.pending());
        }
        let mut input = command.clone();
        let mut step = session
            .begin_step(&mut client, Action::Operate, Some(&input), 70)
            .unwrap();
        input.value = Data::Boolean(false); // queued operation owns the original value
        let id = write(&mut step, &mut client, &mut server, b"XCBR1$CO$Pos$Oper", 0);
        if model >= 3 {
            report(&mut server, false);
            for _ in 0..10000 {
                server.pump(context(), 1).unwrap();
                assert!(matches!(
                    step.poll(&mut client, context(), 1).unwrap(),
                    Event::Progress | Event::WouldBlock
                ));
                if step.termination().is_some() {
                    break;
                }
            }
            assert_eq!(step.termination(), Some(CommandTermination::Success));
        }
        ack(&mut server, id, WriteResult::Success);
        session = finish(&mut step, &mut client, &mut server).unwrap().0;
        assert_eq!(session.pending(), model >= 3);
        if model >= 3 {
            let calls = counters.writes.get();
            let mut wait = session
                .begin_step(&mut client, Action::WaitTermination, None, 70)
                .unwrap();
            assert_eq!(wait.initial_invoke_id(), 0);
            let (next, termination) = finish(&mut wait, &mut client, &mut server).unwrap();
            assert_eq!(termination, Some(CommandTermination::Success));
            assert_eq!(counters.writes.get(), calls);
            session = next;
        }
        assert!(!session.pending());
        assert!(session.active());
        assert_eq!(counters.drops.get(), 0);
        let writes = counters.writes.get();
        session.finish(&mut client).unwrap();
        assert!(!session.active());
        assert!(!client.has_suspended_control());
        assert!(session.finish(&mut client).is_err());
        assert_eq!(counters.writes.get(), writes);
    }
}

#[test]
fn scheduled_cancel_preserves_matching_parameters_and_advances_number_once() {
    let (mut client, mut server, counters, mut session) = opened(1);
    let mut command = command();
    command.operate_at = Some([1; 8]);
    let mut step = session
        .begin_step(&mut client, Action::Operate, Some(&command), 70)
        .unwrap();
    let id = write(&mut step, &mut client, &mut server, b"XCBR1$CO$Pos$Oper", 0);
    ack(&mut server, id, WriteResult::Success);
    session = finish(&mut step, &mut client, &mut server).unwrap().0;
    assert!(session.pending());
    let mut wrong = command.clone();
    wrong.value = Data::Boolean(false);
    let calls = counters.writes.get();
    assert!(
        session
            .begin_step(&mut client, Action::Cancel, Some(&wrong), 70)
            .is_err()
    );
    assert!(session.active());
    assert_eq!(counters.writes.get(), calls);
    let mut step = session
        .begin_step(&mut client, Action::Cancel, Some(&command), 70)
        .unwrap();
    let id = write(
        &mut step,
        &mut client,
        &mut server,
        b"XCBR1$CO$Pos$Cancel",
        0,
    );
    ack(&mut server, id, WriteResult::Success);
    session = finish(&mut step, &mut client, &mut server).unwrap().0;
    assert!(!session.pending());
    // Zero activation time with a nonzero quality octet is still immediate.
    command.operate_at = Some([0, 0, 0, 0, 0, 0, 0, 0x80]);
    let mut step = session
        .begin_step(&mut client, Action::Operate, Some(&command), 70)
        .unwrap();
    let id = write(&mut step, &mut client, &mut server, b"XCBR1$CO$Pos$Oper", 1);
    ack(&mut server, id, WriteResult::Success);
    assert!(
        !finish(&mut step, &mut client, &mut server)
            .unwrap()
            .0
            .pending()
    );
    assert_eq!(counters.drops.get(), 0);
}

#[test]
fn early_negative_diagnostic_survives_write_refusal_without_replay() {
    let (mut client, mut server, counters, mut session) = opened(3);
    let mut step = session
        .begin_step(&mut client, Action::Operate, Some(&command()), 70)
        .unwrap();
    let id = write(&mut step, &mut client, &mut server, b"XCBR1$CO$Pos$Oper", 0);
    report(&mut server, true);
    ack(&mut server, id, WriteResult::Failure(3));
    assert!(matches!(
        finish(&mut step, &mut client, &mut server),
        Err(IedError::Access(3))
    ));
    assert_eq!(
        step.termination(),
        Some(CommandTermination::Failure {
            error: 1,
            additional_cause: 23
        })
    );
    assert_eq!(counters.drops.get(), 1);
    step.abandon(&mut client).unwrap();
    assert_eq!(counters.drops.get(), 1);
}

#[test]
fn conflicting_early_termination_disconnects_and_preserves_first_diagnostic() {
    let (mut client, mut server, counters, mut session) = opened(3);
    let mut step = session
        .begin_step(&mut client, Action::Operate, Some(&command()), 70)
        .unwrap();
    let _ = write(&mut step, &mut client, &mut server, b"XCBR1$CO$Pos$Oper", 0);
    report(&mut server, true);
    report(&mut server, true); // identical duplicate cannot change the outcome
    report(&mut server, false);
    assert!(matches!(
        finish(&mut step, &mut client, &mut server),
        Err(IedError::Invalid("conflicting control termination"))
    ));
    assert_eq!(
        step.termination(),
        Some(CommandTermination::Failure {
            error: 1,
            additional_cause: 23
        })
    );
    assert_eq!(counters.drops.get(), 1);
}

#[test]
fn conflicting_diagnostics_in_one_report_abort_the_step() {
    let (mut client, mut server, counters, mut session) = opened(3);
    let mut step = session
        .begin_step(&mut client, Action::Operate, Some(&command()), 70)
        .unwrap();
    let _ = write(&mut step, &mut client, &mut server, b"XCBR1$CO$Pos$Oper", 0);
    let diagnostic = |cause| {
        AccessResult::Success(Data::Structure(vec![
            Data::VisibleString(b"LD/XCBR1$CO$Pos$Oper"),
            Data::Integer(1),
            Data::Structure(vec![Data::Integer(1), Data::OctetString(b"operator")]),
            Data::Unsigned(0),
            Data::Integer(cause),
        ]))
    };
    let mut bytes = Vec::new();
    encode_information_report(
        &InformationReport {
            variables: VariableAccess::ListOfVariables(vec![
                ObjectName::VmdSpecific(
                    b"LastApplError"
                );
                2
            ]),
            results: vec![diagnostic(23), diagnostic(24)],
        },
        InformationReportLimits::default(),
        &mut bytes,
    )
    .unwrap();
    send(&mut server, &bytes);
    assert!(matches!(
        finish(&mut step, &mut client, &mut server),
        Err(IedError::Invalid("conflicting control termination"))
    ));
    assert_eq!(step.termination(), None);
    assert_eq!(counters.drops.get(), 1);
}

#[test]
fn command_step_identity_and_deadline_remain_original_through_metadata() {
    let (mut client, mut server, counters, mut session) = opened(1);
    let (other, _, other_counters) = pair();
    let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
    assert!(
        session
            .begin_step(&mut other, Action::Operate, Some(&command()), 70)
            .is_err()
    );
    assert!(session.active());
    let mut step = session
        .begin_step(&mut client, Action::Operate, Some(&command()), 70)
        .unwrap();
    assert!(step.poll(&mut other, context(), 1).is_err());
    assert!(step.abandon(&mut other).is_err());
    assert_eq!(other_counters.drops.get(), 0);
    let _ = write(&mut step, &mut client, &mut server, b"XCBR1$CO$Pos$Oper", 0);
    assert_eq!(step.initial_invoke_id(), 3);
    assert!(step.poll(&mut client, context(), 71).is_err());
    assert_eq!(counters.drops.get(), 1);
}

#[test]
fn termination_wait_forwards_unrelated_reports_then_consumes_matching_negative_once() {
    let (mut client, mut server, counters, mut session) = opened(3);
    let mut step = session
        .begin_step(&mut client, Action::Operate, Some(&command()), 70)
        .unwrap();
    let id = write(&mut step, &mut client, &mut server, b"XCBR1$CO$Pos$Oper", 0);
    ack(&mut server, id, WriteResult::Success);
    session = finish(&mut step, &mut client, &mut server).unwrap().0;
    let mut wait = session
        .begin_step(&mut client, Action::WaitTermination, None, 70)
        .unwrap();
    report_with_activation(&mut server, false, &[0, 0, 0, 2, 0, 0, 0, 0]);
    let mut forwarded = false;
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        match wait.poll(&mut client, context(), 1).unwrap() {
            Event::InformationReport(value) => {
                assert_eq!(
                    value.as_borrowed().variables,
                    VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                        domain_id: b"LD",
                        item_id: b"XCBR1$CO$Pos$Oper",
                    }])
                );
                forwarded = true;
                break;
            }
            Event::Progress | Event::WouldBlock => {}
            Event::Complete { .. } => panic!("scheduled echo completed command"),
        }
    }
    assert!(forwarded);
    report(&mut server, true);
    let (mut session, termination) = finish(&mut wait, &mut client, &mut server).unwrap();
    assert_eq!(
        termination,
        Some(CommandTermination::Failure {
            error: 1,
            additional_cause: 23
        })
    );
    assert!(!session.pending());
    assert!(wait.poll(&mut client, context(), 1).is_err());
    assert!(
        session
            .begin_step(&mut client, Action::WaitTermination, None, 70)
            .is_err()
    );
    assert_eq!(counters.drops.get(), 0);
}
