//! Same group readback is insufficient to establish edit ownership after expiry.
use super::*;

#[allow(
    clippy::too_many_lines,
    reason = "Two simultaneous original associations verify owner transfer and unchanged committed/private values"
)]
pub(super) fn exercise(
    mut previous: CallerSettingGroupSession<'_, '_, '_, '_, '_>,
    previous_stream: &mut StdTcpStream,
    ctx: OperationContext<'_>,
    address: std::net::SocketAddr,
    mode: &str,
) {
    macro_rules! wait {
        ($client:expr, $stream:expr, $expected:pat) => {
            loop {
                ctx.checkpoint().unwrap();
                let turn = $client.poll_next($stream, ctx).unwrap();
                assert_ne!(turn.io.receive, Some(TpktReceiveStatus::EndOfStream));
                if let Some(event) = turn.event {
                    assert!(matches!(event, $expected), "Unexpected event: {event:?}");
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
    }
    assert_eq!(
        previous.recovery().status.unwrap().reservation_seconds,
        Some(1)
    );
    previous
        .begin_stage::<Infallible>(
            ctx.now_ms(),
            "PeerLD0/LLN0.Setting.setVal",
            None,
            BorrowedData::Integer(33),
        )
        .unwrap();
    wait!(previous, previous_stream, BorrowedMmsEvent::Data(_));
    previous
        .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1_500));

    let mut stream = StdTcpStream::connect(address, ctx).unwrap();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut runner = client_with_deadline(&mut storage, &mut upper, true, ctx.deadline_ms());
    runner
        .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    wait!(runner, &mut stream, BorrowedMmsEvent::Associated { .. });
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        runner,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [0; 512];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let mut owner = CallerSettingGroupSession::new(
        client,
        CallerSettingGroupReference::new("PeerLD0/LLN0.SGCB").unwrap(),
        1,
        true,
        1,
        ctx.deadline_ms(),
    )
    .unwrap();
    for expected in [
        CallerSettingGroupPhase::Selecting,
        CallerSettingGroupPhase::VerifyingSelection,
        CallerSettingGroupPhase::Editing,
    ] {
        owner.advance::<Infallible>(ctx.now_ms()).unwrap();
        wait!(owner, &mut stream, BorrowedMmsEvent::Data(_));
        assert_eq!(
            owner
                .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
                .unwrap(),
            expected
        );
    }
    // The expired local record and the current peer status identify the same group.
    assert_eq!(
        previous.recovery().status.unwrap().edit_group,
        owner.recovery().status.unwrap().edit_group
    );
    owner
        .begin_read::<Infallible>(
            ctx.now_ms(),
            "PeerLD0/LLN0.Setting.setVal",
            CallerSettingValueClass::Editing,
            None,
        )
        .unwrap();
    wait!(owner, &mut stream, BorrowedMmsEvent::Data(_));
    assert!(
        owner
            .accept_read::<Infallible, _>(
                ctx.now_ms(),
                MmsResponseLimits::default(),
                None,
                |value| value == BorrowedData::Integer(11)
            )
            .unwrap()
    );
    owner
        .begin_stage::<Infallible>(
            ctx.now_ms(),
            "PeerLD0/LLN0.Setting.setVal",
            None,
            BorrowedData::Integer(44),
        )
        .unwrap();
    wait!(owner, &mut stream, BorrowedMmsEvent::Data(_));
    owner
        .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
        .unwrap();

    match mode {
        "takeover-stage" => previous
            .begin_stage::<Infallible>(
                ctx.now_ms(),
                "PeerLD0/LLN0.Setting.setVal",
                None,
                BorrowedData::Integer(99),
            )
            .unwrap(),
        "takeover-confirm" => previous.begin_confirm::<Infallible>(ctx.now_ms()).unwrap(),
        "takeover-release" => previous
            .begin_release::<Infallible>(ctx.now_ms(), ctx.deadline_ms())
            .unwrap(),
        _ => unreachable!(),
    };
    wait!(previous, previous_stream, BorrowedMmsEvent::Data(_));
    let refused =
        previous.accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default());
    assert!(
        matches!(refused, Err(CallerSettingGroupSessionError::Denied(_))),
        "{refused:?}"
    );
    let (_, recovery) = previous.into_parts();
    assert_eq!(recovery.phase, CallerSettingGroupPhase::Failed);
    assert_eq!(recovery.pending, None);
    assert!(recovery.selection_possible && recovery.staged_possible);
    assert!(!recovery.confirmed);
    assert_eq!(recovery.confirmation_possible, mode == "takeover-confirm");
    assert_eq!(
        recovery.writes_admitted,
        if mode == "takeover-stage" { 2 } else { 1 }
    );

    owner.begin_confirm::<Infallible>(ctx.now_ms()).unwrap();
    wait!(owner, &mut stream, BorrowedMmsEvent::Data(_));
    owner
        .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
        .unwrap();
    owner.advance::<Infallible>(ctx.now_ms()).unwrap();
    wait!(owner, &mut stream, BorrowedMmsEvent::Data(_));
    assert_eq!(
        owner
            .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
            .unwrap(),
        CallerSettingGroupPhase::Complete
    );
    let (mut client, recovery) = owner.into_parts();
    assert!(recovery.confirmed && !recovery.selection_possible);
    client
        .command_setting_group::<Infallible>(
            CallerSettingGroupReference::new("PeerLD0/LLN0.SGCB").unwrap(),
            SettingGroupCommand::Activate(1),
            ctx.deadline_ms(),
        )
        .unwrap();
    wait!(client, &mut stream, BorrowedMmsEvent::Data(_));
    let response = client
        .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
        .unwrap();
    let BorrowedMmsResponseValue::Write(results) = response.value else {
        panic!("Activate")
    };
    assert_eq!(results.iter().len(), 1);
    assert_eq!(results.iter().next(), Some(WriteResult::Success));
    client
        .read_selected::<Infallible>(
            "PeerLD0/LLN0.Setting.setVal",
            openiec61850_mms::data_reference::FunctionalConstraint::SETTING_GROUP,
            None,
            ctx.deadline_ms(),
        )
        .unwrap();
    wait!(client, &mut stream, BorrowedMmsEvent::Data(_));
    let response = client
        .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
        .unwrap();
    let BorrowedMmsResponseValue::Read(values) = response.value else {
        panic!("SG Read")
    };
    assert_eq!(
        values.iter().next(),
        Some(
            openiec61850_mms::variable_access::BorrowedAccessResult::Success(
                BorrowedData::Integer(44)
            )
        )
    );
}
