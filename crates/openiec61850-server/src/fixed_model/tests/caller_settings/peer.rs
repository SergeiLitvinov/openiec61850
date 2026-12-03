//! Opt-in loopback comparison against the separately built pinned upstream process.
use super::*;
use openiec61850_platform::{MonotonicClock, StdTcpStream, SystemMonotonicClock};
mod aggregate;
mod loss;
mod pressure;
mod takeover;

#[test]
#[ignore = "Requires run-settings-peer-test.py and its pinned independent peer"]
#[allow(
    clippy::too_many_lines,
    reason = "One original TCP association proves metadata, private edit, Confirm/readback and explicit activation"
)]
fn pinned_upstream_caller_settings() {
    let address: std::net::SocketAddr = std::env::var("OPENIEC61850_SETTINGS_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let mode =
        std::env::var("OPENIEC61850_SETTINGS_PEER_MODE").unwrap_or_else(|_| "normal".to_owned());
    assert!(matches!(
        mode.as_str(),
        "normal"
            | "deny-select"
            | "expire-stage"
            | "expire-confirm"
            | "takeover-stage"
            | "takeover-confirm"
            | "takeover-release"
            | "lost-confirm-ack"
            | "lost-release-ack"
            | "aggregate-confirm"
            | "aggregate-release"
            | "aggregate-expire-confirm"
            | "aggregate-lost-confirm-ack"
            | "aggregate-lost-release-ack"
            | "pressure-preflight"
            | "pressure-first"
            | "pressure-middle"
    ));
    let expired = mode.starts_with("expire-");
    let clock = SystemMonotonicClock::default();
    let cancel = NeverCancel;
    let deadline = clock.now_ms().checked_add(5_000).unwrap();
    let ctx = OperationContext::new(deadline, &clock, &cancel);
    let mut stream = StdTcpStream::connect(address, ctx).unwrap();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut runner = client_with_deadline(&mut storage, &mut upper, true, deadline);
    runner
        .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    macro_rules! wait {
        ($client:expr, $event:pat) => {
            loop {
                assert!(clock.now_ms() < deadline, "Peer operation timed out");
                let turn = $client.poll_next(&mut stream, ctx).unwrap();
                assert_ne!(turn.io.receive, Some(TpktReceiveStatus::EndOfStream));
                if let Some(event) = turn.event {
                    assert!(matches!(event, $event), "Unexpected event: {event:?}");
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
    }
    wait!(runner, BorrowedMmsEvent::Associated { .. });
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        runner,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [0; 512];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let mut session = CallerSettingGroupSession::new(
        client,
        CallerSettingGroupReference::new("PeerLD0/LLN0.SGCB").unwrap(),
        1,
        true,
        4,
        deadline,
    )
    .unwrap();
    for expected in [
        CallerSettingGroupPhase::Selecting,
        CallerSettingGroupPhase::VerifyingSelection,
        CallerSettingGroupPhase::Editing,
    ] {
        session.advance::<Infallible>(clock.now_ms()).unwrap();
        wait!(session, BorrowedMmsEvent::Data(_));
        let accepted =
            session.accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default());
        if mode == "deny-select" && expected == CallerSettingGroupPhase::VerifyingSelection {
            assert!(
                matches!(accepted, Err(CallerSettingGroupSessionError::Denied(_))),
                "{accepted:?}"
            );
            let (mut client, recovery) = session.into_parts();
            assert_eq!(recovery.phase, CallerSettingGroupPhase::Failed);
            assert_eq!(recovery.pending, None);
            assert!(recovery.selection_possible);
            assert_eq!(recovery.writes_admitted, 0);
            client
                .read_setting_group::<Infallible>(
                    CallerSettingGroupReference::new("PeerLD0/LLN0.SGCB").unwrap(),
                    true,
                    deadline,
                )
                .unwrap();
            wait!(client, BorrowedMmsEvent::Data(_));
            let response = client
                .accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default())
                .unwrap();
            let BorrowedMmsResponseValue::Read(values) = response.value else {
                panic!("SGCB Read")
            };
            let observed = SettingGroupStatus::from_borrowed(values, true).unwrap();
            assert_eq!(observed.edit_group, 0);
            assert_eq!(observed.active_group, 2);
            return;
        }
        assert_eq!(accepted.unwrap(), expected);
    }
    if mode.starts_with("takeover-") {
        takeover::exercise(session, &mut stream, ctx, address, &mode);
        return;
    }
    if mode.starts_with("aggregate-") {
        aggregate::exercise(session, &mut stream, ctx, address, &mode);
        return;
    }
    if mode.starts_with("pressure-") {
        pressure::exercise(session, &mut stream, ctx, &mode);
        return;
    }
    if expired {
        assert_eq!(
            session.recovery().status.unwrap().reservation_seconds,
            Some(1)
        );
    }
    let mut sg = [0; 256];
    let mut se = [0; 256];
    let mut slots = [
        CallerSettingMetadataSlot::new(
            "PeerLD0/LLN0.Setting.setVal",
            CallerSettingValueClass::Committed,
            &mut sg,
        ),
        CallerSettingMetadataSlot::new(
            "PeerLD0/LLN0.Setting.setVal",
            CallerSettingValueClass::Editing,
            &mut se,
        ),
    ];
    {
        let mut snapshot = session
            .begin_metadata_snapshot::<Infallible>(
                clock.now_ms(),
                &mut slots,
                CallerSettingMetadataLimits {
                    types: TypeLimits::default(),
                    data: DataLimits::default(),
                    access: VariableAccessLimits::default(),
                    max_pdu_bytes: 256,
                },
                2,
                512,
                1,
            )
            .unwrap();
        for ready in [false, true] {
            wait!(snapshot, BorrowedMmsEvent::Data(_));
            assert_eq!(
                snapshot
                    .accept_metadata::<Infallible>(clock.now_ms(), MmsResponseLimits::default())
                    .unwrap(),
                ready
            );
        }
        for (index, expected) in [(0, 22), (1, 11)] {
            snapshot
                .begin_read::<Infallible>(clock.now_ms(), index, None)
                .unwrap();
            wait!(snapshot, BorrowedMmsEvent::Data(_));
            assert!(
                snapshot
                    .accept_read::<Infallible, _>(
                        clock.now_ms(),
                        MmsResponseLimits::default(),
                        |value| value == BorrowedData::Integer(expected)
                    )
                    .unwrap()
            );
        }
        if mode == "expire-stage" {
            std::thread::sleep(std::time::Duration::from_millis(1_500));
        }
        snapshot
            .begin_stage::<Infallible>(clock.now_ms(), 1, None, BorrowedData::Integer(33))
            .unwrap();
        wait!(snapshot, BorrowedMmsEvent::Data(_));
        let staged =
            snapshot.accept_stage::<Infallible>(clock.now_ms(), MmsResponseLimits::default());
        if mode == "expire-stage" {
            assert!(matches!(
                staged,
                Err(CallerSettingGroupSessionError::Denied(_))
            ));
            assert!(!snapshot.is_ready());
            assert!(snapshot.recovery().staged_possible && snapshot.recovery().selection_possible);
            assert_eq!(snapshot.recovery().pending, None);
            assert_eq!(snapshot.recovery().writes_admitted, 1);
        } else {
            staged.unwrap();
        }
    }
    if mode.starts_with("lost-") {
        loss::exercise(session, &mut stream, ctx, address, &mode);
        return;
    }
    if mode == "expire-confirm" {
        std::thread::sleep(std::time::Duration::from_millis(1_500));
    }
    if mode != "expire-stage" {
        session.begin_confirm::<Infallible>(clock.now_ms()).unwrap();
        wait!(session, BorrowedMmsEvent::Data(_));
        let confirmed =
            session.accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default());
        if mode == "expire-confirm" {
            assert!(matches!(
                confirmed,
                Err(CallerSettingGroupSessionError::Denied(_))
            ));
            assert!(session.recovery().confirmation_possible && session.recovery().staged_possible);
            assert_eq!(session.recovery().pending, None);
        } else {
            confirmed.unwrap();
            session.advance::<Infallible>(clock.now_ms()).unwrap();
            wait!(session, BorrowedMmsEvent::Data(_));
            let phase = session
                .accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default())
                .unwrap();
            println!("Pinned peer Confirm readback: {phase:?}");
            assert!(matches!(
                phase,
                CallerSettingGroupPhase::Complete | CallerSettingGroupPhase::Confirmed
            ));
            if phase == CallerSettingGroupPhase::Confirmed {
                session
                    .begin_release::<Infallible>(clock.now_ms(), deadline)
                    .unwrap();
                wait!(session, BorrowedMmsEvent::Data(_));
                session
                    .accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default())
                    .unwrap();
                session.advance::<Infallible>(clock.now_ms()).unwrap();
                wait!(session, BorrowedMmsEvent::Data(_));
                assert_eq!(
                    session
                        .accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default())
                        .unwrap(),
                    CallerSettingGroupPhase::Complete
                );
            }
        }
    }
    let (mut client, recovery) = session.into_parts();
    assert_eq!(recovery.confirmed, !expired);
    if expired {
        assert_eq!(recovery.phase, CallerSettingGroupPhase::Failed);
        assert_eq!(recovery.pending, None);
        assert!(recovery.selection_possible && recovery.staged_possible);
        assert_eq!(recovery.writes_admitted, 1);
        client
            .read_setting_group::<Infallible>(
                CallerSettingGroupReference::new("PeerLD0/LLN0.SGCB").unwrap(),
                true,
                deadline,
            )
            .unwrap();
        wait!(client, BorrowedMmsEvent::Data(_));
        let response = client
            .accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default())
            .unwrap();
        let BorrowedMmsResponseValue::Read(values) = response.value else {
            panic!("SGCB Read")
        };
        assert_eq!(
            SettingGroupStatus::from_borrowed(values, true)
                .unwrap()
                .edit_group,
            0
        );
    } else {
        assert!(!recovery.selection_possible);
    }
    client
        .command_setting_group::<Infallible>(
            CallerSettingGroupReference::new("PeerLD0/LLN0.SGCB").unwrap(),
            SettingGroupCommand::Activate(1),
            deadline,
        )
        .unwrap();
    wait!(client, BorrowedMmsEvent::Data(_));
    let response = client
        .accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default())
        .unwrap();
    let BorrowedMmsResponseValue::Write(results) = response.value else {
        panic!("Activate Write")
    };
    assert_eq!(results.iter().len(), 1);
    assert_eq!(results.iter().next(), Some(WriteResult::Success));
    client
        .read_selected::<Infallible>(
            "PeerLD0/LLN0.Setting.setVal",
            openiec61850_mms::data_reference::FunctionalConstraint::SETTING_GROUP,
            None,
            deadline,
        )
        .unwrap();
    wait!(client, BorrowedMmsEvent::Data(_));
    let response = client
        .accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default())
        .unwrap();
    let BorrowedMmsResponseValue::Read(values) = response.value else {
        panic!("Read")
    };
    assert_eq!(
        values.iter().next(),
        Some(
            openiec61850_mms::variable_access::BorrowedAccessResult::Success(
                BorrowedData::Integer(if expired { 11 } else { 33 })
            )
        )
    );
}
