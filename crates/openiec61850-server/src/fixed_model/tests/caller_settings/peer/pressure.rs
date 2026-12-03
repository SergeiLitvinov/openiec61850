//! Independent metadata capacity failures preserve correlation and remote edit state.
use super::*;
use openiec61850_mms::data::BorrowedDataValues;

#[allow(
    clippy::too_many_lines,
    reason = "Preflight, late retention failure and explicit peer reconciliation share one original association"
)]
pub(super) fn exercise(
    mut session: CallerSettingGroupSession<'_, '_, '_, '_, '_>,
    stream: &mut StdTcpStream,
    ctx: OperationContext<'_>,
    mode: &str,
) {
    macro_rules! wait {
        ($client:expr) => {
            loop {
                ctx.checkpoint().unwrap();
                let turn = $client.poll_next(stream, ctx).unwrap();
                assert_ne!(turn.io.receive, Some(TpktReceiveStatus::EndOfStream));
                if let Some(event) = turn.event {
                    assert!(matches!(event, BorrowedMmsEvent::Data(_)), "{event:?}");
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
    }
    let (mut first, mut second) = ([0xa5; 256], [0xb6; 256]);
    let limits = CallerSettingMetadataLimits {
        types: TypeLimits::default(),
        data: DataLimits::default(),
        access: VariableAccessLimits::default(),
        max_pdu_bytes: 256,
    };
    let next_id = session
        .client()
        .mms()
        .invoke_sequence()
        .unwrap()
        .next_id()
        .unwrap();
    {
        let first_capacity = if mode == "pressure-first" { 1 } else { 256 };
        let second_capacity = if mode == "pressure-middle" { 1 } else { 256 };
        let mut slots = [
            CallerSettingMetadataSlot::new(
                "PeerLD0/LLN0.Vector.setVal",
                CallerSettingValueClass::Committed,
                &mut first[..first_capacity],
            ),
            CallerSettingMetadataSlot::new(
                "PeerLD0/LLN0.Profile.setVal",
                CallerSettingValueClass::Editing,
                &mut second[..second_capacity],
            ),
        ];
        if mode == "pressure-preflight" {
            for (entries, bytes, pdu) in [(1, 512, 256), (2, 511, 256), (2, 512, 0)] {
                assert!(matches!(
                    session.begin_metadata_snapshot::<Infallible>(
                        ctx.now_ms(),
                        &mut slots,
                        CallerSettingMetadataLimits {
                            max_pdu_bytes: pdu,
                            ..limits
                        },
                        entries,
                        bytes,
                        1
                    ),
                    Err(CallerSettingGroupSessionError::MetadataCapacity)
                ));
                assert_eq!(
                    session.client().mms().invoke_sequence().unwrap().next_id(),
                    Some(next_id)
                );
                assert_eq!(session.client().mms().pending_count(), 0);
                assert_eq!(session.recovery().phase, CallerSettingGroupPhase::Editing);
                assert_eq!(session.recovery().writes_admitted, 0);
            }
        } else {
            let mut snapshot = session
                .begin_metadata_snapshot::<Infallible>(ctx.now_ms(), &mut slots, limits, 2, 512, 1)
                .unwrap();
            if mode == "pressure-middle" {
                wait!(snapshot);
                assert!(
                    !snapshot
                        .accept_metadata::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
                        .unwrap()
                );
                assert!(!snapshot.is_ready());
                assert!(snapshot.root_schema(0).is_err());
            }
            wait!(snapshot);
            assert_eq!(
                snapshot.accept_metadata::<Infallible>(ctx.now_ms(), MmsResponseLimits::default()),
                Err(CallerSettingGroupSessionError::MetadataCapacity)
            );
            assert!(!snapshot.is_ready());
            assert!(snapshot.root_schema(0).is_err());
            assert!(snapshot.root_schema(1).is_err());
            assert_eq!(snapshot.recovery().pending, None);
            assert_eq!(snapshot.recovery().phase, CallerSettingGroupPhase::Failed);
            assert_eq!(snapshot.recovery().writes_admitted, 0);
            assert!(snapshot.recovery().selection_possible);
            assert!(
                !snapshot.recovery().staged_possible && !snapshot.recovery().confirmation_possible
            );
            assert!(
                snapshot
                    .begin_stage::<Infallible>(ctx.now_ms(), 1, None, BorrowedData::Integer(99))
                    .is_err()
            );
        }
    }
    if mode != "pressure-middle" {
        assert_eq!(first, [0xa5; 256]);
    }
    assert_eq!(second, [0xb6; 256]);
    let (mut client, recovery) = session.into_parts();
    assert!(recovery.selection_possible && !recovery.staged_possible);
    assert_eq!(client.mms().pending_count(), 0);
    assert_eq!(
        client.mms().invoke_sequence().unwrap().next_id(),
        Some(
            next_id
                + match mode {
                    "pressure-first" => 1,
                    "pressure-middle" => 2,
                    _ => 0,
                }
        )
    );
    // Application-selected cleanup, after recovering the original healthy association.
    client
        .command_setting_group::<Infallible>(
            CallerSettingGroupReference::new("PeerLD0/LLN0.SGCB").unwrap(),
            SettingGroupCommand::CancelEdit,
            ctx.deadline_ms(),
        )
        .unwrap();
    wait!(client);
    let response = client
        .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
        .unwrap();
    let BorrowedMmsResponseValue::Write(results) = response.value else {
        panic!("Release")
    };
    assert_eq!(results.iter().len(), 1);
    assert_eq!(results.iter().next(), Some(WriteResult::Success));
    client
        .read_setting_group::<Infallible>(
            CallerSettingGroupReference::new("PeerLD0/LLN0.SGCB").unwrap(),
            true,
            ctx.deadline_ms(),
        )
        .unwrap();
    wait!(client);
    let response = client
        .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
        .unwrap();
    let BorrowedMmsResponseValue::Read(values) = response.value else {
        panic!("SGCB")
    };
    assert_eq!(
        SettingGroupStatus::from_borrowed(values, true)
            .unwrap()
            .edit_group,
        0
    );
    client
        .command_setting_group::<Infallible>(
            CallerSettingGroupReference::new("PeerLD0/LLN0.SGCB").unwrap(),
            SettingGroupCommand::Activate(1),
            ctx.deadline_ms(),
        )
        .unwrap();
    wait!(client);
    let response = client
        .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
        .unwrap();
    let BorrowedMmsResponseValue::Write(results) = response.value else {
        panic!("Activate")
    };
    assert_eq!(results.iter().len(), 1);
    assert_eq!(results.iter().next(), Some(WriteResult::Success));
    let vector = [
        BorrowedData::Integer(11),
        BorrowedData::Integer(12),
        BorrowedData::Integer(13),
    ];
    let profile = [BorrowedData::Integer(5), BorrowedData::Boolean(false)];
    for (reference, expected) in [
        (
            "PeerLD0/LLN0.Vector.setVal",
            BorrowedData::Array(BorrowedDataValues::from_slice(&vector)),
        ),
        (
            "PeerLD0/LLN0.Profile.setVal",
            BorrowedData::Structure(BorrowedDataValues::from_slice(&profile)),
        ),
    ] {
        client
            .read_selected::<Infallible>(
                reference,
                openiec61850_mms::data_reference::FunctionalConstraint::SETTING_GROUP,
                None,
                ctx.deadline_ms(),
            )
            .unwrap();
        wait!(client);
        let response = client
            .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
            .unwrap();
        let BorrowedMmsResponseValue::Read(values) = response.value else {
            panic!("SG")
        };
        assert_eq!(values.iter().len(), 1);
        assert_eq!(
            values.iter().next(),
            Some(openiec61850_mms::variable_access::BorrowedAccessResult::Success(expected))
        );
    }
}
