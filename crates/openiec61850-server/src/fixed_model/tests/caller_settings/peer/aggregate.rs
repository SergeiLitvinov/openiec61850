//! Retained independent array/structure metadata and checked edits on one association.
use super::*;
use openiec61850_mms::{
    data::BorrowedDataValues,
    variable_access::{
        AlternateAccessStep, BorrowedAlternateAccess, type_description::BorrowedTypeDescription,
    },
};

#[allow(
    clippy::too_many_lines,
    reason = "Discovery, checked aggregate staging and commit/discard form one independent workflow"
)]
pub(super) fn exercise(
    mut session: CallerSettingGroupSession<'_, '_, '_, '_, '_>,
    stream: &mut StdTcpStream,
    ctx: OperationContext<'_>,
    address: std::net::SocketAddr,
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
    let (mut array_committed, mut array_editing, mut structure_committed, mut structure_editing) =
        ([0; 256], [0; 256], [0; 256], [0; 256]);
    let mut slots = [
        CallerSettingMetadataSlot::new(
            "PeerLD0/LLN0.Vector.setVal",
            CallerSettingValueClass::Committed,
            &mut array_committed,
        ),
        CallerSettingMetadataSlot::new(
            "PeerLD0/LLN0.Vector.setVal",
            CallerSettingValueClass::Editing,
            &mut array_editing,
        ),
        CallerSettingMetadataSlot::new(
            "PeerLD0/LLN0.Profile.setVal",
            CallerSettingValueClass::Committed,
            &mut structure_committed,
        ),
        CallerSettingMetadataSlot::new(
            "PeerLD0/LLN0.Profile.setVal",
            CallerSettingValueClass::Editing,
            &mut structure_editing,
        ),
    ];
    let array_initial = [
        BorrowedData::Integer(11),
        BorrowedData::Integer(12),
        BorrowedData::Integer(13),
    ];
    let array_active = [
        BorrowedData::Integer(21),
        BorrowedData::Integer(22),
        BorrowedData::Integer(23),
    ];
    let profile_initial = [BorrowedData::Integer(5), BorrowedData::Boolean(false)];
    let profile_active = [BorrowedData::Integer(9), BorrowedData::Boolean(true)];
    let array_staged = [
        BorrowedData::Integer(31),
        BorrowedData::Integer(32),
        BorrowedData::Integer(33),
    ];
    let array_final = [
        BorrowedData::Integer(31),
        BorrowedData::Integer(77),
        BorrowedData::Integer(33),
    ];
    let profile_staged = [BorrowedData::Integer(8), BorrowedData::Boolean(true)];
    let profile_final = [BorrowedData::Integer(8), BorrowedData::Boolean(false)];
    let commit = mode == "aggregate-confirm";
    {
        let mut snapshot = session
            .begin_metadata_snapshot::<Infallible>(
                ctx.now_ms(),
                &mut slots,
                CallerSettingMetadataLimits {
                    types: TypeLimits::default(),
                    data: DataLimits::default(),
                    access: VariableAccessLimits::default(),
                    max_pdu_bytes: 256,
                },
                4,
                1024,
                1,
            )
            .unwrap();
        for index in 0..4 {
            wait!(snapshot);
            assert_eq!(
                snapshot
                    .accept_metadata::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
                    .unwrap(),
                index == 3
            );
        }
        for index in [0, 1] {
            let BorrowedTypeDescription::Array { count, element } =
                snapshot.root_schema(index).unwrap().node()
            else {
                panic!("Array schema")
            };
            assert_eq!(count, 3);
            assert_eq!(element.node(), BorrowedTypeDescription::Integer(32));
        }
        for index in [2, 3] {
            let BorrowedTypeDescription::Structure(components) =
                snapshot.root_schema(index).unwrap().node()
            else {
                panic!("Structure schema")
            };
            assert_eq!(components.len(), 2);
            let mut iter = components.iter();
            let gain = iter.next().unwrap();
            let enabled = iter.next().unwrap();
            assert_eq!(gain.name, Some(b"gain".as_slice()));
            assert_eq!(
                gain.description.node(),
                BorrowedTypeDescription::Integer(32)
            );
            assert_eq!(enabled.name, Some(b"enabled".as_slice()));
            assert_eq!(enabled.description.node(), BorrowedTypeDescription::Boolean);
        }
        let expected = [
            BorrowedData::Array(BorrowedDataValues::from_slice(&array_active)),
            BorrowedData::Array(BorrowedDataValues::from_slice(&array_initial)),
            BorrowedData::Structure(BorrowedDataValues::from_slice(&profile_active)),
            BorrowedData::Structure(BorrowedDataValues::from_slice(&profile_initial)),
        ];
        for (index, value) in expected.into_iter().enumerate() {
            snapshot
                .begin_read::<Infallible>(ctx.now_ms(), index, None)
                .unwrap();
            wait!(snapshot);
            assert!(
                snapshot
                    .accept_read::<Infallible, _>(
                        ctx.now_ms(),
                        MmsResponseLimits::default(),
                        |observed| observed == value
                    )
                    .unwrap()
            );
        }
        let malformed = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
        for (index, value) in [
            (
                1,
                BorrowedData::Array(BorrowedDataValues::from_slice(&malformed)),
            ),
            (
                3,
                BorrowedData::Structure(BorrowedDataValues::from_slice(&malformed)),
            ),
        ] {
            assert!(matches!(
                snapshot.begin_stage::<Infallible>(ctx.now_ms(), index, None, value),
                Err(CallerSettingGroupSessionError::Value)
            ));
        }
        assert!(matches!(
            snapshot.begin_stage::<Infallible>(ctx.now_ms(), 0, None, expected[0]),
            Err(CallerSettingGroupSessionError::State)
        ));
        assert_eq!(snapshot.recovery().writes_admitted, 0);
        assert_eq!(snapshot.recovery().pending, None);
        for (index, value) in [
            (
                1,
                BorrowedData::Array(BorrowedDataValues::from_slice(&array_staged)),
            ),
            (
                3,
                BorrowedData::Structure(BorrowedDataValues::from_slice(&profile_staged)),
            ),
        ] {
            snapshot
                .begin_stage::<Infallible>(ctx.now_ms(), index, None, value)
                .unwrap();
            wait!(snapshot);
            assert_eq!(
                snapshot
                    .accept_stage::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
                    .unwrap(),
                CallerSettingGroupPhase::Editing
            );
        }
        let selection = Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(1),
        ));
        snapshot
            .begin_stage::<Infallible>(ctx.now_ms(), 1, selection, BorrowedData::Integer(77))
            .unwrap();
        wait!(snapshot);
        snapshot
            .accept_stage::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
            .unwrap();
        snapshot
            .begin_read::<Infallible>(ctx.now_ms(), 1, selection)
            .unwrap();
        wait!(snapshot);
        assert!(
            snapshot
                .accept_read::<Infallible, _>(ctx.now_ms(), MmsResponseLimits::default(), |value| {
                    value == BorrowedData::Integer(77)
                })
                .unwrap()
        );
        let selection = Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Component(b"enabled"),
        ));
        snapshot
            .begin_stage::<Infallible>(ctx.now_ms(), 3, selection, BorrowedData::Boolean(false))
            .unwrap();
        wait!(snapshot);
        snapshot
            .accept_stage::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
            .unwrap();
        snapshot
            .begin_read::<Infallible>(ctx.now_ms(), 3, selection)
            .unwrap();
        wait!(snapshot);
        assert!(
            snapshot
                .accept_read::<Infallible, _>(ctx.now_ms(), MmsResponseLimits::default(), |value| {
                    value == BorrowedData::Boolean(false)
                })
                .unwrap()
        );
        snapshot.refresh::<Infallible>(ctx.now_ms(), 2).unwrap();
        assert!(!snapshot.is_ready());
        for index in 0..4 {
            wait!(snapshot);
            assert_eq!(
                snapshot
                    .accept_metadata::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
                    .unwrap(),
                index == 3
            );
        }
        snapshot
            .begin_read::<Infallible>(ctx.now_ms(), 1, None)
            .unwrap();
        wait!(snapshot);
        assert!(
            snapshot
                .accept_read::<Infallible, _>(ctx.now_ms(), MmsResponseLimits::default(), |value| {
                    value == BorrowedData::Array(BorrowedDataValues::from_slice(&array_final))
                })
                .unwrap()
        );
        assert_eq!(snapshot.recovery().writes_admitted, 4);
    }
    if mode.contains("lost-") {
        super::loss::exercise(session, stream, ctx, address, mode);
        return;
    }
    let expired = mode == "aggregate-expire-confirm";
    if expired {
        std::thread::sleep(std::time::Duration::from_millis(1_500));
    }
    if commit || expired {
        session.begin_confirm::<Infallible>(ctx.now_ms()).unwrap();
    } else {
        session
            .begin_release::<Infallible>(ctx.now_ms(), ctx.deadline_ms())
            .unwrap();
    }
    wait!(session);
    let result = session.accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default());
    if expired {
        assert!(
            matches!(result, Err(CallerSettingGroupSessionError::Denied(_))),
            "{result:?}"
        );
        assert_eq!(session.recovery().phase, CallerSettingGroupPhase::Failed);
        assert!(session.recovery().confirmation_possible && session.recovery().staged_possible);
        assert_eq!(session.recovery().pending, None);
    } else {
        result.unwrap();
        session.advance::<Infallible>(ctx.now_ms()).unwrap();
        wait!(session);
        assert_eq!(
            session
                .accept_response::<Infallible>(ctx.now_ms(), MmsResponseLimits::default())
                .unwrap(),
            CallerSettingGroupPhase::Complete
        );
    }
    let (mut client, recovery) = session.into_parts();
    assert_eq!(recovery.confirmed, commit);
    assert_eq!(recovery.selection_possible, expired);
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
        panic!("SGCB readback")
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
    let expected = [
        BorrowedData::Array(BorrowedDataValues::from_slice(if commit {
            &array_final
        } else {
            &array_initial
        })),
        BorrowedData::Structure(BorrowedDataValues::from_slice(if commit {
            &profile_final
        } else {
            &profile_initial
        })),
    ];
    for (reference, value) in ["PeerLD0/LLN0.Vector.setVal", "PeerLD0/LLN0.Profile.setVal"]
        .into_iter()
        .zip(expected)
    {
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
            panic!("SG Read")
        };
        assert_eq!(values.iter().len(), 1);
        assert_eq!(
            values.iter().next(),
            Some(openiec61850_mms::variable_access::BorrowedAccessResult::Success(value))
        );
    }
}
