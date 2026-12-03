//! Caller-storage SGCB lifecycle against the SCL-backed server over fragmented MMS.
#[cfg(feature = "std")]
mod peer;
include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../openiec61850-mms/tests/support/borrowed_mms.rs"
));
use crate::report_control::AssociationId;
use openiec61850_mms::{
    caller_ied::{CallerIedClient, settings::*},
    data::{BorrowedData, Data, DataLimits},
    variable_access::{
        AccessResult, VariableAccessLimits, WriteResult, type_description::TypeLimits,
    },
};

macro_rules! dispatch {
    ($client:expr, $peer:expr, $model:expr) => {{
        let mut wire = SubscriptionTransmit(Wire {
            chunk: 1,
            ..Wire::default()
        });
        loop {
            let turn = $client
                .poll_next(
                    &mut wire,
                    OperationContext::new(100_000, &Clock, &NeverCancel),
                )
                .unwrap();
            assert!(turn.event.is_none());
            if turn.io.transmit == TpktTransmitStatus::Idle {
                break;
            }
        }
        let BorrowedMmsEvent::Data(request) = event($peer, &mut wire.0) else {
            panic!("request")
        };
        let response = $model
            .dispatch_association(request, AssociationId(1))
            .unwrap();
        $peer.queue_data::<Infallible>(&response).unwrap();
        drain($peer, 1)
    }};
}
macro_rules! exchange {
    ($client:expr, $peer:expr, $model:expr) => {{
        let mut wire = dispatch!($client, $peer, $model);
        loop {
            if let Some(event) = $client
                .poll_next(
                    &mut wire,
                    OperationContext::new(100_000, &Clock, &NeverCancel),
                )
                .unwrap()
                .event
            {
                assert!(matches!(event, BorrowedMmsEvent::Data(_)));
                break;
            }
        }
    }};
}

struct Closed;
impl ByteStream for Closed {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Infallible> {
        Ok(ReceiveStatus::EndOfStream)
    }
    fn transmit(&mut self, _: &[u8]) -> Result<TransmitStatus, Infallible> {
        panic!("No mutation replay")
    }
    fn shutdown_write(&mut self) -> Result<(), Infallible> {
        panic!("No implicit shutdown")
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Complete original association verifies reservation expiry, schema retention, private staging and Confirm readback"
)]
fn caller_settings_use_real_server_ownership_and_reservation_expiry() {
    for mode in 0..7 {
        let expire = mode == 1;
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut model = super::runtime_mapping::configured();
        model.set_time(1);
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
            CallerSettingGroupReference::new("TestIEDLD0/LLN0.SGCB").unwrap(),
            1,
            true,
            2,
            100_000,
        )
        .unwrap();
        for expected in [
            CallerSettingGroupPhase::Selecting,
            CallerSettingGroupPhase::VerifyingSelection,
            CallerSettingGroupPhase::Editing,
        ] {
            session.advance::<Infallible>(1).unwrap();
            exchange!(session, &mut right, &mut model);
            assert_eq!(
                session
                    .accept_response::<Infallible>(1, MmsResponseLimits::default())
                    .unwrap(),
                expected
            );
        }
        let mut sg = [0xa5; 256];
        let mut se = [0xb6; 256];
        let mut slots = [
            CallerSettingMetadataSlot::new(
                "TestIEDLD0/LLN0.Setting.setVal",
                CallerSettingValueClass::Committed,
                &mut sg,
            ),
            CallerSettingMetadataSlot::new(
                "TestIEDLD0/LLN0.Setting.setVal",
                CallerSettingValueClass::Editing,
                &mut se,
            ),
        ];
        {
            let mut snapshot = session
                .begin_metadata_snapshot::<Infallible>(
                    1,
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
                exchange!(snapshot, &mut right, &mut model);
                assert_eq!(
                    snapshot
                        .accept_metadata::<Infallible>(1, MmsResponseLimits::default())
                        .unwrap(),
                    ready
                );
            }
            snapshot.begin_read::<Infallible>(1, 0, None).unwrap();
            exchange!(snapshot, &mut right, &mut model);
            assert!(
                snapshot
                    .accept_read::<Infallible, _>(1, MmsResponseLimits::default(), |value| value
                        == BorrowedData::Integer(22))
                    .unwrap()
            );
            if expire {
                model.set_time(60_001);
            }
            let now = if expire { 60_001 } else { 1 };
            snapshot
                .begin_stage::<Infallible>(now, 1, None, BorrowedData::Integer(33))
                .unwrap();
            exchange!(snapshot, &mut right, &mut model);
            let staged = snapshot.accept_stage::<Infallible>(now, MmsResponseLimits::default());
            if expire {
                assert!(matches!(
                    staged,
                    Err(CallerSettingGroupSessionError::Denied(_))
                ));
                assert!(!snapshot.is_ready());
                assert!(
                    snapshot.recovery().selection_possible && snapshot.recovery().staged_possible
                );
                assert_eq!(snapshot.recovery().pending, None);
            } else {
                assert_eq!(staged.unwrap(), CallerSettingGroupPhase::Editing);
                snapshot.begin_read::<Infallible>(1, 1, None).unwrap();
                exchange!(snapshot, &mut right, &mut model);
                assert!(
                    snapshot
                        .accept_read::<Infallible, _>(
                            1,
                            MmsResponseLimits::default(),
                            |value| value == BorrowedData::Integer(33)
                        )
                        .unwrap()
                );
            }
        }
        let confirmed = mode == 0;
        if !expire {
            let now = if mode == 2 || mode == 4 { 60_001 } else { 1 };
            if mode == 2 || mode == 4 {
                model.set_time(60_001);
            }
            if mode == 4 {
                assert_eq!(
                    super::runtime_mapping::write(
                        &mut model,
                        AssociationId(2),
                        b"LLN0$SP$SGCB$EditSG",
                        Data::Unsigned(1)
                    ),
                    WriteResult::Success
                );
            }
            if mode == 3 || mode == 4 || mode == 6 {
                session.begin_release::<Infallible>(now, 100_000).unwrap();
            } else {
                session.begin_confirm::<Infallible>(now).unwrap();
            }
            if mode == 5 || mode == 6 {
                // The real peer has already applied the command; its ACK never reaches the client.
                let lost = dispatch!(session, &mut right, &mut model);
                assert_ne!(lost.bytes, [] as [u8; 0]);
                assert_eq!(
                    session
                        .poll_next(&mut Closed, context())
                        .unwrap()
                        .io
                        .receive,
                    Some(TpktReceiveStatus::EndOfStream)
                );
                let recovery = session.recovery();
                assert_eq!(recovery.phase, CallerSettingGroupPhase::Failed);
                assert!(recovery.selection_possible && recovery.staged_possible);
                assert_eq!(recovery.confirmation_possible, mode == 5);
                assert!(!recovery.confirmed);
                assert!(recovery.pending.is_some());
                assert_eq!(
                    session.begin_confirm::<Infallible>(1),
                    Err(CallerSettingGroupSessionError::State)
                );
                assert_eq!(
                    session.begin_release::<Infallible>(1, 100_000),
                    Err(CallerSettingGroupSessionError::State)
                );
                session.abandon::<Infallible>().unwrap();
                assert_eq!(session.recovery().pending, None);
            } else {
                exchange!(session, &mut right, &mut model);
                let accepted =
                    session.accept_response::<Infallible>(now, MmsResponseLimits::default());
                if mode == 2 || mode == 4 {
                    assert!(matches!(
                        accepted,
                        Err(CallerSettingGroupSessionError::Denied(_))
                    ));
                    assert_eq!(session.recovery().pending, None);
                    assert!(
                        session.recovery().selection_possible && session.recovery().staged_possible
                    );
                    assert_eq!(session.recovery().confirmation_possible, mode == 2);
                    if mode == 4 {
                        // Old owner cannot release or overwrite the new owner's reservation.
                        assert_eq!(
                            super::runtime_mapping::write(
                                &mut model,
                                AssociationId(2),
                                b"LLN0$SE$Setting$setVal",
                                Data::Integer(44)
                            ),
                            WriteResult::Success
                        );
                        assert_eq!(
                            super::runtime_mapping::write(
                                &mut model,
                                AssociationId(2),
                                b"LLN0$SP$SGCB$EditSG",
                                Data::Unsigned(0)
                            ),
                            WriteResult::Success
                        );
                    }
                } else {
                    assert_eq!(
                        accepted.unwrap(),
                        if mode == 3 {
                            CallerSettingGroupPhase::VerifyingRelease
                        } else {
                            CallerSettingGroupPhase::VerifyingConfirmation
                        }
                    );
                    session.advance::<Infallible>(now).unwrap();
                    exchange!(session, &mut right, &mut model);
                    assert_eq!(
                        session
                            .accept_response::<Infallible>(now, MmsResponseLimits::default())
                            .unwrap(),
                        CallerSettingGroupPhase::Complete
                    );
                    assert_eq!(session.recovery().confirmed, confirmed);
                    assert!(!session.recovery().selection_possible);
                }
            }
        }
        assert_eq!(
            model.read_local(&super::runtime_mapping::spec(b"LLN0$SG$Setting$setVal")),
            AccessResult::Success(Data::Integer(22))
        );
        // Activation is an explicit independent operation; expiry must discard private edits.
        assert_eq!(
            super::runtime_mapping::write(
                &mut model,
                AssociationId(1),
                b"LLN0$SP$SGCB$ActSG",
                Data::Unsigned(1)
            ),
            WriteResult::Success
        );
        assert_eq!(
            model.read_local(&super::runtime_mapping::spec(b"LLN0$SG$Setting$setVal")),
            AccessResult::Success(Data::Integer(if mode == 0 || mode == 5 { 33 } else { 11 }))
        );
        if mode == 0 || mode == 3 {
            let verified = session.recovery();
            assert_eq!(
                session
                    .poll_next(&mut Closed, context())
                    .unwrap()
                    .io
                    .receive,
                Some(TpktReceiveStatus::EndOfStream)
            );
            assert_eq!(session.recovery(), verified);
            assert_eq!(session.phase(), CallerSettingGroupPhase::Complete);
        }
        let (client, recovery) = session.into_parts();
        assert_eq!(client.mms().pending_count(), 0);
        assert_eq!(recovery.confirmed, confirmed);
    }
}
