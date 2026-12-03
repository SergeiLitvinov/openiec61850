//! External lease loss is fenced across capture, values and the full edit lifecycle.
use super::*;
use core::cell::Cell;
struct Lease(Cell<Option<CallerSettingEngineeringEvidence>>);
impl CallerSettingEngineeringGuard for Lease {
    fn evidence(&self) -> Option<CallerSettingEngineeringEvidence> {
        self.0.get()
    }
}
struct NoIo;
impl ByteStream for NoIo {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        panic!("No backend call")
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        panic!("No receive")
    }
    fn transmit(&mut self, _: &[u8]) -> Result<TransmitStatus, Self::Error> {
        panic!("No transmit")
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        panic!("No cleanup")
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Original association and pending IDs prove lease fencing at each lifecycle boundary"
)]
fn engineering_evidence_fences_metadata_values_and_confirm_after_snapshot_drop() {
    let expected = CallerSettingEngineeringEvidence {
        association_epoch: 7,
        model_version: 42,
    };
    for mode in 0..12 {
        let lease = Lease(Cell::new(Some(expected)));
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
            false,
            1,
            50,
        )
        .unwrap();
        for edit in [0, 0, 2] {
            session.advance::<Infallible>(1).unwrap();
            setting_session_response(&mut session, &mut right, edit, false, false).unwrap();
        }
        let mut region = [0xab; 256];
        let mut second = [0xcd; 256];
        let mut slots = [
            CallerSettingMetadataSlot::new(
                "LD0/PTOC1.Str",
                CallerSettingValueClass::Editing,
                &mut region,
            ),
            CallerSettingMetadataSlot::new(
                "LD0/PTOC1.Str",
                CallerSettingValueClass::Committed,
                &mut second,
            ),
        ];
        let limits = CallerSettingMetadataLimits {
            types: types::TypeLimits::default(),
            data: DataLimits::default(),
            access: VariableAccessLimits::default(),
            max_pdu_bytes: 256,
        };
        let binding = CallerSettingEngineeringBinding::new(&lease, expected);
        if mode == 0 {
            lease.0.set(None);
            assert!(matches!(
                session.begin_guarded_metadata_snapshot::<Infallible>(
                    1, &mut slots, limits, 1, 256, 1, binding
                ),
                Err(CallerSettingGroupSessionError::Engineering)
            ));
            assert_eq!(
                session.client().mms().invoke_sequence().unwrap().next_id(),
                Some(10)
            );
            assert_eq!(session.recovery().pending, None);
            assert_eq!(region, [0xab; 256]);
            continue;
        }
        let mut snapshot = session
            .begin_guarded_metadata_snapshot::<Infallible>(
                1,
                &mut slots[..if matches!(mode, 8 | 9) { 2 } else { 1 }],
                limits,
                2,
                512,
                1,
                binding,
            )
            .unwrap();
        let request = snapshot_request(&mut snapshot, &mut right);
        let (metadata_id, _) = types::decode_request(&request, limits.types).unwrap();
        let leaf = types::BorrowedTypeDescription::Unsigned(8);
        let mut response = [0; 256];
        let length = types::encode_response_into(
            metadata_id,
            types::BorrowedVariableAttributes {
                deletable: false,
                description: types::BorrowedType::from_node(&leaf),
            },
            limits.types,
            &mut response,
        )
        .unwrap();
        snapshot_reply(&mut snapshot, &mut right, &response[..length]);
        if matches!(mode, 8 | 9) {
            assert!(
                !snapshot
                    .accept_metadata::<Infallible>(1, MmsResponseLimits::default())
                    .unwrap()
            );
            assert!(!snapshot.is_ready());
            if mode == 9 {
                let request = snapshot_request(&mut snapshot, &mut right);
                let (id, _) = types::decode_request(&request, limits.types).unwrap();
                let length = types::encode_response_into(
                    id,
                    types::BorrowedVariableAttributes {
                        deletable: false,
                        description: types::BorrowedType::from_node(&leaf),
                    },
                    limits.types,
                    &mut response,
                )
                .unwrap();
                snapshot_reply(&mut snapshot, &mut right, &response[..length]);
                assert!(
                    snapshot
                        .accept_metadata::<Infallible>(1, MmsResponseLimits::default())
                        .unwrap()
                );
                snapshot.refresh::<Infallible>(1, 2).unwrap();
                assert_eq!(snapshot.generation(), 2);
            }
            lease.0.set(None);
            assert!(snapshot.poll_next(&mut NoIo, context()).is_err());
        } else if mode == 1 {
            lease.0.set(Some(CallerSettingEngineeringEvidence {
                model_version: 43,
                ..expected
            }));
            assert_eq!(
                snapshot.accept_metadata::<Infallible>(1, MmsResponseLimits::default()),
                Err(CallerSettingGroupSessionError::Engineering)
            );
        } else {
            assert!(
                snapshot
                    .accept_metadata::<Infallible>(1, MmsResponseLimits::default())
                    .unwrap()
            );
            assert!(snapshot.is_ready());
            if mode == 2 {
                lease.0.set(Some(CallerSettingEngineeringEvidence {
                    association_epoch: 8,
                    ..expected
                }));
                assert!(!snapshot.is_ready());
                assert!(snapshot.root_schema(0).is_err());
                assert_eq!(
                    snapshot.begin_stage::<Infallible>(1, 0, None, BorrowedData::Unsigned(17)),
                    Err(CallerSettingGroupSessionError::Engineering)
                );
            } else if mode == 3 || mode == 6 {
                let id = snapshot.begin_read::<Infallible>(1, 0, None).unwrap();
                snapshot_request(&mut snapshot, &mut right);
                let length = encode_read_response_into(
                    id,
                    BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(
                        BorrowedData::Unsigned(17),
                    )]),
                    &mut response,
                )
                .unwrap();
                snapshot_reply(&mut snapshot, &mut right, &response[..length]);
                if mode == 3 {
                    lease.0.set(None);
                }
                let calls = Cell::new(0);
                assert_eq!(
                    snapshot.accept_read::<Infallible, _>(1, MmsResponseLimits::default(), |_| {
                        calls.set(calls.get() + 1);
                        lease.0.set(None);
                    }),
                    Err(CallerSettingGroupSessionError::Engineering)
                );
                assert_eq!(calls.get(), i32::from(mode != 3));
            } else if mode == 11 {
                #[allow(
                    clippy::drop_non_drop,
                    reason = "Verify that subsequent single-value binding inherits the session lease"
                )]
                drop(snapshot);
                let mut retained = [0; 256];
                let mut value = session
                    .begin_value_binding::<Infallible>(
                        1,
                        "LD0/PTOC1.Str",
                        CallerSettingValueClass::Editing,
                        &mut retained,
                        limits,
                    )
                    .unwrap();
                let query = super::request(&mut value, &mut right);
                let (id, _) = types::decode_request(&query, limits.types).unwrap();
                let length = types::encode_response_into(
                    id,
                    types::BorrowedVariableAttributes {
                        deletable: false,
                        description: types::BorrowedType::from_node(&leaf),
                    },
                    limits.types,
                    &mut response,
                )
                .unwrap();
                reply(&mut value, &mut right, &response[..length]);
                value
                    .accept_metadata::<Infallible>(1, MmsResponseLimits::default())
                    .unwrap();
                let id = value.begin_read::<Infallible>(1, None).unwrap();
                super::request(&mut value, &mut right);
                let length = encode_read_response_into(
                    id,
                    BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(
                        BorrowedData::Unsigned(17),
                    )]),
                    &mut response,
                )
                .unwrap();
                reply(&mut value, &mut right, &response[..length]);
                lease.0.set(None);
                let calls = Cell::new(0);
                assert_eq!(
                    value.accept_read::<Infallible, _>(1, MmsResponseLimits::default(), |_| calls
                        .set(calls.get() + 1)),
                    Err(CallerSettingGroupSessionError::Engineering)
                );
                assert_eq!(calls.get(), 0);
                assert_eq!(value.recovery().pending, Some(id));
                value.abandon::<Infallible>().unwrap();
                lease.0.set(Some(expected));
                assert!(value.root_schema().is_err());
                assert!(value.poll_next(&mut NoIo, context()).is_err());
                continue;
            } else if matches!(mode, 4 | 5 | 7 | 10) {
                let id = snapshot
                    .begin_stage::<Infallible>(1, 0, None, BorrowedData::Unsigned(17))
                    .unwrap();
                snapshot_request(&mut snapshot, &mut right);
                let length =
                    encode_write_response_into(id, &[WriteResult::Success], &mut response).unwrap();
                snapshot_reply(&mut snapshot, &mut right, &response[..length]);
                if mode == 4 {
                    lease.0.set(None);
                    assert_eq!(
                        snapshot.accept_stage::<Infallible>(1, MmsResponseLimits::default()),
                        Err(CallerSettingGroupSessionError::Engineering)
                    );
                } else {
                    snapshot
                        .accept_stage::<Infallible>(1, MmsResponseLimits::default())
                        .unwrap();
                    #[allow(
                        clippy::drop_non_drop,
                        reason = "Release the exclusive snapshot borrow to prove the session retains its engineering lease"
                    )]
                    drop(snapshot);
                    if mode == 10 {
                        session.begin_confirm::<Infallible>(1).unwrap();
                        setting_session_response(&mut session, &mut right, 2, false, false)
                            .unwrap();
                        session.advance::<Infallible>(1).unwrap();
                        assert_eq!(
                            setting_session_response(&mut session, &mut right, 0, false, false)
                                .unwrap(),
                            CallerSettingGroupPhase::Complete
                        );
                        lease.0.set(None);
                        assert_eq!(
                            session.begin_release::<Infallible>(1, 100),
                            Err(CallerSettingGroupSessionError::State)
                        );
                        assert_eq!(session.phase(), CallerSettingGroupPhase::Complete);
                        assert!(session.recovery().confirmed);
                        continue;
                    }
                    lease.0.set(None);
                    let refused = if mode == 5 {
                        session.begin_confirm::<Infallible>(1)
                    } else {
                        session.begin_release::<Infallible>(1, 100)
                    };
                    assert_eq!(refused, Err(CallerSettingGroupSessionError::Engineering));
                    assert_eq!(session.recovery().writes_admitted, 1);
                    assert!(
                        session.recovery().staged_possible && session.recovery().selection_possible
                    );
                    assert_eq!(session.recovery().pending, None);
                    assert!(session.poll_next(&mut NoIo, context()).is_err());
                    continue;
                }
            }
        }
        assert!(!snapshot.is_ready());
        assert!(snapshot.root_schema(0).is_err());
        assert_eq!(snapshot.recovery().phase, CallerSettingGroupPhase::Failed);
        assert!(snapshot.recovery().selection_possible);
        assert!(!snapshot.recovery().confirmed);
        assert_eq!(
            snapshot.recovery().pending.is_some(),
            matches!(mode, 1 | 3 | 4 | 8 | 9)
        );
        assert!(snapshot.poll_next(&mut NoIo, context()).is_err());
        snapshot.abandon::<Infallible>().unwrap();
        assert_eq!(snapshot.recovery().pending, None);
        lease.0.set(Some(expected));
        assert!(
            !snapshot.is_ready(),
            "Restoring evidence cannot revive a failed session"
        );
        assert!(snapshot.begin_read::<Infallible>(1, 0, None).is_err());
    }
}
