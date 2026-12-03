//! Root metadata is retained separately and selected values stay on the original session.
use super::*;
use openiec61850_mms::{caller_ied::settings::*, variable_access::type_description as types};
#[path = "setting_metadata/engineering.rs"]
mod engineering;

fn request(
    binding: &mut CallerSettingValueBinding<'_, '_, '_, '_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
) -> Vec<u8> {
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Wire::default()
    });
    loop {
        let turn = binding.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    data.to_vec()
}
fn reply(
    binding: &mut CallerSettingValueBinding<'_, '_, '_, '_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    bytes: &[u8],
) {
    server.queue_data::<Infallible>(bytes).unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = binding.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Exercise original metadata/read/write IDs, independent retention and failure publication as one scenario"
)]
fn original_metadata_binding_retains_root_and_checks_selected_values_without_write_replay() {
    for mode in 0..8 {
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
        let mut item = [0xa5; 512];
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
        let mut storage = [0xb6; 512];
        let limits = CallerSettingMetadataLimits {
            types: types::TypeLimits::default(),
            data: DataLimits::default(),
            access: VariableAccessLimits::default(),
            max_pdu_bytes: if mode == 2 { 1 } else { 512 },
        };
        assert!(matches!(
            session.begin_value_binding::<Infallible>(
                1,
                "OTHER/PTOC1.Str",
                CallerSettingValueClass::Editing,
                &mut storage,
                limits
            ),
            Err(CallerSettingGroupSessionError::Domain)
        ));
        assert_eq!(
            session.client().mms().invoke_sequence().unwrap().next_id(),
            Some(10)
        );
        let class = if mode == 4 {
            CallerSettingValueClass::Committed
        } else {
            CallerSettingValueClass::Editing
        };
        let capacity = if mode == 3 { 1 } else { 512 };
        let mut binding = session
            .begin_value_binding::<Infallible>(
                1,
                "LD0/PTOC1.Str",
                class,
                &mut storage[..capacity],
                limits,
            )
            .unwrap();
        assert_eq!(binding.recovery().pending, Some(10));
        assert_eq!(binding.recovery().writes_admitted, 0);
        assert!(binding.root_schema().is_err());
        let bytes = request(&mut binding, &mut right);
        assert_eq!(
            types::decode_request(&bytes, types::TypeLimits::default()).unwrap(),
            (
                10,
                ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: if mode == 4 {
                        b"PTOC1$SG$Str"
                    } else {
                        b"PTOC1$SE$Str"
                    }
                }
            )
        );
        let leaf = types::BorrowedTypeDescription::Unsigned(8);
        let array = types::BorrowedTypeDescription::Array {
            count: 3,
            element: types::BorrowedType::from_node(&leaf),
        };
        let mut response = [0u8; 256];
        let length = types::encode_response_into(
            if mode == 6 { 999 } else { 10 },
            types::BorrowedVariableAttributes {
                deletable: false,
                description: types::BorrowedType::from_node(&array),
            },
            types::TypeLimits::default(),
            &mut response,
        )
        .unwrap();
        let length = if mode == 7 {
            use openiec61850_mms::error_pdu::{
                ConfirmedErrorPdu, ErrorClass, ErrorPduLimits, ServiceError,
                encode_confirmed_error_into,
            };
            encode_confirmed_error_into(
                ConfirmedErrorPdu {
                    invoke_id: 10,
                    modifier_position: None,
                    service_error: ServiceError {
                        error_class: ErrorClass { class: 7, value: 3 },
                        additional_code: None,
                        additional_description: None,
                        service_specific_information: None,
                    },
                },
                ErrorPduLimits::default(),
                &mut response,
            )
            .unwrap()
        } else {
            length
        };
        reply(&mut binding, &mut right, &response[..length]);
        let result = binding.accept_metadata::<Infallible>(
            if mode == 5 { 50 } else { 1 },
            MmsResponseLimits::default(),
        );
        if matches!(mode, 2 | 3 | 5 | 6 | 7) {
            if mode == 6 {
                assert!(matches!(
                    result,
                    Err(CallerSettingGroupSessionError::Client(_))
                ));
                assert_eq!(binding.recovery().pending, Some(10));
                binding.abandon::<Infallible>().unwrap();
            } else {
                assert_eq!(
                    result,
                    Err(match mode {
                        5 => CallerSettingGroupSessionError::Deadline,
                        7 => CallerSettingGroupSessionError::Negative,
                        _ => CallerSettingGroupSessionError::MetadataCapacity,
                    })
                );
            }
            assert_eq!(binding.retained_bytes(), 0);
            assert_eq!(binding.recovery().phase, CallerSettingGroupPhase::Failed);
            assert_eq!(binding.recovery().pending, None);
            let region = binding.into_storage();
            assert!(region.iter().all(|byte| *byte == 0xb6));
            assert!(storage.iter().all(|byte| *byte == 0xb6));
            assert_eq!(session.client().mms().pending_count(), 0);
            assert_eq!(
                session.client().mms().invoke_sequence().unwrap().next_id(),
                Some(11)
            );
            continue;
        }
        result.unwrap();
        assert_eq!(binding.retained_bytes(), length);
        assert_eq!(binding.root_schema().unwrap().node(), array);
        let selection = Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(1),
        ));
        let invalid = Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(3),
        ));
        if mode == 4 {
            assert_eq!(
                binding.begin_stage::<Infallible>(1, selection, BorrowedData::Unsigned(17)),
                Err(CallerSettingGroupSessionError::State)
            );
        } else {
            for (access, value) in [(invalid, 17), (selection, 256)] {
                assert_eq!(
                    binding.begin_stage::<Infallible>(1, access, BorrowedData::Unsigned(value)),
                    Err(CallerSettingGroupSessionError::Value)
                );
            }
        }
        assert_eq!(binding.recovery().writes_admitted, 0);
        assert_eq!(binding.begin_read::<Infallible>(1, selection).unwrap(), 11);
        let bytes = request(&mut binding, &mut right);
        let (id, read) = decode_read_request_borrowed(&bytes).unwrap();
        assert_eq!(id, 11);
        let BorrowedVariableAccess::ListOfVariables(variables) = read.variables else {
            panic!()
        };
        assert_eq!(variables.iter().next().unwrap().alternate_access, selection);
        let values = [BorrowedAccessResult::Success(BorrowedData::Unsigned(
            if mode == 1 { 256 } else { 17 },
        ))];
        let length_read = encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&values),
            &mut response,
        )
        .unwrap();
        reply(&mut binding, &mut right, &response[..length_read]);
        let mut inspected = false;
        let read = binding.accept_read::<Infallible, _>(1, MmsResponseLimits::default(), |value| {
            inspected = true;
            assert_eq!(value, BorrowedData::Unsigned(17));
        });
        if mode == 1 {
            assert_eq!(read, Err(CallerSettingGroupSessionError::Value));
            assert!(!inspected);
            assert_eq!(binding.recovery().phase, CallerSettingGroupPhase::Failed);
        } else {
            read.unwrap();
            assert!(inspected);
            // Schema still names the array after the receive buffer was overwritten by scalar Data.
            assert_eq!(binding.root_schema().unwrap().node(), array);
            if mode == 0 {
                assert_eq!(
                    binding
                        .begin_stage::<Infallible>(1, selection, BorrowedData::Unsigned(17))
                        .unwrap(),
                    12
                );
                let bytes = request(&mut binding, &mut right);
                let (id, write) = decode_write_request_borrowed(&bytes).unwrap();
                assert_eq!(id, 12);
                let BorrowedVariableAccess::ListOfVariables(variables) = write.variables else {
                    panic!()
                };
                assert_eq!(variables.iter().next().unwrap().alternate_access, selection);
                assert_eq!(write.values.iter().next(), Some(BorrowedData::Unsigned(17)));
                let length_write =
                    encode_write_response_into(id, &[WriteResult::Success], &mut response).unwrap();
                reply(&mut binding, &mut right, &response[..length_write]);
                assert_eq!(
                    binding
                        .accept_stage::<Infallible>(1, MmsResponseLimits::default())
                        .unwrap(),
                    CallerSettingGroupPhase::Editing
                );
                assert_eq!(binding.recovery().writes_admitted, 1);
                assert_eq!(
                    binding.begin_stage::<Infallible>(1, selection, BorrowedData::Unsigned(17)),
                    Err(CallerSettingGroupSessionError::WriteLimit)
                );
            }
        }
        let region = binding.into_storage();
        assert!(region[length..].iter().all(|byte| *byte == 0xb6));
        assert_eq!(session.client().mms().pending_count(), 0);
        assert_eq!(
            session.client().mms().invoke_sequence().unwrap().next_id(),
            Some(if mode == 0 { 13 } else { 12 })
        );
    }
}

fn snapshot_request(
    snapshot: &mut CallerSettingMetadataSnapshot<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
) -> Vec<u8> {
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Wire::default()
    });
    loop {
        let turn = snapshot.poll_next(&mut capture, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(data) = event(server, &mut capture.0) else {
        panic!()
    };
    data.to_vec()
}
fn snapshot_reply(
    snapshot: &mut CallerSettingMetadataSnapshot<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    bytes: &[u8],
) {
    server.queue_data::<Infallible>(bytes).unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = snapshot.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One original session proves publication, refreshed widths, shared writes and late capacity failure"
)]
fn metadata_snapshot_publishes_only_complete_sets_and_refreshes_explicitly() {
    for mode in 0..8 {
        let late_failure = mode == 1;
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
        let mut item = [0xa5; 512];
        let client =
            CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item[..96]);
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
        let limits = CallerSettingMetadataLimits {
            types: types::TypeLimits::default(),
            data: DataLimits::default(),
            access: VariableAccessLimits::default(),
            max_pdu_bytes: 256,
        };
        let mut first = [0xb6; 256];
        let mut second = [0xc7; 256];
        {
            let mut duplicate = [
                CallerSettingMetadataSlot::new(
                    "LD0/PTOC1.Str",
                    CallerSettingValueClass::Editing,
                    &mut first,
                ),
                CallerSettingMetadataSlot::new(
                    "LD0/PTOC1.Str",
                    CallerSettingValueClass::Editing,
                    &mut second,
                ),
            ];
            assert!(matches!(
                session.begin_metadata_snapshot::<Infallible>(1, &mut duplicate, limits, 2, 512, 1),
                Err(CallerSettingGroupSessionError::Value)
            ));
        }
        let long = format!("LD0/PTOC1.{}", "A".repeat(100));
        for invalid in ["LD0/PTOC1.", long.as_str()] {
            let mut invalid_slots = [
                CallerSettingMetadataSlot::new(
                    "LD0/PTOC1.Str",
                    CallerSettingValueClass::Committed,
                    &mut first,
                ),
                CallerSettingMetadataSlot::new(
                    invalid,
                    CallerSettingValueClass::Editing,
                    &mut second,
                ),
            ];
            assert!(matches!(
                session.begin_metadata_snapshot::<Infallible>(
                    1,
                    &mut invalid_slots,
                    limits,
                    2,
                    512,
                    1
                ),
                Err(CallerSettingGroupSessionError::Client(
                    CallerIedClientError::Reference(_)
                ))
            ));
        }
        assert_eq!(first, [0xb6; 256]);
        assert_eq!(second, [0xc7; 256]);
        assert_eq!(session.recovery().pending, None);
        let capacity = if late_failure { 1 } else { 256 };
        let mut slots = [
            CallerSettingMetadataSlot::new(
                "LD0/PTOC1.Str",
                CallerSettingValueClass::Committed,
                &mut first,
            ),
            CallerSettingMetadataSlot::new(
                "LD0/PTOC1.Str",
                CallerSettingValueClass::Editing,
                &mut second[..capacity],
            ),
        ];
        assert!(matches!(
            session.begin_metadata_snapshot::<Infallible>(1, &mut slots, limits, 1, 512, 1),
            Err(CallerSettingGroupSessionError::MetadataCapacity)
        ));
        assert!(matches!(
            session.begin_metadata_snapshot::<Infallible>(1, &mut slots, limits, 2, 1, 1),
            Err(CallerSettingGroupSessionError::MetadataCapacity)
        ));
        assert_eq!(
            session.client().mms().invoke_sequence().unwrap().next_id(),
            Some(10)
        );
        let mut snapshot = session
            .begin_metadata_snapshot::<Infallible>(1, &mut slots, limits, 2, 512, 1)
            .unwrap();
        let mut response = [0; 256];
        for index in 0..2 {
            assert!(!snapshot.is_ready());
            assert!(snapshot.root_schema(0).is_err());
            let request = snapshot_request(&mut snapshot, &mut right);
            let (id, name) = types::decode_request(&request, limits.types).unwrap();
            assert_eq!(id, 10 + u32::try_from(index).unwrap());
            assert_eq!(
                name,
                ObjectName::DomainSpecific {
                    domain_id: b"LD0",
                    item_id: if index == 0 {
                        b"PTOC1$SG$Str"
                    } else {
                        b"PTOC1$SE$Str"
                    }
                }
            );
            let leaf = types::BorrowedTypeDescription::Unsigned(8);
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
            let result = snapshot.accept_metadata::<Infallible>(1, MmsResponseLimits::default());
            if late_failure && index == 1 {
                assert_eq!(
                    result,
                    Err(CallerSettingGroupSessionError::MetadataCapacity)
                );
                assert!(!snapshot.is_ready());
                assert!(snapshot.root_schema(0).is_err());
                assert_eq!(snapshot.recovery().pending, None);
                assert_eq!(snapshot.recovery().phase, CallerSettingGroupPhase::Failed);
            } else {
                assert_eq!(result.unwrap(), index == 1);
            }
        }
        if !late_failure {
            assert!(snapshot.is_ready());
            if mode == 7 {
                let mut stream = super::setting_lifecycle::LossStream::new(1, Wire::default());
                assert_eq!(
                    snapshot
                        .poll_next(&mut stream, context())
                        .unwrap()
                        .io
                        .receive,
                    Some(TpktReceiveStatus::EndOfStream)
                );
                assert!(!snapshot.is_ready());
                assert!(snapshot.root_schema(0).is_err());
                assert_eq!(
                    snapshot.begin_stage::<Infallible>(1, 1, None, BorrowedData::Unsigned(17)),
                    Err(CallerSettingGroupSessionError::State)
                );
                assert_eq!(snapshot.recovery().writes_admitted, 0);
                continue;
            }
            assert_eq!(
                snapshot.root_schema(1).unwrap().node(),
                types::BorrowedTypeDescription::Unsigned(8)
            );
            assert_eq!(
                snapshot.begin_stage::<Infallible>(1, 0, None, BorrowedData::Unsigned(17)),
                Err(CallerSettingGroupSessionError::State)
            );
            assert_eq!(
                snapshot.begin_stage::<Infallible>(1, 1, None, BorrowedData::Unsigned(300)),
                Err(CallerSettingGroupSessionError::Value)
            );
            assert!(snapshot.refresh::<Infallible>(1, 1).is_err());
            assert!(snapshot.is_ready());
            snapshot.refresh::<Infallible>(1, 2).unwrap();
            assert_eq!(snapshot.generation(), 2);
            for index in 0..2 {
                assert!(snapshot.root_schema(0).is_err());
                let request = snapshot_request(&mut snapshot, &mut right);
                let (id, _) = types::decode_request(&request, limits.types).unwrap();
                assert_eq!(id, 12 + u32::try_from(index).unwrap());
                let leaf =
                    types::BorrowedTypeDescription::Unsigned(if index == 0 { 8 } else { 16 });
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
                let length = if mode == 2 && index == 1 {
                    use openiec61850_mms::error_pdu::*;
                    encode_confirmed_error_into(
                        ConfirmedErrorPdu {
                            invoke_id: id,
                            modifier_position: None,
                            service_error: ServiceError {
                                error_class: ErrorClass { class: 7, value: 3 },
                                additional_code: None,
                                additional_description: None,
                                service_specific_information: None,
                            },
                        },
                        ErrorPduLimits::default(),
                        &mut response,
                    )
                    .unwrap()
                } else if mode == 3 && index == 1 {
                    let leaf = types::BorrowedTypeDescription::Unsigned(16);
                    types::encode_response_into(
                        999,
                        types::BorrowedVariableAttributes {
                            deletable: false,
                            description: types::BorrowedType::from_node(&leaf),
                        },
                        limits.types,
                        &mut response,
                    )
                    .unwrap()
                } else {
                    length
                };
                snapshot_reply(&mut snapshot, &mut right, &response[..length]);
                let now = if mode == 4 && index == 1 { 50 } else { 1 };
                let accepted =
                    snapshot.accept_metadata::<Infallible>(now, MmsResponseLimits::default());
                if (2..=4).contains(&mode) && index == 1 {
                    if mode == 2 {
                        assert_eq!(accepted, Err(CallerSettingGroupSessionError::Negative));
                    } else if mode == 3 {
                        assert!(matches!(
                            accepted,
                            Err(CallerSettingGroupSessionError::Client(_))
                        ));
                    } else {
                        assert_eq!(accepted, Err(CallerSettingGroupSessionError::Deadline));
                    }
                    assert!(!snapshot.is_ready());
                    assert!(snapshot.root_schema(0).is_err());
                    assert!(snapshot.root_schema(1).is_err());
                    assert_eq!(
                        snapshot.begin_read::<Infallible>(1, 0, None),
                        Err(CallerSettingGroupSessionError::State)
                    );
                    assert_eq!(
                        snapshot.begin_stage::<Infallible>(1, 1, None, BorrowedData::Unsigned(17)),
                        Err(CallerSettingGroupSessionError::State)
                    );
                    assert_eq!(
                        snapshot.refresh::<Infallible>(1, 3),
                        Err(CallerSettingGroupSessionError::State)
                    );
                    assert_eq!(snapshot.recovery().writes_admitted, 0);
                    assert_eq!(
                        snapshot.recovery().pending,
                        if mode == 3 { Some(13) } else { None }
                    );
                    snapshot.abandon::<Infallible>().unwrap();
                    assert_eq!(snapshot.recovery().pending, None);
                } else {
                    assert_eq!(accepted.unwrap(), index == 1);
                }
            }
            if (2..=4).contains(&mode) {
                continue;
            }
            assert_eq!(
                snapshot
                    .begin_stage::<Infallible>(1, 1, None, BorrowedData::Unsigned(300))
                    .unwrap(),
                14
            );
            let request = snapshot_request(&mut snapshot, &mut right);
            assert_eq!(decode_write_request_borrowed(&request).unwrap().0, 14);
            let length = encode_write_response_into(
                14,
                &[if mode == 6 {
                    WriteResult::Failure(3)
                } else {
                    WriteResult::Success
                }],
                &mut response,
            )
            .unwrap();
            snapshot_reply(&mut snapshot, &mut right, &response[..length]);
            let staged = snapshot.accept_stage::<Infallible>(1, MmsResponseLimits::default());
            if mode == 6 {
                assert_eq!(staged, Err(CallerSettingGroupSessionError::Denied(3)));
                assert!(!snapshot.is_ready());
                assert!(snapshot.root_schema(1).is_err());
                assert_eq!(snapshot.recovery().pending, None);
                assert_eq!(snapshot.recovery().writes_admitted, 1);
                assert!(snapshot.recovery().staged_possible);
                assert_eq!(
                    snapshot.begin_stage::<Infallible>(1, 1, None, BorrowedData::Unsigned(300)),
                    Err(CallerSettingGroupSessionError::State)
                );
                continue;
            }
            staged.unwrap();
            assert_eq!(snapshot.recovery().writes_admitted, 1);
            assert_eq!(
                snapshot.begin_stage::<Infallible>(1, 1, None, BorrowedData::Unsigned(301)),
                Err(CallerSettingGroupSessionError::WriteLimit)
            );
            assert_eq!(snapshot.begin_read::<Infallible>(1, 1, None).unwrap(), 15);
            let request = snapshot_request(&mut snapshot, &mut right);
            assert_eq!(decode_read_request_borrowed(&request).unwrap().0, 15);
            let values = [BorrowedAccessResult::Success(BorrowedData::Unsigned(
                if mode == 5 { 65536 } else { 300 },
            ))];
            let length = encode_read_response_into(
                15,
                BorrowedAccessResults::from_slice(&values),
                &mut response,
            )
            .unwrap();
            snapshot_reply(&mut snapshot, &mut right, &response[..length]);
            let mut visited = false;
            let read =
                snapshot.accept_read::<Infallible, _>(1, MmsResponseLimits::default(), |value| {
                    visited = true;
                    value == BorrowedData::Unsigned(300)
                });
            if mode == 5 {
                assert_eq!(read, Err(CallerSettingGroupSessionError::Value));
                assert!(!visited);
                assert!(!snapshot.is_ready());
                assert!(snapshot.root_schema(0).is_err());
                assert_eq!(snapshot.recovery().pending, None);
                continue;
            }
            assert!(read.unwrap());
            assert!(visited);
            assert_eq!(
                snapshot.root_schema(0).unwrap().node(),
                types::BorrowedTypeDescription::Unsigned(8)
            );
        }
        assert!(first[64..].iter().all(|byte| *byte == 0xb6));
        assert!(second[64..].iter().all(|byte| *byte == 0xc7));
        if late_failure {
            assert!(second.iter().all(|byte| *byte == 0xc7));
        }
    }
}
