//! Complete caller-memory typed-client regressions using the parent transport fixtures.
use super::{Storage, Upper, Wire, abort, client, connect, context, drain, drain_acse, server};
use core::convert::Infallible;
use openiec61850_mms::{
    association::AssociationError, confirmed::*, data::*, error_pdu::*, runner::*, services::*,
    variable_access::*,
};

#[path = "typed/write_shape.rs"]
mod write_shape;

#[macro_use]
#[path = "typed/lifecycle.rs"]
mod lifecycle;
#[macro_use]
#[path = "typed/read_incoming.rs"]
mod read_incoming;
#[path = "typed/discovery_session.rs"]
mod discovery_session;
#[path = "typed/invoke_history.rs"]
mod invoke_history;
#[path = "typed/invoke_sequence.rs"]
mod invoke_sequence;
#[path = "typed/journal_session.rs"]
mod journal_session;
#[path = "typed/model_attributes.rs"]
mod model_attributes;
#[path = "typed/name_list_session.rs"]
mod name_list_session;
#[path = "typed/read_contract.rs"]
mod read_contract;
#[path = "typed/read_scheduler.rs"]
mod read_scheduler;
#[path = "typed/read_session.rs"]
mod read_session;

fn typed_event<'a>(
    client: &'a mut BorrowedMmsClient<'_, '_, '_>,
    wire: &mut Wire,
) -> BorrowedMmsEvent<'a> {
    loop {
        client
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(wire, context())
            .unwrap();
        if wire.offset == wire.bytes.len() {
            break;
        }
        assert!(client.process_next::<Infallible>(1).unwrap().is_none());
    }
    client.process_next::<Infallible>(1).unwrap().unwrap()
}
fn reply(
    server: &mut BorrowedMmsRunner<'_, '_>,
    client: &mut BorrowedMmsClient<'_, '_, '_>,
    bytes: &[u8],
) {
    server.queue_data::<Infallible>(bytes).unwrap();
    let mut wire = drain(server, 1);
    assert!(matches!(
        typed_event(client, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
}
fn read<'a>(names: &'a [ObjectName<'a>]) -> BorrowedMmsRequest<'a> {
    BorrowedMmsRequest::Read(BorrowedReadRequest {
        specification_with_result: false,
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(names)),
    })
}

#[test]
fn constructor_dirty_storage_reclamation_and_attach_guards() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 2];
    let address = slots.as_ptr();
    let mut typed = BorrowedMmsClient::new(left, &mut slots).unwrap();
    assert_eq!(typed.operation_capacity(), 2);
    typed
        .queue::<Infallible>(
            17,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(typed.acse_mut(), 1));
    typed.cancel::<Infallible>(17).unwrap();
    let (left, storage) = typed.into_parts();
    assert_eq!(storage.as_ptr(), address);
    let dirty = storage.to_vec();
    assert_ne!(dirty[0], MmsOperationSlot::EMPTY);
    let typed = BorrowedMmsClient::new(left, storage).unwrap();
    assert_eq!(typed.pending_count(), 0);
    let (mut left, storage) = typed.into_parts();
    assert_eq!(storage, dirty);
    left.queue_identify::<Infallible>(19, 50).unwrap();
    let failure = BorrowedMmsClient::new(left, storage).err().unwrap();
    assert_eq!(failure.pending_count(), Some(1));
    let (mut left, storage) = failure.into_parts();
    assert_eq!(storage, dirty);
    left.cancel_operation::<Infallible>(19).unwrap();
    let (_, storage) = BorrowedMmsClient::new(left, storage).unwrap().into_parts();
    let failure = BorrowedMmsClient::new(right, storage).err().unwrap();
    assert_eq!(failure.pending_count(), None);
    let (_, storage) = failure.into_parts();
    assert_eq!(storage, dirty);
    assert_eq!(storage.as_ptr(), address);
}

#[test]
fn queue_metadata_capacity_duplicates_invalid_data_and_protocol_capacity() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let invalid = [ObjectName::VmdSpecific(&[0xff])];
    assert!(matches!(
        client.queue::<Infallible>(0, 50, read(&invalid), VariableAccessLimits::default()),
        Err(TypedMmsClientError::Runner(
            BorrowedMmsRunnerError::VariableAccess(VariableAccessError::InvalidIdentifier)
        ))
    ));
    assert_eq!(client.pending_count(), 0);
    for id in [9, 0] {
        client
            .queue::<Infallible>(
                id,
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default(),
            )
            .unwrap();
        drop(drain_acse(client.acse_mut(), 1));
    }
    assert_eq!(
        client.queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::DuplicateInvokeId(0))
    );
    assert_eq!(
        client.queue::<Infallible>(
            1,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::OperationLimit(2))
    );
    assert_eq!(client.pending_count(), 2);
    client.cancel::<Infallible>(0).unwrap();
    client.cancel::<Infallible>(9).unwrap();
    assert_eq!(
        client.cancel::<Infallible>(9),
        Err(TypedMmsClientError::UnknownInvokeId(9))
    );
    let (left, _) = client.into_parts();
    let mut large = [MmsOperationSlot::EMPTY; 5];
    let mut client = BorrowedMmsClient::new(left, &mut large).unwrap();
    for id in 0..4 {
        client
            .queue::<Infallible>(
                id,
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default(),
            )
            .unwrap();
        drop(drain_acse(client.acse_mut(), 1));
    }
    assert!(matches!(
        client.queue::<Infallible>(
            4,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::Runner(BorrowedMmsRunnerError::Client(
            AssociationError::Confirmed(ConfirmedError::OutstandingLimit(4))
        )))
    ));
    assert_eq!(client.pending_count(), 4);
    assert_eq!(client.pending_operation(4), None);
}

#[test]
fn lower_admission_failure_commits_neither_registry() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    while left.queue_data::<Infallible>(&[0xa3, 0]).is_ok() {}
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    assert!(matches!(
        client.queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::Runner(BorrowedMmsRunnerError::Acse(_)))
    ));
    assert_eq!(client.pending_count(), 0);
    drop(drain_acse(client.acse_mut(), 1));
    client
        .queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    assert_eq!(client.pending_operation(0), Some(MmsOperation::Identify));
    client.cancel::<Infallible>(0).unwrap();
    client.queue_conclude::<Infallible>().unwrap();
    let (_, storage) = client.into_parts();
    assert_eq!(storage[0], MmsOperationSlot::EMPTY); // successful ID zero/Identify equals initial bytes
}

#[test]
fn release_refusal_preserves_operations_and_accepted_release_clears_them() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    client
        .queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    for reason in [
        super::ReleaseResponseReason::NotFinished,
        super::ReleaseResponseReason::Normal,
    ] {
        client
            .begin_release::<Infallible>(super::release_request())
            .unwrap();
        let mut wire = drain_acse(client.acse_mut(), 1);
        assert!(matches!(
            super::event(&mut right, &mut wire),
            BorrowedMmsEvent::ReleaseRequested(_)
        ));
        right
            .respond_release::<Infallible>(super::release_response(reason))
            .unwrap();
        let mut wire = drain(&mut right, 1);
        let event = typed_event(&mut client, &mut wire);
        if reason == super::ReleaseResponseReason::NotFinished {
            assert!(matches!(event, BorrowedMmsEvent::ReleaseRefused(_)));
            assert_eq!(client.pending_operation(0), Some(MmsOperation::Identify));
            assert_eq!(client.phase(), MmsPhase::Associated);
        } else {
            assert!(matches!(event, BorrowedMmsEvent::Released(_)));
            assert_eq!(client.pending_count(), 0);
            assert_eq!(client.phase(), MmsPhase::Closed);
        }
    }
}

#[test]
fn local_abort_admission_failure_preserves_original_operation() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    client
        .queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    while client
        .acse_mut()
        .queue_data::<Infallible>(&[0xa3, 0])
        .is_ok()
    {}
    assert!(client.abort::<Infallible>(abort()).is_err());
    assert_eq!(client.pending_operation(0), Some(MmsOperation::Identify));
    assert_eq!(client.phase(), MmsPhase::Associated);
    drop(drain_acse(client.acse_mut(), 1));
    client.abort::<Infallible>(abort()).unwrap();
    assert_eq!(client.pending_count(), 0);
    assert_eq!(client.phase(), MmsPhase::Aborted);
}

#[test]
fn unsolicited_report_between_confirmed_requests_preserves_metadata_and_deadlines() {
    use openiec61850_mms::variable_access::information_report::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    client
        .queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let values = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
    let report = BorrowedInformationReport {
        variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
        results: BorrowedAccessResults::from_slice(&values),
    };
    right
        .queue_information_report::<Infallible>(report, InformationReportLimits::default())
        .unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        typed_event(&mut client, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert!(
        client
            .accept_information_report::<Infallible>(InformationReportLimits {
                max_pdu_size: 1,
                ..InformationReportLimits::default()
            })
            .is_err()
    );
    assert_eq!(client.pending_operation(0), Some(MmsOperation::Identify));
    assert!(
        client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .is_err()
    );
    assert_eq!(
        client
            .accept_information_report::<Infallible>(InformationReportLimits::default())
            .unwrap(),
        report
    );
    assert_eq!(client.pending_count(), 1);
    let mut expired = [99];
    assert_eq!(
        client.expire_into::<Infallible>(50, &mut expired).unwrap(),
        1
    );
    assert_eq!(expired, [0]);
    assert_eq!(client.pending_count(), 0);
}

#[test]
fn request_derived_read_contract_rejects_wrong_service_count_and_quotas() {
    for mms in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (client(&mut ls, &mut lu, mms), server(&mut rs, &mut ru, mms));
        connect(&mut left, &mut right, true);
        let mut slots = [MmsOperationSlot::EMPTY; 1];
        let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
        {
            let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
            client
                .queue::<Infallible>(0, 50, read(&names), VariableAccessLimits::default())
                .unwrap();
        }
        drop(drain_acse(client.acse_mut(), 1));
        reply(&mut right, &mut client, &[0xa1, 5, 2, 1, 0, 0x8b, 0]);
        assert!(matches!(
            client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
            Err(TypedMmsClientError::UnexpectedService {
                invoke_id: 0,
                expected: MmsOperation::Read {
                    expected_count: Some(2)
                },
                ..
            })
        ));
        reply(
            &mut right,
            &mut client,
            &[0xa1, 10, 2, 1, 0, 0xa4, 5, 0xa1, 3, 0x85, 1, 7],
        );
        assert!(matches!(
            client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
            Err(TypedMmsClientError::Runner(
                BorrowedMmsRunnerError::VariableAccess(VariableAccessError::ResultCountMismatch {
                    expected: 2,
                    actual: 1
                })
            ))
        ));
        reply(
            &mut right,
            &mut client,
            &[
                0xa1, 13, 2, 1, 0, 0xa4, 8, 0xa1, 6, 0x83, 1, 0xff, 0x91, 1, 0,
            ],
        );
        assert!(matches!(
            client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
            Err(TypedMmsClientError::Runner(
                BorrowedMmsRunnerError::VariableAccess(VariableAccessError::Data(
                    DataError::InvalidUtcTime
                ))
            ))
        ));
        let children = [BorrowedData::Integer(42)];
        let values = [
            BorrowedAccessResult::Success(BorrowedData::Structure(BorrowedDataValues::from_slice(
                &children,
            ))),
            BorrowedAccessResult::Failure(3),
        ];
        let mut out = [0; 128];
        let length =
            encode_read_response_into(0, BorrowedAccessResults::from_slice(&values), &mut out)
                .unwrap();
        reply(&mut right, &mut client, &out[..length]);
        let strict = MmsResponseLimits {
            variables: VariableAccessLimits {
                data: DataLimits {
                    max_depth: 0,
                    ..DataLimits::default()
                },
                ..VariableAccessLimits::default()
            },
            ..MmsResponseLimits::default()
        };
        assert!(client.accept_response::<Infallible>(1, strict).is_err());
        assert_eq!(
            client.pending_operation(0),
            Some(MmsOperation::Read {
                expected_count: Some(2)
            })
        );
        let response = client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap();
        assert_eq!(response.invoke_id, 0);
        let BorrowedMmsResponseValue::Read(page) = response.value else {
            panic!()
        };
        assert_eq!(page, BorrowedAccessResults::from_slice(&values));
        assert_eq!(client.pending_count(), 0);
        assert_eq!(
            client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
            Err(TypedMmsClientError::UnknownInvokeId(0))
        );
        client.queue_conclude::<Infallible>().unwrap();
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One transport lifecycle verifies sorted flag retention, quota retry and slot reuse"
)]
fn read_specification_contract_survives_out_of_order_retirement_and_quota_retry() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    {
        let names = [ObjectName::VmdSpecific(b"x")];
        client
            .queue::<Infallible>(
                9,
                50,
                BorrowedMmsRequest::Read(BorrowedReadRequest {
                    specification_with_result: true,
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&names),
                    ),
                }),
                VariableAccessLimits::default(),
            )
            .unwrap();
        drop(drain_acse(client.acse_mut(), 1));
        client
            .queue::<Infallible>(3, 50, read(&names), VariableAccessLimits::default())
            .unwrap();
        drop(drain_acse(client.acse_mut(), 1));
    }
    let results = [BorrowedAccessResult::Success(BorrowedData::Integer(7))];
    let mut output = [0; 128];
    let n = encode_read_response_into(9, BorrowedAccessResults::from_slice(&results), &mut output)
        .unwrap();
    reply(&mut right, &mut client, &output[..n]);
    assert!(matches!(
        client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
        Err(TypedMmsClientError::Runner(
            BorrowedMmsRunnerError::VariableAccess(VariableAccessError::MissingField(
                "requested Read specification"
            ))
        ))
    ));
    assert_eq!(client.pending_count(), 2);
    let n = encode_read_response_into(3, BorrowedAccessResults::from_slice(&results), &mut output)
        .unwrap();
    reply(&mut right, &mut client, &output[..n]);
    let response = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(response.invoke_id, 3);
    assert_eq!(response.read_specification, None);
    assert_eq!(client.pending_count(), 1);
    // Moving the sorted registry must preserve the surviving operation's presence contract.
    let n = encode_read_response_into(9, BorrowedAccessResults::from_slice(&results), &mut output)
        .unwrap();
    reply(&mut right, &mut client, &output[..n]);
    assert!(
        client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .is_err()
    );
    assert_eq!(client.pending_count(), 1);
    let names = [ObjectName::VmdSpecific(b"x")];
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let n = encode_read_response_with_specification_into(
        9,
        BorrowedReadResponse {
            variables: Some(variables),
            results: BorrowedAccessResults::from_slice(&results),
        },
        VariableAccessLimits::default(),
        &mut output,
    )
    .unwrap();
    reply(&mut right, &mut client, &output[..n]);
    let tight = MmsResponseLimits {
        variables: VariableAccessLimits {
            max_identifier_length: 0,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(client.accept_response::<Infallible>(1, tight).is_err());
    assert_eq!(client.pending_count(), 1);
    let response = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(response.read_specification, Some(variables));
    assert_eq!(
        response.value,
        BorrowedMmsResponseValue::Read(BorrowedAccessResults::from_slice(&results))
    );
    assert_eq!(client.pending_count(), 0);
    // Reusing the same slot for a result-only request must clear the old flag.
    client
        .queue::<Infallible>(9, 50, read(&names), VariableAccessLimits::default())
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let n = encode_read_response_into(9, BorrowedAccessResults::from_slice(&results), &mut output)
        .unwrap();
    reply(&mut right, &mut client, &output[..n]);
    assert_eq!(
        client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap()
            .read_specification,
        None
    );
    client.queue_conclude::<Infallible>().unwrap();
}

#[test]
fn negative_read_bypasses_specification_contract_and_unsolicited_specification_is_retained() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let names = [ObjectName::VmdSpecific(b"x")];
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    client
        .queue::<Infallible>(
            7,
            50,
            BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: true,
                variables,
            }),
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let mut output = [0; 128];
    let n = encode_reject_into(
        RejectPdu {
            original_invoke_id: Some(7),
            reason: RejectReason {
                pdu_type: 1,
                value: 0,
            },
        },
        &mut output,
    )
    .unwrap();
    reply(&mut right, &mut client, &output[..n]);
    let response = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert!(matches!(
        response.value,
        BorrowedMmsResponseValue::Negative(_)
    ));
    assert_eq!(response.read_specification, None);
    assert_eq!(client.pending_count(), 0);
    client
        .queue::<Infallible>(7, 50, read(&names), VariableAccessLimits::default())
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let values = [BorrowedAccessResult::Failure(3)];
    let n = encode_read_response_with_specification_into(
        7,
        BorrowedReadResponse {
            variables: Some(variables),
            results: BorrowedAccessResults::from_slice(&values),
        },
        VariableAccessLimits::default(),
        &mut output,
    )
    .unwrap();
    reply(&mut right, &mut client, &output[..n]);
    let response = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(response.read_specification, Some(variables));
    assert_eq!(client.pending_count(), 0);
    client.queue_conclude::<Infallible>().unwrap();
}

#[test]
fn named_list_write_count_is_saved_from_values_and_unknown_id_preserves_it() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    {
        let values = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
        let request = BorrowedWriteRequest {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"ds")),
            values: BorrowedDataValues::from_slice(&values),
        };
        client
            .queue::<Infallible>(
                7,
                50,
                BorrowedMmsRequest::Write(request),
                VariableAccessLimits::default(),
            )
            .unwrap();
    }
    drop(drain_acse(client.acse_mut(), 1));
    let mut out = [0; 64];
    let length = encode_write_response_into(8, &[WriteResult::Success; 2], &mut out).unwrap();
    reply(&mut right, &mut client, &out[..length]);
    assert_eq!(
        client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
        Err(TypedMmsClientError::UnknownInvokeId(8))
    );
    let length = encode_write_response_into(7, &[WriteResult::Success], &mut out).unwrap();
    reply(&mut right, &mut client, &out[..length]);
    assert!(matches!(
        client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
        Err(TypedMmsClientError::Runner(
            BorrowedMmsRunnerError::VariableAccess(VariableAccessError::ResultCountMismatch {
                expected: 2,
                actual: 1
            })
        ))
    ));
    assert_eq!(
        client.pending_operation(7),
        Some(MmsOperation::Write { expected_count: 2 })
    );
    let length = encode_write_response_into(7, &[WriteResult::Success; 2], &mut out).unwrap();
    reply(&mut right, &mut client, &out[..length]);
    let response = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert!(matches!(response.value, BorrowedMmsResponseValue::Write(page) if page.len() == 2));
    assert_eq!(client.pending_count(), 0);
}

#[test]
fn sorted_expiry_is_atomic_and_valid_late_reply_retires_both_registries() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 4];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    for id in [9, 0, 7] {
        client
            .queue::<Infallible>(
                id,
                50,
                BorrowedMmsRequest::Status(false),
                VariableAccessLimits::default(),
            )
            .unwrap();
        drop(drain_acse(client.acse_mut(), 1));
    }
    let mut output = [0xa5; 4];
    assert!(
        client
            .expire_into::<Infallible>(50, &mut output[..2])
            .is_err()
    );
    assert_eq!(output, [0xa5; 4]);
    assert_eq!(client.pending_count(), 3);
    assert_eq!(
        client.expire_into::<Infallible>(50, &mut output).unwrap(),
        3
    );
    assert_eq!(output, [0, 7, 9, 0xa5]);
    assert_eq!(client.pending_count(), 0);
    client
        .queue::<Infallible>(
            7,
            50,
            BorrowedMmsRequest::Status(false),
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let mut out = [0; 128];
    let response = StatusResponse {
        logical: LogicalStatus::StateChangesAllowed,
        physical: PhysicalStatus::Operational,
        local_detail: None,
    };
    let length = encode_status_response_into(7, response, &mut out).unwrap();
    reply(&mut right, &mut client, &out[..length]);
    assert_eq!(
        client.accept_response::<Infallible>(50, MmsResponseLimits::default()),
        Err(TypedMmsClientError::Runner(BorrowedMmsRunnerError::Client(
            AssociationError::Confirmed(ConfirmedError::DeadlineElapsed(7))
        )))
    );
    assert_eq!(client.pending_operation(7), None);
    client.queue_conclude::<Infallible>().unwrap();
}

#[test]
fn confirmed_error_reject_and_abort_preserve_original_operation_until_completion() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let error = openiec61850_mms::error_pdu::ServiceError {
        error_class: ErrorClass { class: 7, value: 3 },
        additional_code: None,
        additional_description: Some(b"denied"),
        service_specific_information: None,
    };
    for rejected in [false, true] {
        client
            .queue::<Infallible>(
                3,
                50,
                BorrowedMmsRequest::GetNamedVariableListAttributes(ObjectName::VmdSpecific(b"ds")),
                VariableAccessLimits::default(),
            )
            .unwrap();
        drop(drain_acse(client.acse_mut(), 1));
        let mut out = [0; 128];
        let length = if rejected {
            encode_reject_into(
                RejectPdu {
                    original_invoke_id: Some(3),
                    reason: RejectReason {
                        pdu_type: 1,
                        value: 0,
                    },
                },
                &mut out,
            )
            .unwrap()
        } else {
            encode_confirmed_error_into(
                ConfirmedErrorPdu {
                    invoke_id: 3,
                    modifier_position: None,
                    service_error: error,
                },
                ErrorPduLimits::default(),
                &mut out,
            )
            .unwrap()
        };
        reply(&mut right, &mut client, &out[..length]);
        let response = client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap();
        assert_eq!(
            response.operation,
            MmsOperation::GetNamedVariableListAttributes
        );
        assert!(matches!(
            response.value,
            BorrowedMmsResponseValue::Negative(_)
        ));
        assert_eq!(client.pending_count(), 0);
    }
    client
        .queue::<Infallible>(
            3,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    right.abort::<Infallible>(abort()).unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        typed_event(&mut client, &mut wire),
        BorrowedMmsEvent::Aborted(_)
    ));
    assert_eq!(client.pending_count(), 0);
    assert_eq!(client.pending_operation(3), None);
}

fn service_response(id: u32, operation: MmsOperation, output: &mut [u8]) -> usize {
    let names = [ObjectName::VmdSpecific(b"x")];
    match operation {
        MmsOperation::Raw { service } => encode_confirmed_response_into(
            ConfirmedPdu {
                invoke_id: id,
                service: ConfirmedService {
                    tag_number: service,
                    constructed: false,
                    contents: b"opaque",
                },
            },
            output,
        )
        .unwrap(),
        MmsOperation::ReadJournal => openiec61850_mms::journal::encode_read_journal_response_into(
            id,
            &[],
            false,
            openiec61850_mms::journal::JournalLimits::default(),
            output,
        )
        .unwrap(),
        MmsOperation::File(operation) => file_service_response(id, operation, output),
        MmsOperation::Identify => encode_identify_response_into(
            id,
            IdentifyResponse {
                vendor_name: b"v",
                model_name: b"m",
                revision: b"r",
            },
            output,
        )
        .unwrap(),
        MmsOperation::Status => encode_status_response_into(
            id,
            StatusResponse {
                logical: LogicalStatus::StateChangesAllowed,
                physical: PhysicalStatus::Operational,
                local_detail: None,
            },
            output,
        )
        .unwrap(),
        MmsOperation::GetNameList => {
            encode_get_name_list_response_into(id, &[&b"x"[..]], false, output).unwrap()
        }
        MmsOperation::Read { .. } => encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Failure(3)]),
            output,
        )
        .unwrap(),
        MmsOperation::Write { .. } => {
            encode_write_response_into(id, &[WriteResult::Success], output).unwrap()
        }
        MmsOperation::GetVariableAccessAttributes => {
            use openiec61850_mms::variable_access::type_description::*;
            let node = BorrowedTypeDescription::Boolean;
            encode_response_into(
                id,
                BorrowedVariableAttributes {
                    deletable: false,
                    description: BorrowedType::from_node(&node),
                },
                TypeLimits::default(),
                output,
            )
            .unwrap()
        }
        MmsOperation::DefineNamedVariableList => {
            encode_define_named_variable_list_response_into(id, output).unwrap()
        }
        MmsOperation::GetNamedVariableListAttributes => {
            encode_get_named_variable_list_attributes_response_into(
                id,
                BorrowedNamedVariableListAttributes {
                    deletable: true,
                    variables: BorrowedVariables::from_names(&names),
                },
                VariableAccessLimits::default(),
                output,
            )
            .unwrap()
        }
        MmsOperation::DeleteNamedVariableList => encode_delete_named_variable_list_response_into(
            id,
            DeleteNamedVariableListResponse {
                number_matched: 1,
                number_deleted: 1,
            },
            output,
        )
        .unwrap(),
    }
}

#[test]
fn variable_type_discovery_validates_complete_tree_before_retirement() {
    use openiec61850_mms::variable_access::type_description::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    client
        .queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::GetVariableAccessAttributes {
                name: ObjectName::VmdSpecific(b"x"),
                limits: TypeLimits::default(),
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
    let mut wire = drain_acse(client.acse_mut(), 1);
    let BorrowedMmsEvent::Data(bytes) = super::event(&mut right, &mut wire) else {
        panic!()
    };
    assert_eq!(
        decode_request(bytes, TypeLimits::default()).unwrap(),
        (0, ObjectName::VmdSpecific(b"x"))
    );
    let leaf = BorrowedTypeDescription::Unsigned(32);
    let array = BorrowedTypeDescription::Array {
        count: u32::MAX,
        element: BorrowedType::from_node(&leaf),
    };
    let mut output = [0; 128];
    let length = encode_response_into(
        0,
        BorrowedVariableAttributes {
            deletable: true,
            description: BorrowedType::from_node(&array),
        },
        TypeLimits::default(),
        &mut output,
    )
    .unwrap();
    reply(&mut right, &mut client, &output[..length]);
    assert!(
        client
            .accept_response::<Infallible>(
                1,
                MmsResponseLimits {
                    types: TypeLimits {
                        max_nodes: 1,
                        ..TypeLimits::default()
                    },
                    ..MmsResponseLimits::default()
                }
            )
            .is_err()
    );
    assert_eq!(
        client.pending_operation(0),
        Some(MmsOperation::GetVariableAccessAttributes)
    );
    let response = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    let BorrowedMmsResponseValue::VariableAccessAttributes(attributes) = response.value else {
        panic!()
    };
    assert!(attributes.deletable);
    assert_eq!(attributes.description.node(), array);
    assert_eq!(client.pending_count(), 0);
    client.queue_conclude::<Infallible>().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One complete out-of-order lifecycle covers every supported service"
)]
fn all_service_decoders_route_out_of_order_by_original_operation() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 4];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let names = [ObjectName::VmdSpecific(b"x")];
    let values = [BorrowedData::Integer(7)];
    let file_components = [&b"x"[..]];
    let file_name = openiec61850_mms::file_service::BorrowedFileName::from_slice(&file_components);
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let requests = [
        BorrowedMmsRequest::Identify,
        BorrowedMmsRequest::Status(false),
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Open {
                name: file_name,
                position: 0,
            },
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Read(7),
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Close(7),
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Obtain {
                source: file_name,
                destination: file_name,
            },
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Rename {
                current: file_name,
                new: file_name,
            },
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Delete(file_name),
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Directory {
                specification: None,
                after: None,
            },
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::GetVariableAccessAttributes {
            name: names[0],
            limits: openiec61850_mms::variable_access::type_description::TypeLimits::default(),
        },
        BorrowedMmsRequest::GetNameList(GetNameListRequest {
            object_class: ObjectClass::NamedVariable,
            object_scope: ObjectScope::VmdSpecific,
            continue_after: None,
        }),
        read(&names),
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables,
            values: BorrowedDataValues::from_slice(&values),
        }),
        BorrowedMmsRequest::DefineNamedVariableList(BorrowedNamedVariableList {
            name: names[0],
            variables: BorrowedVariables::from_names(&names),
        }),
        BorrowedMmsRequest::GetNamedVariableListAttributes(names[0]),
        BorrowedMmsRequest::DeleteNamedVariableList(BorrowedDeleteNamedVariableListRequest {
            names: BorrowedObjectNames::from_slice(&names),
            ..BorrowedDeleteNamedVariableListRequest::default()
        }),
        BorrowedMmsRequest::Raw(ConfirmedService {
            tag_number: 55,
            constructed: true,
            contents: b"request",
        }),
    ];
    for requests in requests.chunks(4) {
        for (index, request) in requests.iter().copied().enumerate() {
            let id = u32::try_from(index).unwrap();
            client
                .queue::<Infallible>(id, 50, request, VariableAccessLimits::default())
                .unwrap();
            let mut wire = drain_acse(client.acse_mut(), 1);
            let BorrowedMmsEvent::Data(bytes) = super::event(&mut right, &mut wire) else {
                panic!()
            };
            assert_eq!(decode_confirmed_request(bytes).unwrap().invoke_id, id);
        }
        for (index, request) in requests.iter().copied().enumerate().rev() {
            let id = u32::try_from(index).unwrap();
            let mut out = [0; 128];
            let length = service_response(id, request.operation(), &mut out);
            reply(&mut right, &mut client, &out[..length]);
            let response = client
                .accept_response::<Infallible>(1, MmsResponseLimits::default())
                .unwrap();
            assert_eq!(response.operation, request.operation());
            assert_eq!(response.invoke_id, id);
            assert!(matches!(
                (response.operation, response.value),
                (MmsOperation::Raw { .. }, BorrowedMmsResponseValue::Raw(_))
                    | (MmsOperation::File(_), BorrowedMmsResponseValue::File(_))
                    | (
                        MmsOperation::Identify,
                        BorrowedMmsResponseValue::Identify(_)
                    )
                    | (MmsOperation::Status, BorrowedMmsResponseValue::Status(_))
                    | (
                        MmsOperation::GetNameList,
                        BorrowedMmsResponseValue::GetNameList(_)
                    )
                    | (MmsOperation::Read { .. }, BorrowedMmsResponseValue::Read(_))
                    | (
                        MmsOperation::GetVariableAccessAttributes,
                        BorrowedMmsResponseValue::VariableAccessAttributes(_)
                    )
                    | (
                        MmsOperation::Write { .. },
                        BorrowedMmsResponseValue::Write(_)
                    )
                    | (
                        MmsOperation::DefineNamedVariableList,
                        BorrowedMmsResponseValue::DefinedNamedVariableList
                    )
                    | (
                        MmsOperation::GetNamedVariableListAttributes,
                        BorrowedMmsResponseValue::NamedVariableListAttributes(_)
                    )
                    | (
                        MmsOperation::DeleteNamedVariableList,
                        BorrowedMmsResponseValue::DeletedNamedVariableList(_)
                    )
            ));
        }
        assert_eq!(client.pending_count(), 0);
    }
    client.queue_conclude::<Infallible>().unwrap();
}

fn file_service_response(
    id: u32,
    operation: openiec61850_mms::file_service::FileOperation,
    output: &mut [u8],
) -> usize {
    use openiec61850_mms::file_service::*;
    let value = match operation {
        FileOperation::Open => BorrowedFileResponse::Open(FileOpenResponse {
            frsm_id: 7,
            attributes: FileAttributes {
                size: 1,
                last_modified: None,
            },
        }),
        FileOperation::Read => BorrowedFileResponse::Read(FileReadResponse {
            data: b"x",
            more_follows: false,
        }),
        FileOperation::Close => BorrowedFileResponse::Closed,
        FileOperation::Obtain => BorrowedFileResponse::Obtained,
        FileOperation::Rename => BorrowedFileResponse::Renamed,
        FileOperation::Delete => BorrowedFileResponse::Deleted,
        FileOperation::Directory => {
            BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
                entries: BorrowedDirectoryEntries::from_slice(&[]),
                more_follows: false,
            })
        }
    };
    encode_file_response_into(id, value, FileLimits::default(), output).unwrap()
}

#[test]
fn file_response_service_and_chunk_quotas_preserve_original_operation() {
    use openiec61850_mms::file_service::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    client
        .queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::File {
                request: BorrowedFileRequest::Read(7),
                limits: FileLimits::default(),
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
    let mut wire = drain_acse(client.acse_mut(), 1);
    let BorrowedMmsEvent::Data(bytes) = super::event(&mut right, &mut wire) else {
        panic!()
    };
    assert_eq!(
        decode_file_request_borrowed(bytes, FileLimits::default()).unwrap(),
        (0, BorrowedFileRequest::Read(7))
    );
    let mut output = [0; 128];
    let length = encode_file_response_into(
        0,
        BorrowedFileResponse::Closed,
        FileLimits::default(),
        &mut output,
    )
    .unwrap();
    reply(&mut right, &mut client, &output[..length]);
    assert!(matches!(
        client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
        Err(TypedMmsClientError::UnexpectedService { .. })
    ));
    assert_eq!(
        client.pending_operation(0),
        Some(MmsOperation::File(FileOperation::Read))
    );
    let length = encode_file_response_into(
        0,
        BorrowedFileResponse::Read(FileReadResponse {
            data: b"abc",
            more_follows: false,
        }),
        FileLimits::default(),
        &mut output,
    )
    .unwrap();
    reply(&mut right, &mut client, &output[..length]);
    assert!(
        client
            .accept_response::<Infallible>(
                1,
                MmsResponseLimits {
                    files: FileLimits {
                        max_read_size: 2,
                        ..FileLimits::default()
                    },
                    ..MmsResponseLimits::default()
                }
            )
            .is_err()
    );
    assert_eq!(client.pending_count(), 1);
    let response = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(
        response.value,
        BorrowedMmsResponseValue::File(BorrowedFileResponse::Read(FileReadResponse {
            data: b"abc",
            more_follows: false
        }))
    );
    assert_eq!(client.pending_count(), 0);
    client.queue_conclude::<Infallible>().unwrap();
}

#[test]
fn reverse_file_reply_does_not_complete_same_id_obtain_request() {
    use openiec61850_mms::file_service::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let components = [&b"x.cid"[..]];
    let name = BorrowedFileName::from_slice(&components);
    client
        .queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::File {
                request: BorrowedFileRequest::Obtain {
                    source: name,
                    destination: name,
                },
                limits: FileLimits::default(),
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
    let mut wire = drain_acse(client.acse_mut(), 1);
    assert!(matches!(
        super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    let mut output = [0; 128];
    let length = encode_file_request_into(
        0,
        BorrowedFileRequest::Open { name, position: 0 },
        FileLimits::default(),
        &mut output,
    )
    .unwrap();
    right.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(&mut right, 1);
    let BorrowedMmsEvent::Data(bytes) = typed_event(&mut client, &mut wire) else {
        panic!()
    };
    assert_eq!(
        decode_file_request_borrowed(bytes, FileLimits::default()).unwrap(),
        (0, BorrowedFileRequest::Open { name, position: 0 })
    );
    let response = BorrowedFileResponse::Open(FileOpenResponse {
        frsm_id: 7,
        attributes: FileAttributes {
            size: 3,
            last_modified: None,
        },
    });
    // Saturate lower admission: failed reply must not affect the original transfer request.
    while client
        .acse_mut()
        .queue_data::<Infallible>(&[0xa3, 0])
        .is_ok()
    {}
    assert!(
        client
            .queue_file_response::<Infallible>(0, response, FileLimits::default())
            .is_err()
    );
    assert_eq!(
        client.pending_operation(0),
        Some(MmsOperation::File(FileOperation::Obtain))
    );
    drop(drain_acse(client.acse_mut(), 1));
    client
        .queue_file_response::<Infallible>(0, response, FileLimits::default())
        .unwrap();
    let mut wire = drain_acse(client.acse_mut(), 1);
    let BorrowedMmsEvent::Data(bytes) = super::event(&mut right, &mut wire) else {
        panic!()
    };
    assert_eq!(
        decode_file_response_borrowed(bytes, FileLimits::default()).unwrap(),
        (0, response)
    );
    assert_eq!(client.pending_count(), 1);
    let length = encode_file_response_into(
        0,
        BorrowedFileResponse::Obtained,
        FileLimits::default(),
        &mut output,
    )
    .unwrap();
    reply(&mut right, &mut client, &output[..length]);
    assert_eq!(
        client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap()
            .value,
        BorrowedMmsResponseValue::File(BorrowedFileResponse::Obtained)
    );
    assert_eq!(client.pending_count(), 0);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Complete journal wire/quota/expiry lifecycle in one shared transport fixture"
)]
fn journal_page_validation_retry_and_expired_reply_keep_correlation_consistent() {
    use openiec61850_mms::journal::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let limits = JournalLimits::default();
    let query = BorrowedJournalQuery {
        name: ObjectName::VmdSpecific(b"log"),
        start: None,
        stop: None,
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: None,
    };
    // Invalid encoding must not commit either registry.
    assert!(
        client
            .queue::<Infallible>(
                7,
                50,
                BorrowedMmsRequest::ReadJournal {
                    query: BorrowedJournalQuery {
                        stop: Some(JournalStop::Entries(0)),
                        ..query
                    },
                    limits
                },
                VariableAccessLimits::default()
            )
            .is_err()
    );
    assert_eq!(client.pending_count(), 0);
    for id in [7, 8] {
        client
            .queue::<Infallible>(
                id,
                50,
                BorrowedMmsRequest::ReadJournal { query, limits },
                VariableAccessLimits::default(),
            )
            .unwrap();
        let mut wire = drain_acse(client.acse_mut(), 1);
        let BorrowedMmsEvent::Data(bytes) = super::event(&mut right, &mut wire) else {
            panic!()
        };
        assert_eq!(
            decode_read_journal_request_borrowed(bytes, limits).unwrap(),
            (id, query)
        );
    }
    let pairs = [(&b"x"[..], &b"\x83\x01\xff"[..])];
    let entries = [BorrowedJournalDataEntry {
        entry_id: b"id",
        time: &[0, 0, 0, 1],
        variables: BorrowedJournalEncodedVariables::from_slice(&pairs),
    }];
    // Responder adapter uses caller storage; send later operation first.
    right
        .queue_read_journal_response::<Infallible>(8, &entries, true, limits)
        .unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        typed_event(&mut client, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert!(
        client
            .accept_response::<Infallible>(
                1,
                MmsResponseLimits {
                    journal: JournalLimits {
                        max_variables: 0,
                        ..limits
                    },
                    ..MmsResponseLimits::default()
                }
            )
            .is_err()
    );
    assert_eq!(client.pending_operation(8), Some(MmsOperation::ReadJournal));
    assert_eq!(client.pending_count(), 2);
    let response = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(response.operation, MmsOperation::ReadJournal);
    let BorrowedMmsResponseValue::ReadJournal(page) = response.value else {
        panic!()
    };
    assert!(page.more_follows);
    assert_eq!(page.entries.iter().next().unwrap().cursor.entry_id, b"id");
    assert_eq!(client.pending_count(), 1);
    let mut output = [0; 128];
    let length =
        encode_read_journal_response_into(7, &entries, false, limits, &mut output).unwrap();
    let last = length - 2;
    output[last] = 2; // Truncated nested Data after a valid envelope.
    reply(&mut right, &mut client, &output[..length]);
    assert!(
        client
            .accept_response::<Infallible>(50, MmsResponseLimits::default())
            .is_err()
    );
    assert_eq!(client.pending_count(), 1);
    let length =
        encode_read_journal_response_into(7, &entries, false, limits, &mut output).unwrap();
    reply(&mut right, &mut client, &output[..length]);
    assert!(matches!(
        client.accept_response::<Infallible>(50, MmsResponseLimits::default()),
        Err(TypedMmsClientError::Runner(BorrowedMmsRunnerError::Client(
            AssociationError::Confirmed(ConfirmedError::DeadlineElapsed(7))
        )))
    ));
    assert_eq!(client.pending_count(), 0);
    client.queue_conclude::<Infallible>().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "All supported service requests share one end-to-end caller-memory fixture"
)]
fn typed_server_dispatches_all_supported_services_through_caller_scratch() {
    use openiec61850_mms::server::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let names = [ObjectName::VmdSpecific(b"x")];
    let values = [BorrowedData::Integer(7)];
    let file_components = [&b"x"[..]];
    let file_name = openiec61850_mms::file_service::BorrowedFileName::from_slice(&file_components);
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let requests = [
        BorrowedMmsRequest::Identify,
        BorrowedMmsRequest::Status(false),
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Open {
                name: file_name,
                position: 0,
            },
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Read(7),
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Close(7),
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Obtain {
                source: file_name,
                destination: file_name,
            },
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Rename {
                current: file_name,
                new: file_name,
            },
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Delete(file_name),
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::File {
            request: openiec61850_mms::file_service::BorrowedFileRequest::Directory {
                specification: None,
                after: None,
            },
            limits: openiec61850_mms::file_service::FileLimits::default(),
        },
        BorrowedMmsRequest::GetVariableAccessAttributes {
            name: names[0],
            limits: openiec61850_mms::variable_access::type_description::TypeLimits::default(),
        },
        BorrowedMmsRequest::GetNameList(GetNameListRequest {
            object_class: ObjectClass::NamedVariable,
            object_scope: ObjectScope::VmdSpecific,
            continue_after: None,
        }),
        read(&names),
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables,
            values: BorrowedDataValues::from_slice(&values),
        }),
        BorrowedMmsRequest::DefineNamedVariableList(BorrowedNamedVariableList {
            name: names[0],
            variables: BorrowedVariables::from_names(&names),
        }),
        BorrowedMmsRequest::GetNamedVariableListAttributes(names[0]),
        BorrowedMmsRequest::DeleteNamedVariableList(BorrowedDeleteNamedVariableListRequest {
            names: BorrowedObjectNames::from_slice(&names),
            ..BorrowedDeleteNamedVariableListRequest::default()
        }),
        BorrowedMmsRequest::ReadJournal {
            query: openiec61850_mms::journal::BorrowedJournalQuery {
                name: names[0],
                start: None,
                stop: None,
                variables: openiec61850_mms::journal::BorrowedJournalFilters::from_slice(&[]),
                after: None,
            },
            limits: openiec61850_mms::journal::JournalLimits::default(),
        },
    ];

    let calls = core::cell::Cell::new(0);
    for (index, request) in requests.iter().copied().enumerate() {
        let id = u32::try_from(index).unwrap();
        client
            .queue::<Infallible>(id, 50, request, VariableAccessLimits::default())
            .unwrap();
        let mut wire = drain_acse(client.acse_mut(), 1);
        assert!(matches!(
            super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let mut handler = |decoded: BorrowedServerRequest<'_>, response: &mut [u8]| {
            assert_eq!(decoded.invoke_id, id);
            assert_eq!(decoded.value, request);
            calls.set(calls.get() + 1);
            Ok::<_, Infallible>(service_response(id, decoded.value.operation(), response))
        };
        let mut adapter =
            CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        assert!(matches!(
            typed_event(&mut client, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let response = client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap();
        assert_eq!(response.invoke_id, id);
        assert_eq!(response.operation, request.operation());
    }
    assert_eq!(calls.get(), requests.len());
    client.queue_conclude::<Infallible>().unwrap();
}

#[test]
fn typed_server_prepared_reply_retry_does_not_repeat_application_handler() {
    use openiec61850_mms::server::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    left.queue_identify::<Infallible>(7, 50).unwrap();
    let mut wire = drain(&mut left, 1);
    assert!(matches!(
        super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    while right
        .acse_mut()
        .queue_data::<Infallible>(&[0xa3, 0])
        .is_ok()
    {}
    let calls = core::cell::Cell::new(0);
    let mut handler = |request: BorrowedServerRequest<'_>, response: &mut [u8]| {
        calls.set(calls.get() + 1);
        assert_eq!(request.value, BorrowedMmsRequest::Identify);
        Ok::<_, Infallible>(service_response(
            request.invoke_id,
            request.value.operation(),
            response,
        ))
    };
    let mut adapter = CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
    assert!(matches!(
        right.dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter),
        Err(BorrowedMmsDispatchError::Runner(_))
    ));
    assert_eq!(calls.get(), 1);
    let saved = right.prepared_response().unwrap().to_vec();
    assert!(right.retry_prepared_response::<Infallible>().is_err());
    assert_eq!(calls.get(), 1);
    assert_eq!(right.prepared_response(), Some(saved.as_slice()));
    drop(drain(&mut right, 1));
    right.retry_prepared_response::<Infallible>().unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(right.prepared_response(), None);
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        super::event(&mut left, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    left.accept_received_identify_response::<Infallible>(1)
        .unwrap();
}

#[test]
fn application_model_value_survives_real_typed_read_write_exchange() {
    use openiec61850_mms::server::*;
    use openiec61850_mms::variable_access::type_description::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let mut storage = [0x55; 8];
    storage[..3].copy_from_slice(&[0x85, 1, 7]);
    let schema = BorrowedTypeDescription::Integer(16);
    let mut value = CallerMmsValue::attach(
        &mut storage,
        3,
        Some(BorrowedType::from_node(&schema)),
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let names = [ObjectName::VmdSpecific(b"x")];
    let new_values = [BorrowedData::Integer(128)];
    let requests = [
        read(&names),
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&new_values),
        }),
        read(&names),
    ];
    for (index, request) in requests.into_iter().enumerate() {
        let id = u32::try_from(index).unwrap();
        client
            .queue::<Infallible>(id, 50, request, VariableAccessLimits::default())
            .unwrap();
        let mut wire = drain_acse(client.acse_mut(), 1);
        assert!(matches!(
            super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let mut handler = |request: BorrowedServerRequest<'_>,
                           output: &mut [u8]|
         -> Result<usize, CallerMmsValueError> {
            match request.value {
                BorrowedMmsRequest::Read(_) => {
                    let results = [BorrowedAccessResult::Success(value.value()?)];
                    Ok(encode_read_response_into(
                        request.invoke_id,
                        BorrowedAccessResults::from_slice(&results),
                        output,
                    )?)
                }
                BorrowedMmsRequest::Write(request_value) => {
                    // Preflight response capacity before touching the model.
                    let length = encode_write_response_into(
                        request.invoke_id,
                        &[WriteResult::Success],
                        output,
                    )?;
                    value.set(request_value.values.iter().next().unwrap())?;
                    Ok(length)
                }
                _ => unreachable!(),
            }
        };
        let mut adapter =
            CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        assert!(matches!(
            typed_event(&mut client, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let reply = client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap();
        match reply.value {
            BorrowedMmsResponseValue::Read(results) => assert_eq!(
                results.iter().next().unwrap(),
                BorrowedAccessResult::Success(BorrowedData::Integer(if index == 0 {
                    7
                } else {
                    128
                }))
            ),
            BorrowedMmsResponseValue::Write(results) => {
                assert_eq!(results.iter().next(), Some(WriteResult::Success));
            }
            _ => panic!(),
        }
    }
    let (storage, length) = value.into_storage();
    assert_eq!(length, 4);
    assert_eq!(&storage[..4], &[0x85, 2, 0, 128]);
    assert_eq!(&storage[4..], &[0x55; 4]);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Complete named-model Read/Write/Read lifecycle with two independent caller buffers"
)]
fn named_caller_model_round_trips_two_value_atomic_write() {
    use openiec61850_mms::server::*;
    struct Permit;
    impl CallerMmsAccessPolicy for Permit {
        fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
            true
        }
        fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
            true
        }
    }
    for profile in 0..5 {
        let selected = profile != 0;
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut slots = [MmsOperationSlot::EMPTY; 1];
        let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
        let names = [
            ObjectName::VmdSpecific(b"a"),
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"b",
            },
        ];
        let initial = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
        let (mut a, mut b) = ([0x55; 16], [0x55; 16]);
        let initial_arrays = [
            BorrowedData::Array(BorrowedDataValues::from_slice(&initial[..1])),
            BorrowedData::Array(BorrowedDataValues::from_slice(&initial[1..])),
        ];
        let stored = |index| match profile {
            0 => initial[index],
            3 => BorrowedData::Array(BorrowedDataValues::from_slice(
                &initial_arrays[index..=index],
            )),
            _ => initial_arrays[index],
        };
        let a_length = encode_data_into(stored(0), &mut a).unwrap();
        let b_length = encode_data_into(stored(1), &mut b).unwrap();
        let a = CallerMmsValue::attach(
            &mut a,
            a_length,
            None,
            DataLimits::default(),
            openiec61850_mms::variable_access::type_description::TypeLimits::default(),
        )
        .unwrap();
        let b = CallerMmsValue::attach(
            &mut b,
            b_length,
            None,
            DataLimits::default(),
            openiec61850_mms::variable_access::type_description::TypeLimits::default(),
        )
        .unwrap();
        let mut rows = [
            CallerMmsVariable::new(names[0], a, true),
            CallerMmsVariable::new(names[1], b, true),
        ];
        let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
        let mut policy = Permit;
        let mut journal_bytes = [0x66; 256];
        let mut journal_slots = [openiec61850_mms::journal::CallerJournalRecordSlot::new(
            &mut journal_bytes,
        )];
        let mut journal = openiec61850_mms::journal::CallerJournalStore::attach(
            ObjectName::VmdSpecific(b"log"),
            &mut journal_slots,
            openiec61850_mms::journal::CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let values = [BorrowedData::Integer(128), BorrowedData::Integer(129)];
        let value_arrays = [
            BorrowedData::Array(BorrowedDataValues::from_slice(&values[..1])),
            BorrowedData::Array(BorrowedDataValues::from_slice(&values[1..])),
        ];
        let initial_structures = [
            BorrowedData::Structure(BorrowedDataValues::from_slice(&initial[..1])),
            BorrowedData::Structure(BorrowedDataValues::from_slice(&initial[1..])),
        ];
        let value_structures = [
            BorrowedData::Structure(BorrowedDataValues::from_slice(&values[..1])),
            BorrowedData::Structure(BorrowedDataValues::from_slice(&values[1..])),
        ];
        let branch_path = [AlternateAccessStep::Index(0)];
        let branches = [BorrowedAccessBranch {
            component_name: Some(b"selected"),
            path: BorrowedAccessPath::from_slice(&branch_path),
        }];
        let path = [
            AlternateAccessStep::AllElements,
            AlternateAccessStep::Index(0),
        ];
        let specifications = names.map(|name| BorrowedVariableSpecification {
            name,
            alternate_access: match profile {
                0 => None,
                1 => Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::Index(0),
                )),
                2 => Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::IndexRange {
                        low_index: 0,
                        number_of_elements: 1,
                    },
                )),
                4 => Some(BorrowedAlternateAccess::Branches(
                    BorrowedAccessBranches::from_slice(&branches),
                )),
                _ => Some(BorrowedAlternateAccess::Path(
                    BorrowedAccessPath::from_slice(&path),
                )),
            },
        });
        let variables =
            BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&specifications));
        let read = BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: false,
            variables,
        });
        let mut scratch_bytes = [[0x55; 32]; 2];
        let mut scratch = scratch_bytes
            .each_mut()
            .map(|bytes| CallerMmsWriteBuffer::new(bytes));
        let requests = [
            read,
            BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables,
                values: BorrowedDataValues::from_slice(if profile == 4 {
                    &value_structures
                } else if profile >= 2 {
                    &value_arrays
                } else {
                    &values
                }),
            }),
            read,
        ];
        for (index, request) in requests.into_iter().enumerate() {
            let id = u32::try_from(index).unwrap();
            client
                .queue::<Infallible>(id, 50, request, VariableAccessLimits::default())
                .unwrap();
            let mut wire = drain_acse(client.acse_mut(), 1);
            assert!(matches!(
                super::event(&mut right, &mut wire),
                BorrowedMmsEvent::Data(_)
            ));
            let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
                let length = match request.value {
                    BorrowedMmsRequest::Read(input) => {
                        let BorrowedVariableAccess::ListOfVariables(variables) = input.variables
                        else {
                            panic!()
                        };
                        model
                            .encode_read_response_authorized_into(
                                request.invoke_id,
                                variables,
                                CallerMmsReadLimits {
                                    allow_branch_structure: profile == 4,
                                    ..Default::default()
                                },
                                &mut policy,
                                output,
                            )
                            .unwrap()
                    }
                    BorrowedMmsRequest::Write(input) => {
                        let BorrowedVariableAccess::ListOfVariables(variables) = input.variables
                        else {
                            panic!()
                        };
                        let mut variables = variables.iter();
                        let mut values = input.values.iter();
                        let writes = [
                            CallerMmsWrite {
                                name: variables.next().unwrap().name,
                                value: values.next().unwrap(),
                            },
                            CallerMmsWrite {
                                name: variables.next().unwrap().name,
                                value: values.next().unwrap(),
                            },
                        ];
                        if !selected {
                            model.validate_writes(&writes).unwrap();
                        }
                        let length = encode_write_response_into(
                            request.invoke_id,
                            &[WriteResult::Success; 2],
                            output,
                        )
                        .unwrap();
                        let BorrowedVariableAccess::ListOfVariables(variables) = input.variables
                        else {
                            panic!()
                        };
                        model
                            .write_selected_logged_authorized_atomic(
                                variables,
                                input.values,
                                CallerMmsWriteLimits {
                                    allow_branch_structure: profile == 4,
                                    ..Default::default()
                                },
                                &mut scratch,
                                &mut journal,
                                CallerMmsJournalRecord {
                                    entry_id: b"write",
                                    time: &[0, 0, 0, 1],
                                    time_key: 1,
                                    tags: &[b"a", b"b"],
                                },
                                &mut policy,
                            )
                            .unwrap();
                        length
                    }
                    _ => unreachable!(),
                };
                Ok::<_, Infallible>(length)
            };
            let mut adapter =
                CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
            right
                .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
                .unwrap();
            let mut wire = drain(&mut right, 1);
            assert!(matches!(
                typed_event(&mut client, &mut wire),
                BorrowedMmsEvent::Data(_)
            ));
            let reply = client
                .accept_response::<Infallible>(1, MmsResponseLimits::default())
                .unwrap();
            if let BorrowedMmsResponseValue::Read(results) = reply.value {
                let expected = match (index == 0, profile) {
                    (true, 4) => initial_structures,
                    (false, 4) => value_structures,
                    (true, 2 | 3) => initial_arrays,
                    (true, _) => initial,
                    (false, 2 | 3) => value_arrays,
                    (false, _) => values,
                };
                assert!(
                    results
                        .iter()
                        .eq(expected.map(BorrowedAccessResult::Success))
                );
            } else {
                assert!(
                    matches!(reply.value, BorrowedMmsResponseValue::Write(results) if results.len() == 2)
                );
            }
        }
        for (index, name) in names.into_iter().enumerate() {
            let expected = match profile {
                0 => values[index],
                3 => BorrowedData::Array(BorrowedDataValues::from_slice(
                    &value_arrays[index..=index],
                )),
                _ => value_arrays[index],
            };
            assert_eq!(model.get(name).unwrap().value().unwrap(), expected);
        }
        assert_eq!(journal.len(), 1);
        for (variable, name) in journal.entry_at(0).unwrap().variables.iter().zip(names) {
            assert_eq!(variable.value, model.get(name).unwrap().value().unwrap());
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Complete bound Define/GetAttributes/Read/Write/Delete lifecycle in one caller-memory transport fixture"
)]
fn caller_named_list_registry_serves_bound_read_write_lifecycle_without_alloc() {
    use openiec61850_mms::server::*;
    #[derive(Default)]
    struct Policy {
        attributes: usize,
        defines: usize,
        deletes: usize,
        matches: usize,
    }
    impl CallerNamedListManagementPolicy for Policy {
        fn authorize_attributes(&mut self, request: CallerNamedListAttributesAccess<'_>) -> bool {
            assert_eq!(request.association, 42);
            assert_eq!(request.list.owner, Some(42));
            self.attributes += 1;
            true
        }
        fn authorize_define(&mut self, request: CallerNamedListDefineAccess<'_>) -> bool {
            assert_eq!(request.association, 42);
            assert_eq!(request.owner, Some(42));
            self.defines += 1;
            true
        }
        fn authorize_delete(&mut self, request: CallerNamedListDeleteAccess<'_>) -> bool {
            assert_eq!(request.association, 42);
            assert_eq!(request.response.number_deleted, 1);
            self.deletes += 1;
            true
        }
        fn authorize_delete_match(&mut self, request: CallerNamedListDeleteMatch<'_>) -> bool {
            assert_eq!(request.association, 42);
            assert_eq!(request.list.owner, Some(42));
            self.matches += 1;
            true
        }
    }
    impl CallerMmsAccessPolicy for Policy {
        fn authorize_named_list(&mut self, request: CallerMmsNamedListAccess<'_>) -> bool {
            assert_eq!(request.association, 42);
            true
        }
        fn authorize_batch(&mut self, request: CallerMmsAccessBatch<'_>) -> bool {
            assert_eq!(request.variables.len(), 1);
            true
        }
        fn authorize_member(&mut self, request: CallerMmsAccessRequest<'_>) -> bool {
            assert_eq!(request.index, 0);
            true
        }
    }
    let mut policy = Policy::default();
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut metadata = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut metadata).unwrap();
    let mut bytes = [0x55; 128];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    let members = [ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"MMXU1$MX$A",
    }];
    let mut value_bytes = [0x85, 1, 1, 0x55];
    let value = CallerMmsValue::attach(
        &mut value_bytes,
        3,
        None,
        DataLimits::default(),
        openiec61850_mms::variable_access::type_description::TypeLimits::default(),
    )
    .unwrap();
    let mut rows = [CallerMmsVariable::new(members[0], value, true)];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let values = [BorrowedData::Integer(7)];
    let named_read = BorrowedMmsRequest::Read(BorrowedReadRequest {
        specification_with_result: true,
        variables: BorrowedVariableAccess::VariableListName(ObjectName::AssociationSpecific(
            b"measurements",
        )),
    });
    let name = ObjectName::AssociationSpecific(b"measurements");
    let targets = [name];
    let definition = BorrowedNamedVariableList {
        name,
        variables: BorrowedVariables::from_names(&members),
    };
    let requests = [
        BorrowedMmsRequest::DefineNamedVariableList(definition),
        BorrowedMmsRequest::GetNamedVariableListAttributes(name),
        named_read,
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables: BorrowedVariableAccess::VariableListName(name),
            values: BorrowedDataValues::from_slice(&values),
        }),
        named_read,
        BorrowedMmsRequest::DeleteNamedVariableList(BorrowedDeleteNamedVariableListRequest {
            names: BorrowedObjectNames::from_slice(&targets),
            ..BorrowedDeleteNamedVariableListRequest::default()
        }),
    ];
    let mut candidate = [0; 32];
    let mut write_scratch = [CallerMmsWriteBuffer::new(&mut candidate)];
    let mut write_results = [WriteResult::Failure(3)];
    let mut services = CallerMmsLocalDataServices::new(
        &mut model,
        &mut registry,
        42,
        &mut policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut write_scratch,
            write_results: &mut write_results,
        },
        CallerMmsDataServiceLimits::default(),
    )
    .unwrap();
    for (index, request) in requests.into_iter().enumerate() {
        let id = u32::try_from(index).unwrap();
        client
            .queue::<Infallible>(id, 50, request, VariableAccessLimits::default())
            .unwrap();
        let mut wire = drain_acse(client.acse_mut(), 1);
        assert!(matches!(
            super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        if matches!(index, 0 | 2 | 3 | 4 | 5) {
            let error = {
                let mut adapter = services.adapter();
                right.dispatch_received_pdu::<Infallible, _>(&mut [0; 1], &mut adapter)
            };
            assert!(error.is_err());
            assert_eq!(
                services.model().get(members[0]).unwrap().value().unwrap(),
                BorrowedData::Integer(if index >= 4 { 7 } else { 1 })
            );
            assert_eq!(services.named_lists().is_empty(), index == 0);
        }
        let mut adapter = services.adapter();
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        let BorrowedMmsEvent::Data(payload) = typed_event(&mut client, &mut wire) else {
            panic!()
        };
        if matches!(index, 2 | 4) {
            let (_, response) = decode_read_response_with_specification_borrowed(
                payload,
                VariableAccessLimits::default(),
            )
            .unwrap();
            assert_eq!(
                response.variables,
                Some(BorrowedVariableAccess::ListOfVariables(
                    definition.variables
                ))
            );
        }
        let reply = client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap();
        assert_eq!(
            reply.read_specification,
            if matches!(index, 2 | 4) {
                Some(BorrowedVariableAccess::ListOfVariables(
                    definition.variables,
                ))
            } else {
                None
            }
        );
        match reply.value {
            BorrowedMmsResponseValue::DefinedNamedVariableList => assert_eq!(
                services
                    .named_lists()
                    .get(name, 42)
                    .unwrap()
                    .unwrap()
                    .definition,
                definition
            ),
            BorrowedMmsResponseValue::NamedVariableListAttributes(attributes) => {
                assert!(attributes.deletable);
                assert_eq!(attributes.variables, definition.variables);
            }
            BorrowedMmsResponseValue::Read(results) => {
                let expected = if index == 2 { 1 } else { 7 };
                assert!(
                    results
                        .iter()
                        .eq([BorrowedAccessResult::Success(BorrowedData::Integer(
                            expected
                        ))])
                );
            }
            BorrowedMmsResponseValue::Write(results) => {
                assert!(results.iter().eq([WriteResult::Success]));
            }
            BorrowedMmsResponseValue::DeletedNamedVariableList(result) => {
                assert_eq!(result.number_deleted, 1);
                assert!(services.named_lists().is_empty());
            }
            _ => panic!(),
        }
    }
    assert_eq!(
        (
            policy.attributes,
            policy.defines,
            policy.deletes,
            policy.matches
        ),
        (1, 1, 1, 1)
    );
    client.queue_conclude::<Infallible>().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One complete polling exchange checks scalar, range and AllElements results over the same retained model"
)]
fn caller_model_selected_read_crosses_real_polling_transport_without_alloc() {
    use openiec61850_mms::server::*;
    struct ReadPolicy {
        denied_index: Option<usize>,
    }
    impl CallerMmsAccessPolicy for ReadPolicy {
        fn authorize_batch(&mut self, request: CallerMmsAccessBatch<'_>) -> bool {
            assert_eq!(request.variables.len(), 6);
            true
        }
        fn authorize_member(&mut self, request: CallerMmsAccessRequest<'_>) -> bool {
            assert!(request.variable.alternate_access.is_some());
            self.denied_index != Some(request.index)
        }
    }
    let mut policy = ReadPolicy { denied_index: None };
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut metadata = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut metadata).unwrap();
    let a = [BorrowedData::Integer(11)];
    let b = [BorrowedData::Integer(22)];
    let samples = [
        BorrowedData::Array(BorrowedDataValues::from_slice(&a)),
        BorrowedData::Array(BorrowedDataValues::from_slice(&b)),
    ];
    let mut bytes = [0x55; 64];
    let length = encode_data_into(
        BorrowedData::Array(BorrowedDataValues::from_slice(&samples)),
        &mut bytes,
    )
    .unwrap();
    let value = CallerMmsValue::attach(
        &mut bytes,
        length,
        None,
        DataLimits::default(),
        openiec61850_mms::variable_access::type_description::TypeLimits::default(),
    )
    .unwrap();
    let mut reference_item = [0; 64];
    let reference = openiec61850_mms::data_reference::CallerDataReference::parse_into(
        "LD0/MMXU1.A",
        "MX".parse().unwrap(),
        64,
        &mut reference_item,
    )
    .unwrap();
    let name = reference.object_name();
    let mut rows = [CallerMmsVariable::new(name, value, false)];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let projected = [
        AlternateAccessStep::AllElements,
        AlternateAccessStep::Index(0),
    ];
    let first = [AlternateAccessStep::Index(1)];
    let second = [AlternateAccessStep::Index(0)];
    let branches = [
        BorrowedAccessBranch {
            component_name: Some(b"first"),
            path: BorrowedAccessPath::from_slice(&first),
        },
        BorrowedAccessBranch {
            component_name: Some(b"second"),
            path: BorrowedAccessPath::from_slice(&second),
        },
    ];
    let variables = [
        BorrowedVariableSpecification {
            name,
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Index(1),
            )),
        },
        BorrowedVariableSpecification {
            name,
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Index(0),
            )),
        },
        BorrowedVariableSpecification {
            name,
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::IndexRange {
                    low_index: 0,
                    number_of_elements: 1,
                },
            )),
        },
        BorrowedVariableSpecification {
            name,
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::AllElements,
            )),
        },
        BorrowedVariableSpecification {
            name,
            alternate_access: Some(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&projected),
            )),
        },
        BorrowedVariableSpecification {
            name,
            alternate_access: Some(BorrowedAlternateAccess::Branches(
                BorrowedAccessBranches::from_slice(&branches),
            )),
        },
    ];
    client
        .queue::<Infallible>(
            7,
            50,
            BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: true,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                    &variables,
                )),
            }),
            VariableAccessLimits::default(),
        )
        .unwrap();
    let mut wire = drain_acse(client.acse_mut(), 1);
    assert!(matches!(
        super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
        let BorrowedMmsRequest::Read(read) = request.value else {
            panic!()
        };
        let BorrowedVariableAccess::ListOfVariables(variables) = read.variables else {
            panic!()
        };
        let limits = CallerMmsReadLimits {
            allow_branch_structure: true,
            ..Default::default()
        };
        let mut refused = [0x55; 512];
        assert_eq!(
            model.encode_read_response_with_specification_authorized_into(
                request.invoke_id,
                variables,
                limits,
                VariableAccessLimits::default(),
                &mut ReadPolicy {
                    denied_index: Some(1)
                },
                &mut refused,
            ),
            Err(CallerMmsModelError::AccessDenied { index: Some(1) })
        );
        assert_eq!(refused, [0x55; 512]);
        Ok::<_, Infallible>(
            model
                .encode_read_response_with_specification_authorized_into(
                    request.invoke_id,
                    variables,
                    limits,
                    VariableAccessLimits::default(),
                    &mut policy,
                    output,
                )
                .unwrap(),
        )
    };
    let mut adapter = CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
    right
        .dispatch_received_pdu::<Infallible, _>(&mut [0; 512], &mut adapter)
        .unwrap();
    let mut wire = drain(&mut right, 1);
    let BorrowedMmsEvent::Data(payload) = typed_event(&mut client, &mut wire) else {
        panic!()
    };
    let (_, response) =
        decode_read_response_with_specification_borrowed(payload, VariableAccessLimits::default())
            .unwrap();
    assert_eq!(
        response.variables,
        Some(BorrowedVariableAccess::ListOfVariables(
            BorrowedVariables::from_slice(&variables)
        ))
    );
    let reply = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(
        reply.read_specification,
        Some(BorrowedVariableAccess::ListOfVariables(
            BorrowedVariables::from_slice(&variables)
        ))
    );
    let BorrowedMmsResponseValue::Read(results) = reply.value else {
        panic!()
    };
    let projection = [a[0], b[0]];
    let branch_values = [samples[1], samples[0]];
    let mut expected = [
        BorrowedAccessResult::Success(samples[1]),
        BorrowedAccessResult::Success(samples[0]),
        BorrowedAccessResult::Success(BorrowedData::Array(BorrowedDataValues::from_slice(
            &samples[..1],
        ))),
        BorrowedAccessResult::Success(BorrowedData::Array(BorrowedDataValues::from_slice(
            &samples,
        ))),
        BorrowedAccessResult::Success(BorrowedData::Array(BorrowedDataValues::from_slice(
            &projection,
        ))),
        BorrowedAccessResult::Success(BorrowedData::Structure(BorrowedDataValues::from_slice(
            &branch_values,
        ))),
    ];
    assert!(results.iter().eq(expected));

    let specification =
        BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&variables));
    client
        .queue::<Infallible>(
            8,
            50,
            BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: true,
                variables: specification,
            }),
            VariableAccessLimits::default(),
        )
        .unwrap();
    let mut request = drain_acse(client.acse_mut(), 1);
    assert!(matches!(
        super::event(&mut right, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    expected[1] = BorrowedAccessResult::Failure(3);
    let mut output = [0; 512];
    let short_specification =
        BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&variables[..5]));
    let length = encode_read_response_with_specification_into(
        8,
        BorrowedReadResponse {
            variables: Some(short_specification),
            results: BorrowedAccessResults::from_slice(&expected[..5]),
        },
        VariableAccessLimits::default(),
        &mut output,
    )
    .unwrap();
    self::reply(&mut right, &mut client, &output[..length]);
    assert!(matches!(
        client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
        Err(TypedMmsClientError::Runner(
            BorrowedMmsRunnerError::VariableAccess(VariableAccessError::ResultCountMismatch {
                expected: 6,
                actual: 5
            })
        ))
    ));
    assert_eq!(client.pending_count(), 1);

    let length = encode_read_response_with_specification_into(
        8,
        BorrowedReadResponse {
            variables: Some(specification),
            results: BorrowedAccessResults::from_slice(&expected),
        },
        VariableAccessLimits::default(),
        &mut output,
    )
    .unwrap();
    self::reply(&mut right, &mut client, &output[..length]);
    let mixed = client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(mixed.read_specification, Some(specification));
    assert_eq!(
        mixed.value,
        BorrowedMmsResponseValue::Read(BorrowedAccessResults::from_slice(&expected))
    );
    assert_eq!(client.pending_count(), 0);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One two-page transport lifecycle includes retained-ID rejection and successful retry"
)]
fn caller_journal_traversal_accepts_real_pages_and_preserves_ids_on_cycles() {
    use openiec61850_mms::journal::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut cursor_bytes = [[0x55; 16]; 3];
    let mut slots = cursor_bytes
        .each_mut()
        .map(|bytes| CallerJournalCursorSlot::new(bytes));
    let limits = JournalLimits::default();
    let query = BorrowedJournalQuery {
        name: ObjectName::VmdSpecific(b"log"),
        start: None,
        stop: Some(JournalStop::Entries(2)),
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: None,
    };
    let mut traversal = CallerJournalTraversal::new(
        query,
        CallerJournalTraversalLimits::default(),
        50,
        &mut slots,
    )
    .unwrap();
    for (id, identity) in [(1, &b"one"[..]), (2, &b"two"[..])] {
        client
            .queue::<Infallible>(
                id,
                50,
                BorrowedMmsRequest::ReadJournal {
                    query: traversal.query(1).unwrap(),
                    limits,
                },
                VariableAccessLimits::default(),
            )
            .unwrap();
        let mut wire = drain_acse(client.acse_mut(), 1);
        let BorrowedMmsEvent::Data(bytes) = super::event(&mut right, &mut wire) else {
            panic!()
        };
        let (_, received) = decode_read_journal_request_borrowed(bytes, limits).unwrap();
        assert_eq!(
            received.stop,
            Some(JournalStop::Entries(if id == 1 { 2 } else { 1 }))
        );
        if id == 2 {
            assert_eq!(received.after.unwrap().entry_id, b"one");
        }
        let entry = |entry_id| BorrowedJournalDataEntry {
            entry_id,
            time: &[0, 0, 0, 1],
            variables: BorrowedJournalEncodedVariables::from_slice(&[]),
        };
        let mut response = [0; 128];
        if id == 2 {
            let length = encode_read_journal_response_into(
                id,
                &[entry(b"one")],
                false,
                limits,
                &mut response,
            )
            .unwrap();
            reply(&mut right, &mut client, &response[..length]);
            let usage = traversal.usage();
            assert!(
                client
                    .accept_journal_response::<Infallible>(id, 1, &mut traversal)
                    .is_err()
            );
            assert_eq!(traversal.usage(), usage);
            assert_eq!(
                client.pending_operation(id),
                Some(MmsOperation::ReadJournal)
            );
            assert_eq!(client.pending_count(), 1);
        }
        let length = encode_read_journal_response_into(
            id,
            &[entry(identity)],
            id == 1,
            limits,
            &mut response,
        )
        .unwrap();
        reply(&mut right, &mut client, &response[..length]);
        let accepted = client
            .accept_journal_response::<Infallible>(id, 1, &mut traversal)
            .unwrap();
        assert_eq!(
            accepted.entries.iter().next().unwrap().cursor.entry_id,
            identity
        );
        assert_eq!(client.pending_count(), 0);
    }
    assert_eq!(traversal.state(), CallerJournalTraversalState::Complete);
    assert_eq!(traversal.usage().entries, 2);
    assert_eq!(traversal.usage().pages, 2);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One real two-page client/store/server exchange checks caller-memory continuation and typed dispatch"
)]
fn caller_journal_store_dispatches_real_typed_server_pages_without_alloc() {
    use openiec61850_mms::{journal::*, server::*};
    #[derive(Default)]
    struct Policy {
        pages: usize,
        entries: usize,
    }
    impl CallerJournalAccessPolicy for Policy {
        fn authorize_read(&mut self, request: CallerJournalReadAccess<'_>) -> bool {
            assert_eq!(request.query.name, ObjectName::VmdSpecific(b"log"));
            assert_eq!(request.entries, 1);
            self.pages += 1;
            true
        }
        fn authorize_entry(&mut self, request: CallerJournalEntryAccess<'_>) -> bool {
            assert_eq!(request.index, 0);
            assert_eq!(request.retained_index, self.entries);
            self.entries += 1;
            true
        }
    }
    let mut policy = Policy::default();
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let name = ObjectName::VmdSpecific(b"log");
    let mut record_bytes = [[0x55; 64]; 2];
    let mut records = record_bytes
        .each_mut()
        .map(|bytes| CallerJournalRecordSlot::new(bytes));
    let mut store =
        CallerJournalStore::attach(name, &mut records, CallerJournalStoreLimits::default())
            .unwrap();
    for (id, key) in [(b"one".as_slice(), 1), (b"two".as_slice(), 2)] {
        store
            .append(
                BorrowedJournalDataEntry {
                    entry_id: id,
                    time: &[0, 0, 0, 1],
                    variables: BorrowedJournalEncodedVariables::from_slice(&[]),
                },
                key,
            )
            .unwrap();
    }
    let mut cursor_bytes = [[0x55; 16]; 2];
    let mut cursors = cursor_bytes
        .each_mut()
        .map(|bytes| CallerJournalCursorSlot::new(bytes));
    let limits = JournalLimits {
        max_entries: 1,
        ..Default::default()
    };
    let query = BorrowedJournalQuery {
        name,
        start: None,
        stop: Some(JournalStop::Entries(2)),
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: None,
    };
    let mut traversal = CallerJournalTraversal::new(
        query,
        CallerJournalTraversalLimits {
            page: limits,
            ..Default::default()
        },
        50,
        &mut cursors,
    )
    .unwrap();
    let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
    for id in 1..=2 {
        session.queue_next::<Infallible>(id, 1).unwrap();
        let mut wire = drain_acse(session.acse_mut(), 1);
        assert!(matches!(
            super::event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            let BorrowedMmsRequest::ReadJournal { query, .. } = request.value else {
                panic!()
            };
            Ok::<_, Infallible>(
                store
                    .encode_read_response_authorized_into(
                        request.invoke_id,
                        query,
                        |_| None,
                        limits,
                        &mut policy,
                        output,
                    )
                    .unwrap(),
            )
        };
        let mut adapter =
            CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        assert!(matches!(
            journal_session::event(&mut session, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let response = session.accept_response::<Infallible>(1).unwrap();
        let BorrowedMmsResponseValue::ReadJournal(page) = response.value else {
            panic!()
        };
        assert_eq!(
            page.entries.iter().next().unwrap().cursor.entry_id,
            if id == 1 { b"one" } else { b"two" }
        );
        assert_eq!(page.more_follows, id == 1);
    }
    assert_eq!(session.state(), CallerJournalTraversalState::Complete);
    assert_eq!(session.usage().pages, 2);
    drop(session);
    assert_eq!(client.pending_count(), 0);
    assert_eq!(store.len(), 2);
    assert_eq!((policy.pages, policy.entries), (2, 2));
}

#[path = "typed/discovery_batch.rs"]
mod discovery_batch;

#[test]
fn invalid_service_reject_survives_prepared_reply_pressure_without_policy_replay() {
    use openiec61850_mms::server::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    left.queue_identify::<Infallible>(7, 50).unwrap();
    drop(drain(&mut left, 1));
    let mut bad = [0; 64];
    let length = encode_confirmed_request_into(
        ConfirmedPdu {
            invoke_id: 7,
            service: ConfirmedService {
                tag_number: 2,
                constructed: false,
                contents: &[1],
            },
        },
        &mut bad,
    )
    .unwrap();
    left.acse_mut()
        .queue_data::<Infallible>(&bad[..length])
        .unwrap();
    assert!(matches!(
        super::event(&mut right, &mut drain(&mut left, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    while right
        .acse_mut()
        .queue_data::<Infallible>(&[0xa3, 0])
        .is_ok()
    {}
    let calls = core::cell::Cell::new(0);
    let maps = core::cell::Cell::new(0);
    let mut handler = |_: BorrowedServerRequest<'_>, _: &mut [u8]| -> Result<usize, Infallible> {
        calls.set(calls.get() + 1);
        unreachable!()
    };
    let reason = RejectReason {
        pdu_type: 1,
        value: 4,
    };
    let reasons = [reason];
    let mut policy = |envelope: ConfirmedPdu<'_>, _: &ServerServiceError| {
        assert_eq!(envelope.invoke_id, 7);
        maps.set(maps.get() + 1);
        Some(0)
    };
    let mut adapter = CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default())
        .with_request_rejects(&mut policy, &reasons)
        .unwrap();
    assert!(
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
            .is_err()
    );
    assert_eq!((calls.get(), maps.get()), (0, 1));
    let saved = right.prepared_response().unwrap().to_vec();
    assert!(
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
            .is_err()
    );
    assert!(right.retry_prepared_response::<Infallible>().is_err());
    assert_eq!(right.prepared_response(), Some(saved.as_slice()));
    assert_eq!((calls.get(), maps.get()), (0, 1));
    drop(drain(&mut right, 1));
    right.retry_prepared_response::<Infallible>().unwrap();
    assert!(matches!(
        super::event(&mut left, &mut drain(&mut right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        left.accept_received_negative_response::<Infallible>(1)
            .unwrap(),
        BorrowedMmsNegative::Rejected(RejectPdu {
            original_invoke_id: Some(7),
            reason
        })
    );
    assert_eq!((calls.get(), maps.get()), (0, 1));
    left.queue_identify::<Infallible>(8, 50).unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One real caller-buffer association retains model, journal, policy and saved reply through lower-queue pressure"
)]
fn logged_write_commits_once_when_its_positive_reply_waits_for_lower_queue_capacity() {
    use openiec61850_mms::{journal::*, server::*, variable_access::type_description::*};
    struct Policy;
    impl CallerMmsAccessPolicy for Policy {
        fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
            true
        }
        fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
            true
        }
    }
    impl CallerNamedListManagementPolicy for Policy {}
    impl CallerNamedListDirectoryPolicy for Policy {}
    impl CallerMmsModelDirectoryPolicy for Policy {}
    impl CallerJournalAccessPolicy for Policy {
        fn authorize_read(&mut self, _: CallerJournalReadAccess<'_>) -> bool {
            true
        }
        fn authorize_entry(&mut self, _: CallerJournalEntryAccess<'_>) -> bool {
            true
        }
    }
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let names = [ObjectName::VmdSpecific(b"x")];
    let proposed = [BorrowedData::Integer(7)];
    left.queue_write::<Infallible>(
        7,
        50,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&proposed),
        },
        VariableAccessLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        super::event(&mut right, &mut drain(&mut left, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    let mut storage = [0x85, 1, 1, 0x55];
    let value = CallerMmsValue::attach(
        &mut storage,
        3,
        None,
        DataLimits::default(),
        TypeLimits::default(),
    )
    .unwrap();
    let mut rows = [CallerMmsVariable::new(names[0], value, true)];
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut list_slots = [];
    let mut lists =
        CallerNamedListRegistry::attach(&mut list_slots, CallerNamedListLimits::default()).unwrap();
    let mut candidate = [0; 16];
    let mut scratch = [CallerMmsWriteBuffer::new(&mut candidate)];
    let mut results = [WriteResult::Failure(3)];
    let mut policy = Policy;
    let mut services = CallerMmsLocalDataServices::new(
        &mut model,
        &mut lists,
        7,
        &mut policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut scratch,
            write_results: &mut results,
        },
        CallerMmsDataServiceLimits::default(),
    )
    .unwrap();
    let mut journal_bytes = [0; 128];
    let mut journal_slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
    let mut journal = CallerJournalStore::attach(
        ObjectName::VmdSpecific(b"log"),
        &mut journal_slots,
        CallerJournalStoreLimits::default(),
    )
    .unwrap();
    let record = CallerMmsJournalRecord {
        entry_id: b"write",
        time: &[0, 0, 0, 1],
        time_key: 1,
        tags: &[b"x"],
    };
    let calls = core::cell::Cell::new(0);
    let mut workspace = [0; 1];
    let mut read_policy = Policy;
    {
        let mut runtime = services.with_discovery_journal(
            &mut workspace,
            CallerMmsDirectoryLimits::default(),
            &mut journal,
            &mut read_policy,
            |_| None,
            |request| {
                assert!(matches!(request.value, BorrowedMmsRequest::Write(_)));
                calls.set(calls.get() + 1);
                Some(record)
            },
        );
        let mut adapter = runtime.adapter();
        while right
            .acse_mut()
            .queue_data::<Infallible>(&[0xa3, 0])
            .is_ok()
        {}
        assert!(
            right
                .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
                .is_err()
        );
        assert_eq!(calls.get(), 1);
        let saved = right.prepared_response().unwrap().to_vec();
        assert!(
            right
                .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut adapter)
                .is_err()
        );
        assert!(right.retry_prepared_response::<Infallible>().is_err());
        assert_eq!(right.prepared_response(), Some(saved.as_slice()));
        assert_eq!(calls.get(), 1);
        drop(drain(&mut right, 1));
        right.retry_prepared_response::<Infallible>().unwrap();
        assert_eq!(calls.get(), 1);
    }
    assert_eq!(journal.len(), 1);
    assert_eq!(
        journal
            .entry_at(0)
            .unwrap()
            .variables
            .iter()
            .next()
            .unwrap()
            .value,
        proposed[0]
    );
    assert_eq!(
        services.model().get(names[0]).unwrap().value().unwrap(),
        proposed[0]
    );
    assert!(matches!(
        super::event(&mut left, &mut drain(&mut right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    let (id, result) = left
        .accept_received_write_response::<Infallible>(1, Some(1), VariableAccessLimits::default())
        .unwrap();
    assert_eq!(id, 7);
    assert_eq!(result.iter().next(), Some(WriteResult::Success));
    let query = BorrowedJournalQuery {
        name: ObjectName::VmdSpecific(b"log"),
        start: None,
        stop: None,
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: None,
    };
    left.queue_read_journal::<Infallible>(8, 50, query, JournalLimits::default())
        .unwrap();
    assert!(matches!(
        super::event(&mut right, &mut drain(&mut left, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    {
        let mut runtime = services.with_discovery_journal(
            &mut workspace,
            CallerMmsDirectoryLimits::default(),
            &mut journal,
            &mut read_policy,
            |_| None,
            |_| {
                calls.set(calls.get() + 1);
                Some(record)
            },
        );
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut runtime.adapter())
            .unwrap();
    }
    assert_eq!(calls.get(), 1);
    assert!(matches!(
        super::event(&mut left, &mut drain(&mut right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    let (id, page) = left
        .accept_received_read_journal_response::<Infallible>(1, JournalLimits::default())
        .unwrap();
    assert_eq!(id, 8);
    assert_eq!(page.entries.len(), 1);
    let entry = page.entries.iter().next().unwrap();
    assert_eq!(entry.cursor.entry_id, b"write");
    assert_eq!(entry.variables.iter().next().unwrap().value, proposed[0]);
}
