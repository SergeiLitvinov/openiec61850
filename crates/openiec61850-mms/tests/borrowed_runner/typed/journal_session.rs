//! Exclusive query binding, cancellation, negative replies and terminal association events.
use super::*;
use openiec61850_mms::journal::*;

pub(super) fn event<'a>(
    session: &'a mut CallerMmsJournalSession<'_, '_, '_, '_, '_, '_, '_, '_>,
    wire: &mut Wire,
) -> BorrowedMmsEvent<'a> {
    loop {
        session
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
        assert!(session.process_next::<Infallible>(1).unwrap().is_none());
    }
    session.process_next::<Infallible>(1).unwrap().unwrap()
}
fn query() -> BorrowedJournalQuery<'static> {
    BorrowedJournalQuery {
        name: ObjectName::VmdSpecific(b"log"),
        start: None,
        stop: None,
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: None,
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "positive and negative neighbouring replies must preserve one live journal operation across both routing paths"
)]
fn independent_service_replies_route_without_retiring_or_cancelling_journal() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut bytes = [0x55; 32];
    let mut cursors = [CallerJournalCursorSlot::new(&mut bytes)];
    let mut traversal = CallerJournalTraversal::new(
        query(),
        CallerJournalTraversalLimits::default(),
        50,
        &mut cursors,
    )
    .unwrap();
    let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
    let limits = VariableAccessLimits::default();
    assert!(
        session
            .queue_other::<Infallible>(
                8,
                50,
                BorrowedMmsRequest::ReadJournal {
                    query: query(),
                    limits: JournalLimits::default()
                },
                limits
            )
            .is_err()
    );
    assert!(
        session
            .queue_other::<Infallible>(
                8,
                50,
                BorrowedMmsRequest::Raw(ConfirmedService {
                    tag_number: 65,
                    constructed: true,
                    contents: &[]
                }),
                limits
            )
            .is_err()
    );
    assert_eq!(session.pending_count(), 0);
    session.queue_next::<Infallible>(1, 1).unwrap();
    let mut wire = drain_acse(session.acse_mut(), 1);
    assert!(matches!(
        super::super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert!(
        session
            .queue_other::<Infallible>(1, 50, BorrowedMmsRequest::Status(false), limits)
            .is_err()
    );
    session
        .queue_other::<Infallible>(2, 50, BorrowedMmsRequest::Status(false), limits)
        .unwrap();
    let mut wire = drain_acse(session.acse_mut(), 1);
    assert!(matches!(
        super::super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    let mut output = [0; 128];
    let length = super::service_response(2, MmsOperation::Status, &mut output);
    right.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        event(&mut session, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(session.response_invoke_id::<Infallible>().unwrap(), 2);
    assert!(session.accept_response::<Infallible>(1).is_err());
    assert_eq!(session.pending_count(), 2);
    assert!(matches!(
        session
            .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap()
            .value,
        BorrowedMmsResponseValue::Status(_)
    ));
    assert_eq!(session.pending_operation(2), None);
    assert_eq!(session.pending_id(), Some(1));
    assert_eq!(session.usage().pages, 0);
    session
        .queue_other::<Infallible>(3, 50, BorrowedMmsRequest::Identify, limits)
        .unwrap();
    let mut wire = drain_acse(session.acse_mut(), 1);
    assert!(matches!(
        super::super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    let length = encode_confirmed_error_into(
        ConfirmedErrorPdu {
            invoke_id: 3,
            modifier_position: None,
            service_error: openiec61850_mms::error_pdu::ServiceError {
                error_class: ErrorClass { class: 7, value: 3 },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        ErrorPduLimits::default(),
        &mut output,
    )
    .unwrap();
    right.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        event(&mut session, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert!(session.accept_response::<Infallible>(1).is_err());
    assert_eq!(session.pending_count(), 2);
    assert!(matches!(
        session
            .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap()
            .value,
        BorrowedMmsResponseValue::Negative(_)
    ));
    assert_eq!(session.pending_operation(3), None);
    assert_eq!(session.state(), CallerJournalTraversalState::Active);
    assert!(session.cancel_other::<Infallible>(1).is_err());
    let length =
        encode_read_journal_response_into(1, &[], false, JournalLimits::default(), &mut output)
            .unwrap();
    right.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        event(&mut session, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(session.response_invoke_id::<Infallible>().unwrap(), 1);
    assert!(
        session
            .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
            .is_err()
    );
    assert_eq!(session.pending_count(), 1);
    session.accept_response::<Infallible>(1).unwrap();
    assert_eq!(session.state(), CallerJournalTraversalState::Complete);
    assert_eq!(session.pending_count(), 0);
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one bound-query fixture checks independent cancellation, metadata pressure and both atomic expiry cases"
)]
fn independent_deadlines_and_expiry_output_are_atomic_for_bound_query() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut bytes = [0x55; 32];
    let mut cursors = [CallerJournalCursorSlot::new(&mut bytes)];
    let mut traversal = CallerJournalTraversal::new(
        query(),
        CallerJournalTraversalLimits::default(),
        50,
        &mut cursors,
    )
    .unwrap();
    let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
    session.queue_next::<Infallible>(1, 1).unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    session
        .queue_other::<Infallible>(
            2,
            5,
            BorrowedMmsRequest::Status(false),
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    let mut expired = [99; 2];
    assert!(
        session
            .expire_into::<Infallible>(5, &mut expired[..0])
            .is_err()
    );
    assert_eq!(session.pending_count(), 2);
    assert_eq!(expired, [99; 2]);
    assert!(
        session
            .queue_other::<Infallible>(
                4,
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .is_err()
    );
    assert_eq!(session.pending_id(), Some(1));
    session.cancel_other::<Infallible>(2).unwrap();
    assert_eq!(session.pending_count(), 1);
    assert_eq!(session.state(), CallerJournalTraversalState::Active);
    session
        .queue_other::<Infallible>(
            2,
            5,
            BorrowedMmsRequest::Status(false),
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    assert_eq!(
        session.expire_into::<Infallible>(5, &mut expired).unwrap(),
        1
    );
    assert_eq!(expired, [2, 99]);
    assert_eq!(session.pending_id(), Some(1));
    assert_eq!(session.state(), CallerJournalTraversalState::Active);
    session
        .queue_other::<Infallible>(
            3,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    assert!(
        session
            .expire_into::<Infallible>(50, &mut expired[..1])
            .is_err()
    );
    assert_eq!(expired, [2, 99]);
    assert_eq!(session.pending_count(), 2);
    assert_eq!(session.state(), CallerJournalTraversalState::Active);
    assert_eq!(
        session.expire_into::<Infallible>(50, &mut expired).unwrap(),
        2
    );
    assert_eq!(expired, [1, 3]);
    assert_eq!(session.pending_id(), None);
    assert_eq!(session.state(), CallerJournalTraversalState::Cancelled);
    drop(session);
    let mut other_bytes = [0x55; 32];
    let mut other_cursors = [CallerJournalCursorSlot::new(&mut other_bytes)];
    let mut other = CallerJournalTraversal::new(
        query(),
        CallerJournalTraversalLimits::default(),
        50,
        &mut other_cursors,
    )
    .unwrap();
    let mut session = client.bind_journal_traversal(&mut other, 1).unwrap();
    assert_eq!(session.expire_into::<Infallible>(50, &mut []).unwrap(), 0);
    assert_eq!(session.state(), CallerJournalTraversalState::Cancelled);
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one pending journal operation survives interleaved report, same-ID reverse file request and failed reply admission"
)]
fn reports_and_same_id_reverse_file_requests_do_not_complete_journal_page() {
    use openiec61850_mms::{file_service::*, variable_access::information_report::*};
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut bytes = [0x55; 32];
    let mut cursors = [CallerJournalCursorSlot::new(&mut bytes)];
    let mut traversal = CallerJournalTraversal::new(
        query(),
        CallerJournalTraversalLimits::default(),
        50,
        &mut cursors,
    )
    .unwrap();
    let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
    session.queue_next::<Infallible>(1, 1).unwrap();
    let mut wire = drain_acse(session.acse_mut(), 1);
    assert!(matches!(
        super::super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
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
        event(&mut session, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert!(
        session
            .accept_information_report::<Infallible>(InformationReportLimits {
                max_pdu_size: 1,
                ..Default::default()
            })
            .is_err()
    );
    assert!(session.accept_response::<Infallible>(1).is_err());
    assert_eq!(
        session
            .accept_information_report::<Infallible>(InformationReportLimits::default())
            .unwrap(),
        report
    );
    assert_eq!(session.pending_id(), Some(1));
    assert_eq!(session.usage().pages, 0);
    assert!(
        session
            .accept_file_request::<Infallible>(FileLimits::default())
            .is_err()
    );
    session.discard_pending_pdu();
    let mut output = [0; 128];
    let length = encode_file_request_into(
        1,
        BorrowedFileRequest::Read(7),
        FileLimits::default(),
        &mut output,
    )
    .unwrap();
    right.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        event(&mut session, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        session
            .accept_file_request::<Infallible>(FileLimits::default())
            .unwrap(),
        (1, BorrowedFileRequest::Read(7))
    );
    assert!(session.accept_response::<Infallible>(1).is_err());
    let reply = BorrowedFileResponse::Read(FileReadResponse {
        data: b"chunk",
        more_follows: false,
    });
    assert!(
        session
            .queue_file_response::<Infallible>(
                1,
                reply,
                FileLimits {
                    max_read_size: 1,
                    ..Default::default()
                }
            )
            .is_err()
    );
    assert_eq!(session.pending_id(), Some(1));
    assert_eq!(session.usage().pages, 0);
    session
        .queue_file_response::<Infallible>(1, reply, FileLimits::default())
        .unwrap();
    let mut wire = drain_acse(session.acse_mut(), 1);
    let BorrowedMmsEvent::Data(bytes) = super::super::event(&mut right, &mut wire) else {
        panic!()
    };
    assert_eq!(
        decode_file_response_borrowed(bytes, FileLimits::default()).unwrap(),
        (1, reply)
    );
    assert_eq!(session.pending_id(), Some(1));
    assert_eq!(session.state(), CallerJournalTraversalState::Active);
    session.discard_pending_pdu();
    let length =
        encode_read_journal_response_into(1, &[], false, JournalLimits::default(), &mut output)
            .unwrap();
    right.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        event(&mut session, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert!(matches!(
        session.accept_response::<Infallible>(1).unwrap().value,
        BorrowedMmsResponseValue::ReadJournal(_)
    ));
    assert_eq!(session.pending_id(), None);
    assert_eq!(session.usage().pages, 1);
    assert_eq!(session.state(), CallerJournalTraversalState::Complete);
    drop(session);
    assert_eq!(client.pending_count(), 0);
}
#[test]
fn wrong_id_and_malformed_page_preserve_bound_operation_until_valid_retry() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut bytes = [0x55; 32];
    let mut cursors = [CallerJournalCursorSlot::new(&mut bytes)];
    let mut traversal = CallerJournalTraversal::new(
        query(),
        CallerJournalTraversalLimits::default(),
        50,
        &mut cursors,
    )
    .unwrap();
    let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
    session.queue_next::<Infallible>(1, 1).unwrap();
    let mut wire = drain_acse(session.acse_mut(), 1);
    assert!(matches!(
        super::super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    let mut output = [0; 128];
    let length =
        encode_read_journal_response_into(2, &[], false, JournalLimits::default(), &mut output)
            .unwrap();
    for invalid in [&output[..length], &[0xa1, 0][..]] {
        right.queue_data::<Infallible>(invalid).unwrap();
        let mut wire = drain(&mut right, 1);
        assert!(matches!(
            event(&mut session, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        assert!(session.accept_response::<Infallible>(1).is_err());
        assert_eq!(session.pending_id(), Some(1));
        assert_eq!(session.usage().pages, 0);
        session.discard_pending_pdu();
    }
    let length =
        encode_read_journal_response_into(1, &[], false, JournalLimits::default(), &mut output)
            .unwrap();
    right.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        event(&mut session, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert!(matches!(
        session.accept_response::<Infallible>(1).unwrap().value,
        BorrowedMmsResponseValue::ReadJournal(_)
    ));
    assert_eq!(session.pending_id(), None);
    assert_eq!(session.state(), CallerJournalTraversalState::Complete);
    drop(session);
    assert_eq!(client.pending_count(), 0);
}
#[test]
fn binding_cancel_drop_and_deadline_preserve_explicit_operation_ownership() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut bytes = [0x55; 32];
    let mut cursors = [CallerJournalCursorSlot::new(&mut bytes)];
    let mut traversal = CallerJournalTraversal::new(
        query(),
        CallerJournalTraversalLimits::default(),
        50,
        &mut cursors,
    )
    .unwrap();
    client
        .queue::<Infallible>(
            9,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    assert!(client.bind_journal_traversal(&mut traversal, 1).is_err());
    assert_eq!(traversal.state(), CallerJournalTraversalState::Active);
    client.cancel::<Infallible>(9).unwrap();
    let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
    assert!(session.queue_next::<Infallible>(1, 50).is_err());
    assert_eq!(session.pending_id(), None);
    session.queue_next::<Infallible>(1, 1).unwrap();
    assert!(session.queue_next::<Infallible>(2, 1).is_err());
    assert!(session.accept_response::<Infallible>(50).is_err());
    assert_eq!(session.pending_id(), Some(1));
    assert_eq!(session.usage().pages, 0);
    session.cancel::<Infallible>().unwrap();
    assert_eq!(session.pending_id(), None);
    assert_eq!(session.state(), CallerJournalTraversalState::Cancelled);
    drop(session);
    assert_eq!(client.pending_count(), 0);
    assert!(client.bind_journal_traversal(&mut traversal, 1).is_err());
    let mut other_bytes = [0x55; 32];
    let mut other_cursors = [CallerJournalCursorSlot::new(&mut other_bytes)];
    let mut other = CallerJournalTraversal::new(
        query(),
        CallerJournalTraversalLimits::default(),
        50,
        &mut other_cursors,
    )
    .unwrap();
    let mut session = client.bind_journal_traversal(&mut other, 1).unwrap();
    session.queue_next::<Infallible>(2, 1).unwrap();
    drop(session);
    assert_eq!(other.state(), CallerJournalTraversalState::Cancelled);
    assert_eq!(client.pending_operation(2), Some(MmsOperation::ReadJournal));
    client.cancel::<Infallible>(2).unwrap();
    assert!(client.bind_journal_traversal(&mut other, 1).is_err());
}
#[test]
fn negative_reply_retires_bound_id_and_cancels_query_without_cursor_admission() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut bytes = [0x55; 32];
    let mut cursors = [CallerJournalCursorSlot::new(&mut bytes)];
    let mut traversal = CallerJournalTraversal::new(
        query(),
        CallerJournalTraversalLimits::default(),
        50,
        &mut cursors,
    )
    .unwrap();
    let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
    session.queue_next::<Infallible>(1, 1).unwrap();
    let mut wire = drain_acse(session.acse_mut(), 1);
    assert!(matches!(
        super::super::event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    let error = openiec61850_mms::error_pdu::ServiceError {
        error_class: ErrorClass { class: 7, value: 3 },
        additional_code: None,
        additional_description: None,
        service_specific_information: None,
    };
    let mut output = [0; 128];
    let length = encode_confirmed_error_into(
        ConfirmedErrorPdu {
            invoke_id: 1,
            modifier_position: None,
            service_error: error,
        },
        ErrorPduLimits::default(),
        &mut output,
    )
    .unwrap();
    right.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        event(&mut session, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert!(matches!(
        session.accept_response::<Infallible>(1).unwrap().value,
        BorrowedMmsResponseValue::Negative(_)
    ));
    assert_eq!(session.pending_id(), None);
    assert_eq!(session.state(), CallerJournalTraversalState::Cancelled);
    assert_eq!(session.usage().pages, 0);
    drop(session);
    assert_eq!(client.pending_count(), 0);
}
#[test]
fn peer_abort_cancels_bound_query_and_clears_client_operation() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut operations).unwrap();
    let mut bytes = [0x55; 32];
    let mut cursors = [CallerJournalCursorSlot::new(&mut bytes)];
    let mut traversal = CallerJournalTraversal::new(
        query(),
        CallerJournalTraversalLimits::default(),
        50,
        &mut cursors,
    )
    .unwrap();
    let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
    session.queue_next::<Infallible>(1, 1).unwrap();
    right.abort::<Infallible>(abort()).unwrap();
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        event(&mut session, &mut wire),
        BorrowedMmsEvent::Aborted(_)
    ));
    assert_eq!(session.pending_id(), None);
    assert_eq!(session.state(), CallerJournalTraversalState::Cancelled);
    drop(session);
    assert_eq!(client.pending_count(), 0);
    assert!(client.bind_journal_traversal(&mut traversal, 1).is_err());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One two-page transport fixture verifies fresh ID admission, continuation ownership, independent deadlines and expiry"
)]
fn fresh_page_ids_preserve_continuations_deadlines_and_failed_admission() {
    for expire in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut slots = [MmsOperationSlot::EMPTY; 2];
        let mut client = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut slots,
            CallerMmsInvokeSequence::new(17),
        )
        .unwrap();
        let mut storage = [[0x55; 32]; 2];
        let mut cursors = storage
            .each_mut()
            .map(|bytes| CallerJournalCursorSlot::new(bytes));
        let mut traversal = CallerJournalTraversal::new(
            query(),
            CallerJournalTraversalLimits::default(),
            50,
            &mut cursors,
        )
        .unwrap();
        let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
        for request in [
            BorrowedMmsRequest::ReadJournal {
                query: query(),
                limits: JournalLimits::default(),
            },
            BorrowedMmsRequest::Raw(ConfirmedService {
                tag_number: 65,
                constructed: true,
                contents: &[],
            }),
        ] {
            assert!(
                session
                    .queue_other_fresh::<Infallible>(99, request, VariableAccessLimits::default())
                    .is_err()
            );
        }
        while session
            .acse_mut()
            .queue_data::<Infallible>(&[0xa3, 0])
            .is_ok()
        {}
        assert!(session.queue_next_fresh::<Infallible>(1).is_err());
        assert_eq!(session.pending_id(), None);
        assert_eq!(session.usage().pages, 0);
        drop(drain_acse(session.acse_mut(), 1));
        assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), 17);
        assert!(session.queue_next_fresh::<Infallible>(1).is_err());
        let mut wire = drain_acse(session.acse_mut(), 1);
        let BorrowedMmsEvent::Data(bytes) = super::super::event(&mut right, &mut wire) else {
            panic!()
        };
        let (id, received) =
            decode_read_journal_request_borrowed(bytes, JournalLimits::default()).unwrap();
        assert_eq!(id, 17);
        assert!(received.after.is_none());
        assert_eq!(
            session
                .queue_other_fresh::<Infallible>(
                    99,
                    BorrowedMmsRequest::Identify,
                    VariableAccessLimits::default()
                )
                .unwrap(),
            18
        );
        drop(drain_acse(session.acse_mut(), 1));
        assert_eq!(
            session.queue_other_fresh::<Infallible>(
                99,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            ),
            Err(TypedMmsClientError::OperationLimit(2))
        );
        let first = [BorrowedJournalDataEntry {
            entry_id: b"a",
            time: &[0, 0, 0, 1],
            variables: BorrowedJournalEncodedVariables::from_slice(&[]),
        }];
        let mut output = [0; 256];
        let n = encode_read_journal_response_into(
            17,
            &first,
            true,
            JournalLimits::default(),
            &mut output,
        )
        .unwrap();
        right.queue_data::<Infallible>(&output[..n]).unwrap();
        assert!(matches!(
            event(&mut session, &mut drain(&mut right, 1)),
            BorrowedMmsEvent::Data(_)
        ));
        session.accept_response::<Infallible>(1).unwrap();
        let usage = session.usage();
        assert_eq!(usage.pages, 1);
        assert!(session.queue_next_fresh::<Infallible>(50).is_err());
        assert_eq!(session.usage(), usage);
        assert_eq!(session.pending_id(), None);
        assert_eq!(session.queue_next_fresh::<Infallible>(2).unwrap(), 19);
        let mut wire = drain_acse(session.acse_mut(), 1);
        let BorrowedMmsEvent::Data(bytes) = super::super::event(&mut right, &mut wire) else {
            panic!()
        };
        let (id, received) =
            decode_read_journal_request_borrowed(bytes, JournalLimits::default()).unwrap();
        assert_eq!(id, 19);
        assert_eq!(received.name, ObjectName::VmdSpecific(b"log"));
        assert_eq!(received.after.unwrap().entry_id, b"a");
        if expire {
            let mut expired = [0xa5; 1];
            assert_eq!(
                session.expire_into::<Infallible>(50, &mut expired).unwrap(),
                1
            );
            assert_eq!(expired, [19]);
            assert_eq!(session.state(), CallerJournalTraversalState::Cancelled);
            assert_eq!(session.pending_operation(18), Some(MmsOperation::Identify));
        } else {
            let n = service_response(18, MmsOperation::Identify, &mut output);
            right.queue_data::<Infallible>(&output[..n]).unwrap();
            assert!(matches!(
                event(&mut session, &mut drain(&mut right, 1)),
                BorrowedMmsEvent::Data(_)
            ));
            assert_eq!(
                session
                    .accept_other_response::<Infallible>(2, MmsResponseLimits::default())
                    .unwrap()
                    .invoke_id,
                18
            );
            let last = [BorrowedJournalDataEntry {
                entry_id: b"b",
                ..first[0]
            }];
            let n = encode_read_journal_response_into(
                19,
                &last,
                false,
                JournalLimits::default(),
                &mut output,
            )
            .unwrap();
            right.queue_data::<Infallible>(&output[..n]).unwrap();
            assert!(matches!(
                event(&mut session, &mut drain(&mut right, 1)),
                BorrowedMmsEvent::Data(_)
            ));
            session.accept_response::<Infallible>(2).unwrap();
            assert_eq!(session.usage().pages, 2);
            assert_eq!(session.state(), CallerJournalTraversalState::Complete);
        }
        drop(session);
        assert_eq!(client.invoke_sequence().unwrap().next_id(), Some(20));
        assert_eq!(client.invoke_sequence().unwrap().admitted_count(), 3);
        assert_eq!(client.pending_count(), usize::from(expire));
        if expire {
            client.cancel::<Infallible>(18).unwrap();
        }
    }
}

#[test]
fn fresh_queue_requires_sequence_and_never_wraps_exhausted_journal_namespace() {
    for mode in 0..3 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut slots = [MmsOperationSlot::EMPTY; 1];
        let mut history = [0xa5; 1];
        let mut client = match mode {
            0 => BorrowedMmsClient::new(left, &mut slots).unwrap(),
            1 => BorrowedMmsClient::new_with_invoke_history(
                left,
                &mut slots,
                CallerMmsInvokeHistory::new(&mut history),
            )
            .unwrap(),
            _ => BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut slots,
                CallerMmsInvokeSequence::new(u32::MAX),
            )
            .unwrap(),
        };
        let mut storage = [0x55; 32];
        let mut cursors = [CallerJournalCursorSlot::new(&mut storage)];
        let mut traversal = CallerJournalTraversal::new(
            query(),
            CallerJournalTraversalLimits::default(),
            50,
            &mut cursors,
        )
        .unwrap();
        let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
        let expected = if mode == 2 {
            assert_eq!(session.queue_next_fresh::<Infallible>(1).unwrap(), u32::MAX);
            drop(drain_acse(session.acse_mut(), 1));
            TypedMmsClientError::InvokeNamespaceExhausted
        } else {
            TypedMmsClientError::InvokeSequenceRequired
        };
        assert_eq!(
            session
                .queue_next_fresh::<Infallible>(1)
                .as_ref()
                .unwrap_err(),
            &expected
        );
        assert_eq!(
            session.queue_other_fresh::<Infallible>(
                99,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            ),
            Err(expected)
        );
        assert_eq!(session.usage().pages, 0);
        assert_eq!(session.state(), CallerJournalTraversalState::Active);
        assert_eq!(session.pending_count(), usize::from(mode == 2));
        session.cancel::<Infallible>().unwrap();
        drop(session);
        assert_eq!(client.pending_count(), 0);
        if mode == 1 {
            assert!(client.invoke_history().unwrap().is_empty());
        }
        if mode == 2 {
            assert_eq!(client.invoke_sequence().unwrap().next_id(), None);
            assert_eq!(client.invoke_sequence().unwrap().admitted_count(), 1);
        }
    }
}

#[test]
fn graceful_journal_shutdown_preserves_active_query_on_refusal_and_cancels_on_acceptance() {
    for conclude in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut slots = [MmsOperationSlot::EMPTY; 2];
        let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
        let mut bytes = [0x55; 32];
        let mut cursors = [CallerJournalCursorSlot::new(&mut bytes)];
        let mut traversal = CallerJournalTraversal::new(
            query(),
            CallerJournalTraversalLimits::default(),
            50,
            &mut cursors,
        )
        .unwrap();
        let mut session = client.bind_journal_traversal(&mut traversal, 1).unwrap();
        session.queue_next::<Infallible>(1, 1).unwrap();
        drop(drain_acse(session.acse_mut(), 1));
        assert!(session.queue_conclude::<Infallible>().is_err());
        assert!(
            session
                .begin_release::<Infallible>(super::super::release_request())
                .is_err()
        );
        assert_eq!(session.pending_id(), Some(1));
        let entries = [BorrowedJournalDataEntry {
            entry_id: b"retained",
            time: &[0, 0, 0, 1],
            variables: BorrowedJournalEncodedVariables::from_slice(&[]),
        }];
        let mut output = [0; 128];
        let n = encode_read_journal_response_into(
            1,
            &entries,
            true,
            JournalLimits::default(),
            &mut output,
        )
        .unwrap();
        right.queue_data::<Infallible>(&output[..n]).unwrap();
        assert!(matches!(
            event(&mut session, &mut drain(&mut right, 1)),
            BorrowedMmsEvent::Data(_)
        ));
        session.accept_response::<Infallible>(1).unwrap();
        exercise_bound_shutdown!(
            session,
            right,
            event,
            conclude,
            {
                assert_eq!(session.state(), CallerJournalTraversalState::Active);
                assert_eq!(session.usage().pages, 1);
            },
            {
                assert_eq!(session.state(), CallerJournalTraversalState::Cancelled);
            }
        );
        assert_eq!(session.state(), CallerJournalTraversalState::Cancelled);
        drop(session);
        assert_eq!(client.pending_count(), 0);
        let _ = traversal.into_slots();
        assert_eq!(cursors[0].cursor().unwrap().entry_id, b"retained");
    }
}
