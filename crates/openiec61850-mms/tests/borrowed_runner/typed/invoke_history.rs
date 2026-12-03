//! Lifetime invoke fencing over real polling, atomic admission and retained ownership.
use super::*;
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One association covers cancel, late replies, completion, expiry, exhaustion and retained-history reattachment"
)]
fn cancelled_expired_and_completed_ids_cannot_be_reused_or_complete_another_operation() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut ids = [0xa5; 3];
    let mut client = BorrowedMmsClient::new_with_invoke_history(
        left,
        &mut slots,
        CallerMmsInvokeHistory::new(&mut ids),
    )
    .unwrap();
    client
        .queue::<Infallible>(
            8,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    client.cancel::<Infallible>(8).unwrap();
    assert_eq!(
        client.queue::<Infallible>(
            8,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::ReusedInvokeId(8))
    );
    client
        .queue::<Infallible>(
            9,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let mut output = [0; 128];
    let n = service_response(8, MmsOperation::Identify, &mut output);
    reply(&mut right, &mut client, &output[..n]);
    assert_eq!(
        client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
        Err(TypedMmsClientError::UnknownInvokeId(8))
    );
    assert_eq!(client.pending_operation(9), Some(MmsOperation::Identify));
    let n = encode_reject_into(
        RejectPdu {
            original_invoke_id: Some(8),
            reason: RejectReason {
                pdu_type: 1,
                value: 0,
            },
        },
        &mut output,
    )
    .unwrap();
    reply(&mut right, &mut client, &output[..n]);
    assert_eq!(
        client.accept_response::<Infallible>(1, MmsResponseLimits::default()),
        Err(TypedMmsClientError::UnknownInvokeId(8))
    );
    assert_eq!(client.pending_count(), 1);
    let n = service_response(9, MmsOperation::Identify, &mut output);
    reply(&mut right, &mut client, &output[..n]);
    client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(
        client.queue::<Infallible>(
            9,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::ReusedInvokeId(9))
    );
    client
        .queue::<Infallible>(
            10,
            5,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    assert!(client.expire_into::<Infallible>(5, &mut []).is_err());
    assert_eq!(client.pending_count(), 1);
    assert_eq!(client.invoke_history().unwrap().ids(), &[8, 9, 10]);
    assert_eq!(client.expire_into::<Infallible>(5, &mut [0]).unwrap(), 1);
    assert_eq!(
        client.queue::<Infallible>(
            10,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::ReusedInvokeId(10))
    );
    assert_eq!(
        client.queue::<Infallible>(
            11,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::InvokeHistoryLimit(3))
    );
    assert_eq!(client.pending_count(), 0);
    let (raw, slots, history) = client.into_parts_with_history();
    let mut client =
        BorrowedMmsClient::new_with_invoke_history(raw, slots, history.unwrap()).unwrap();
    assert_eq!(
        client.queue::<Infallible>(
            8,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::ReusedInvokeId(8))
    );
    let (_, _, history) = client.into_parts_with_history();
    assert_eq!(history.unwrap().into_buffer(), &[8, 9, 10]);
}
#[test]
fn history_admission_is_atomic_for_invalid_request_and_lower_backpressure() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut ids = [0xa5; 3];
    let mut client = BorrowedMmsClient::new_with_invoke_history(
        left,
        &mut slots,
        CallerMmsInvokeHistory::new(&mut ids),
    )
    .unwrap();
    let names = [ObjectName::VmdSpecific(&[0xff])];
    assert!(
        client
            .queue::<Infallible>(4, 50, read(&names), VariableAccessLimits::default())
            .is_err()
    );
    assert!(client.invoke_history().unwrap().is_empty());
    while client
        .acse_mut()
        .queue_data::<Infallible>(&[0xa3, 0])
        .is_ok()
    {}
    assert!(
        client
            .queue::<Infallible>(
                4,
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .is_err()
    );
    assert!(client.invoke_history().unwrap().is_empty());
    assert_eq!(client.pending_count(), 0);
    drop(drain_acse(client.acse_mut(), 1));
    for id in [4, 0] {
        client
            .queue::<Infallible>(
                id,
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default(),
            )
            .unwrap();
        drop(drain_acse(client.acse_mut(), 1));
        client.cancel::<Infallible>(id).unwrap();
    }
    assert_eq!(client.invoke_history().unwrap().ids(), &[0, 4]);
    let (_, _, history) = client.into_parts_with_history();
    assert_eq!(history.unwrap().into_buffer(), &[0, 4, 0xa5]);
}
#[test]
fn failed_reattachment_recovers_original_history_and_raw_owners() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut ids = [0xa5; 2];
    let mut client = BorrowedMmsClient::new_with_invoke_history(
        left,
        &mut slots,
        CallerMmsInvokeHistory::new(&mut ids),
    )
    .unwrap();
    client
        .queue::<Infallible>(
            7,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let (raw, slots, history) = client.into_parts_with_history();
    let failure = BorrowedMmsClient::new_with_invoke_history(raw, slots, history.unwrap())
        .err()
        .unwrap();
    assert_eq!(failure.pending_count(), Some(1));
    let (mut raw, slots, history) = failure.into_parts_with_history();
    assert_eq!(history.as_ref().unwrap().ids(), &[7]);
    raw.cancel_operation::<Infallible>(7).unwrap();
    let mut client =
        BorrowedMmsClient::new_with_invoke_history(raw, slots, history.unwrap()).unwrap();
    assert_eq!(
        client.queue::<Infallible>(
            7,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::ReusedInvokeId(7))
    );
}
