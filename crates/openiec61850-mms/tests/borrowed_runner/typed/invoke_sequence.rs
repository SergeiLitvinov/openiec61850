//! Constant-memory fresh IDs, no wraparound, atomic admission and retained policy recovery.
use super::*;
#[test]
fn monotonic_ids_fence_completed_cancelled_and_skipped_values_without_history_growth() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut slots,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    assert!(client.invoke_history().is_none());
    assert_eq!(
        client
            .queue_next::<Infallible>(
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .unwrap(),
        7
    );
    drop(drain_acse(client.acse_mut(), 1));
    client.cancel::<Infallible>(7).unwrap();
    assert_eq!(
        client.queue::<Infallible>(
            7,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::ReusedInvokeId(7))
    );
    client
        .queue::<Infallible>(
            10,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let mut output = [0; 128];
    let n = service_response(10, MmsOperation::Identify, &mut output);
    reply(&mut right, &mut client, &output[..n]);
    client
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(
        client.queue::<Infallible>(
            8,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::ReusedInvokeId(8))
    );
    for id in 11..27 {
        assert_eq!(
            client
                .queue_next::<Infallible>(
                    50,
                    BorrowedMmsRequest::Identify,
                    VariableAccessLimits::default()
                )
                .unwrap(),
            id
        );
        drop(drain_acse(client.acse_mut(), 1));
        client.cancel::<Infallible>(id).unwrap();
    }
    assert_eq!(client.invoke_sequence().unwrap().next_id(), Some(27));
    assert_eq!(client.invoke_sequence().unwrap().admitted_count(), 18);
    let (raw, slots, policy) = client.into_parts_with_invoke_policy();
    let mut client =
        BorrowedMmsClient::new_with_invoke_policy(raw, slots, policy.unwrap()).unwrap();
    assert_eq!(client.invoke_sequence().unwrap().next_id(), Some(27));
    assert_eq!(
        client.queue::<Infallible>(
            10,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::ReusedInvokeId(10))
    );
}
#[test]
fn namespace_end_and_failed_admission_never_advance_or_wrap_cursor() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut slots,
        CallerMmsInvokeSequence::new(u32::MAX - 1),
    )
    .unwrap();
    let invalid = [ObjectName::VmdSpecific(&[0xff])];
    assert!(
        client
            .queue_next::<Infallible>(50, read(&invalid), VariableAccessLimits::default())
            .is_err()
    );
    assert_eq!(
        client.invoke_sequence().unwrap().next_id(),
        Some(u32::MAX - 1)
    );
    while client
        .acse_mut()
        .queue_data::<Infallible>(&[0xa3, 0])
        .is_ok()
    {}
    assert!(
        client
            .queue_next::<Infallible>(
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .is_err()
    );
    assert_eq!(client.invoke_sequence().unwrap().admitted_count(), 0);
    drop(drain_acse(client.acse_mut(), 1));
    assert_eq!(
        client
            .queue_next::<Infallible>(
                5,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .unwrap(),
        u32::MAX - 1
    );
    drop(drain_acse(client.acse_mut(), 1));
    assert_eq!(client.expire_into::<Infallible>(5, &mut [0]).unwrap(), 1);
    assert_eq!(
        client
            .queue_next::<Infallible>(
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .unwrap(),
        u32::MAX
    );
    drop(drain_acse(client.acse_mut(), 1));
    client.cancel::<Infallible>(u32::MAX).unwrap();
    assert_eq!(client.invoke_sequence().unwrap().next_id(), None);
    assert_eq!(client.invoke_sequence().unwrap().admitted_count(), 2);
    assert_eq!(
        client.queue_next::<Infallible>(
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::InvokeNamespaceExhausted)
    );
    assert_eq!(
        client.queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::InvokeNamespaceExhausted)
    );
    assert_eq!(client.pending_count(), 0);
}
#[test]
fn failed_sequence_reattachment_retains_cursor_and_every_owner() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut slots,
        CallerMmsInvokeSequence::new(0),
    )
    .unwrap();
    client
        .queue_next::<Infallible>(
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let (raw, slots, policy) = client.into_parts_with_invoke_policy();
    let failure = BorrowedMmsClient::new_with_invoke_policy(raw, slots, policy.unwrap())
        .err()
        .unwrap();
    assert_eq!(failure.pending_count(), Some(1));
    let (mut raw, slots, policy) = failure.into_parts_with_invoke_policy();
    raw.cancel_operation::<Infallible>(0).unwrap();
    let mut client =
        BorrowedMmsClient::new_with_invoke_policy(raw, slots, policy.unwrap()).unwrap();
    assert_eq!(client.invoke_sequence().unwrap().next_id(), Some(1));
    assert_eq!(client.invoke_sequence().unwrap().admitted_count(), 1);
    assert_eq!(
        client.queue::<Infallible>(
            0,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::ReusedInvokeId(0))
    );
}
