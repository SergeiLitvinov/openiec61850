//! Shape refusal leaves both caller-owned registries and the wire queue reusable.
use super::*;
#[test]
fn selected_shape_failure_preserves_caller_registry_and_original_invoke_id() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut caller = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let variables = [BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b"value"),
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::IndexRange {
                low_index: 0,
                number_of_elements: 2,
            },
        )),
    }];
    let one = [BorrowedData::Integer(9)];
    let values = [BorrowedData::Array(BorrowedDataValues::from_slice(&one))];
    let request = BorrowedMmsRequest::Write(BorrowedWriteRequest {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
            &variables,
        )),
        values: BorrowedDataValues::from_slice(&values),
    });
    assert!(matches!(
        caller.queue::<Infallible>(7, 50, request, VariableAccessLimits::default()),
        Err(TypedMmsClientError::Runner(
            BorrowedMmsRunnerError::VariableAccess(
                VariableAccessError::WriteSelectionShapeMismatch { member: 0 }
            )
        ))
    ));
    assert_eq!(caller.pending_count(), 0);
    assert_eq!(drain_acse(caller.acse_mut(), 1).bytes, [] as [u8; 0]);
    let names = [ObjectName::VmdSpecific(b"value")];
    caller
        .queue::<Infallible>(7, 50, read(&names), VariableAccessLimits::default())
        .unwrap();
    assert_eq!(caller.pending_count(), 1);
    assert_eq!(
        caller.pending_operation(7),
        Some(MmsOperation::Read {
            expected_count: Some(1)
        })
    );
    assert_ne!(drain_acse(caller.acse_mut(), 1).bytes, [] as [u8; 0]);
}
