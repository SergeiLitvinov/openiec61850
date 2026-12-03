//! Exact retained Read identity over the real polling transport.
use super::*;
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One real transport lifecycle tests both explicit and named contracts through substitution, retry and completion"
)]
fn retained_explicit_and_named_members_reject_scope_order_and_selection_substitution() {
    for named in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut slots = [MmsOperationSlot::EMPTY; 1];
        let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
        let mut bytes = [0xa5; 256];
        let contract = {
            let variables = [
                BorrowedVariableSpecification {
                    name: ObjectName::VmdSpecific(b"x"),
                    alternate_access: Some(BorrowedAlternateAccess::Selection(
                        AlternateAccessStep::Index(1),
                    )),
                },
                BorrowedVariableSpecification {
                    name: ObjectName::AssociationSpecific(b"y"),
                    alternate_access: None,
                },
            ];
            let members = BorrowedVariables::from_slice(&variables);
            CallerMmsReadContract::new(
                9,
                BorrowedReadRequest {
                    specification_with_result: true,
                    variables: if named {
                        BorrowedVariableAccess::VariableListName(ObjectName::DomainSpecific {
                            domain_id: b"LD",
                            item_id: b"set",
                        })
                    } else {
                        BorrowedVariableAccess::ListOfVariables(members)
                    },
                },
                named.then_some(members),
                VariableAccessLimits::default(),
                &mut bytes,
            )
            .unwrap()
        };
        client
            .queue_read_with_contract::<Infallible>(50, &contract)
            .unwrap();
        drop(drain_acse(client.acse_mut(), 1));
        assert!(
            client
                .queue_read_with_contract::<Infallible>(50, &contract)
                .is_err()
        );
        let expected: Vec<_> = contract.expected_variables().iter().collect();
        let values = [BorrowedAccessResult::Failure(3); 2];
        let mut output = [0; 256];
        for mode in 0..4 {
            let mut changed = [expected[0], expected[1]];
            match mode {
                0 => changed[0].name = ObjectName::AssociationSpecific(b"x"),
                1 => changed.swap(0, 1),
                2 => {
                    changed[0].alternate_access = Some(BorrowedAlternateAccess::Selection(
                        AlternateAccessStep::Index(0),
                    ));
                }
                _ => changed[0].alternate_access = None,
            }
            let n = encode_read_response_with_specification_into(
                9,
                BorrowedReadResponse {
                    variables: Some(BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_slice(&changed),
                    )),
                    results: BorrowedAccessResults::from_slice(&values),
                },
                VariableAccessLimits::default(),
                &mut output,
            )
            .unwrap();
            reply(&mut right, &mut client, &output[..n]);
            assert!(matches!(
                client.accept_read_response_with_contract::<Infallible>(
                    1,
                    MmsResponseLimits::default(),
                    &contract
                ),
                Err(TypedMmsClientError::Runner(
                    BorrowedMmsRunnerError::VariableAccess(
                        VariableAccessError::ReadSpecificationMismatch
                    )
                ))
            ));
            assert_eq!(client.pending_count(), 1);
            assert!(
                contract
                    .expected_variables()
                    .iter()
                    .eq(expected.iter().copied())
            );
        }
        let variables = BorrowedVariableAccess::ListOfVariables(contract.expected_variables());
        let n = encode_read_response_with_specification_into(
            9,
            BorrowedReadResponse {
                variables: Some(variables),
                results: BorrowedAccessResults::from_slice(&values),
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
        assert!(
            client
                .accept_read_response_with_contract::<Infallible>(1, tight, &contract)
                .is_err()
        );
        assert_eq!(client.pending_count(), 1);
        let response = client
            .accept_read_response_with_contract::<Infallible>(
                1,
                MmsResponseLimits::default(),
                &contract,
            )
            .unwrap();
        assert_eq!(response.read_specification, Some(variables));
        assert_eq!(client.pending_count(), 0);
        client.queue_conclude::<Infallible>().unwrap();
    }
}

#[test]
fn unrelated_reply_preserves_both_operations_and_correlated_negative_retires_only_contract() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let names = [ObjectName::VmdSpecific(b"x")];
    let mut storage = [0xa5; 128];
    let contract = CallerMmsReadContract::new(
        9,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
        },
        None,
        VariableAccessLimits::default(),
        &mut storage,
    )
    .unwrap();
    client
        .queue_read_with_contract::<Infallible>(50, &contract)
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    client
        .queue::<Infallible>(
            3,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let mut output = [0; 128];
    let n = service_response(3, MmsOperation::Identify, &mut output);
    reply(&mut right, &mut client, &output[..n]);
    assert!(
        client
            .accept_read_response_with_contract::<Infallible>(
                1,
                MmsResponseLimits::default(),
                &contract
            )
            .is_err()
    );
    assert_eq!(client.pending_count(), 2);
    assert_eq!(
        client
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap()
            .invoke_id,
        3
    );
    let n = encode_reject_into(
        RejectPdu {
            original_invoke_id: Some(9),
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
        .accept_read_response_with_contract::<Infallible>(
            1,
            MmsResponseLimits::default(),
            &contract,
        )
        .unwrap();
    assert!(matches!(
        response.value,
        BorrowedMmsResponseValue::Negative(_)
    ));
    assert_eq!(client.pending_count(), 0);
    client.queue_conclude::<Infallible>().unwrap();
}
