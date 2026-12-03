//! Whole live URCBs participate in original scoped lists and protected mixed reads.
use super::*;
const PARENT: ObjectName<'static> = name(b"LLN0$RP$r1");
#[test]
fn named_parent_and_ordinary_read_preserve_scope_and_all_nested_permissions() {
    fixture(|group, metrics| {
        metrics[0].parent.set(true);
        let names = [PARENT, INPUT];
        let list = ObjectName::AssociationSpecific(b"parent");
        let definition = BorrowedNamedVariableList {
            name: list,
            variables: BorrowedVariables::from_names(&names),
        };
        let state = State::default();
        data(
            &state,
            &[(definition, Some(OWNER.id))],
            CallerMmsDataServiceLimits::default(),
            |services| {
                let request = BorrowedServerRequest {
                    invoke_id: 1,
                    value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                        variables: BorrowedVariableAccess::VariableListName(list),
                        specification_with_result: true,
                    }),
                };
                let mut out = [0; 1024];
                let mut failures = Vec::new();
                let len = dispatch(services, group, request, &mut failures, &mut out)
                    .unwrap()
                    .unwrap();
                let response = decode_read_response_with_specification_borrowed(
                    &out[..len],
                    VariableAccessLimits::default(),
                )
                .unwrap()
                .1;
                assert_eq!(
                    response.variables,
                    Some(BorrowedVariableAccess::VariableListName(list))
                );
                let mut values = response.results.iter();
                assert!(
                    matches!(values.next(),Some(BorrowedAccessResult::Success(BorrowedData::Structure(fields))) if fields.len()==11)
                );
                assert_eq!(
                    values.next(),
                    Some(BorrowedAccessResult::Success(BorrowedData::Integer(1)))
                );
                assert_eq!(
                    failures,
                    [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                );
                assert_eq!(metrics[0].parent_calls.get(), 1);
                assert_eq!(metrics[0].leaf_calls.get(), 11);
                assert_eq!(state.members.get(), 2);
                assert!(group.endpoints[0].runtime().owner().is_none());
            },
        );
    });
}
#[test]
fn mixed_parent_refusal_preserves_output_and_parent_write_cannot_bypass_lifecycle() {
    fixture(|group, metrics| {
        let state = State::default();
        data(
            &state,
            &[],
            CallerMmsDataServiceLimits::default(),
            |services| {
                let names = [PARENT, INPUT];
                let mut out = [0xa5; 1024];
                let mut failures = Vec::new();
                assert!(
                    dispatch(services, group, read(1, &names), &mut failures, &mut out).is_err()
                );
                assert_eq!(out, [0xa5; 1024]);
                assert_eq!(metrics[0].parent_calls.get(), 1);
                assert_eq!(metrics[0].leaf_calls.get(), 0);
                assert_eq!(state.members.get(), 0);
                let len = dispatch(
                    services,
                    group,
                    write(
                        2,
                        &names,
                        &[BorrowedData::Boolean(true), BorrowedData::Integer(9)],
                    ),
                    &mut failures,
                    &mut out,
                )
                .unwrap()
                .unwrap();
                let mut results = decode_write_response_borrowed(&out[..len])
                    .unwrap()
                    .1
                    .iter();
                assert_eq!(results.next(), Some(WriteResult::Failure(5)));
                assert_eq!(results.next(), Some(WriteResult::Success));
                assert_eq!(failures.len(), 1);
                assert_eq!(failures[0].0, 0);
                assert!(group.endpoints[0].runtime().owner().is_none());
            },
        );
    });
}
