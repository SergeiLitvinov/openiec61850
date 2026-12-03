//! Composite state and complete original-schema disclosure, with leaf-complete authorization.
use super::*;
const PARENT: ObjectName<'static> = name(b"LLN0$SP$SGCB");
fn attributes(name: ObjectName<'_>) -> BorrowedServerRequest<'_> {
    BorrowedServerRequest {
        invoke_id: 77,
        value: BorrowedMmsRequest::GetVariableAccessAttributes {
            name,
            limits: TypeLimits::default(),
        },
    }
}
fn values(bytes: &[u8]) -> BorrowedDataValues<'_> {
    let response = decode_read_response_borrowed(bytes).unwrap().1;
    let BorrowedAccessResult::Success(BorrowedData::Structure(fields)) =
        response.iter().next().unwrap()
    else {
        panic!("SGCB structure")
    };
    fields
}
#[test]
fn parent_read_uses_current_core_values_and_preserves_output_on_late_leaf_denial() {
    fixture(false, 300_000, |runtime, model| {
        dispatch(|d| {
            assert_eq!(runtime.parent_name(), Some(PARENT));
            let mut names = [name(b"sentinel"); 7];
            assert!(runtime.metadata_names_into(&mut names[..6]).is_err());
            assert!(names.iter().all(|n| *n == name(b"sentinel")));
            assert_eq!(runtime.metadata_names_into(&mut names).unwrap(), 7);
            assert_eq!(names[0], PARENT);
            assert_eq!(&names[1..], &NAMES[2..]);
            let variables = [scalar(PARENT)];
            let request = read(1, &variables);
            let mut output = [0xa5; 1024];
            assert!(
                runtime
                    .handle_mms::<3, _, _>(model, None, request, d, &mut output)
                    .is_err()
            );
            assert_eq!(output, [0xa5; 1024]);
            d.policy.parent = true;
            let required = runtime
                .handle_mms::<3, _, _>(model, None, request, d, &mut output)
                .unwrap()
                .unwrap();
            for capacity in 0..required {
                let mut out = [0xa5; 1024];
                let calls = d.policy.parent_calls;
                assert!(
                    runtime
                        .handle_mms::<3, _, _>(model, None, request, d, &mut out[..capacity])
                        .is_err()
                );
                assert_eq!(out, [0xa5; 1024]);
                assert_eq!(d.policy.parent_calls, calls);
            }
            d.policy.deny_name = Some(NAMES[7]);
            output.fill(0xa5);
            assert!(
                runtime
                    .handle_mms::<3, _, _>(model, None, request, d, &mut output)
                    .is_err()
            );
            assert_eq!(output, [0xa5; 1024]);
            d.policy.deny_name = None;
            runtime.core_mut().select_edit(OWNER, 2, 0).unwrap();
            let length = runtime
                .handle_mms::<3, _, _>(model, None, request, d, &mut output)
                .unwrap()
                .unwrap();
            let fields = values(&output[..length]);
            assert_eq!(fields.len(), 6);
            assert_eq!(fields.iter().nth(2), Some(BorrowedData::Unsigned(2)));
            assert_eq!(fields.iter().nth(5), Some(BorrowedData::Unsigned(300)));
            d.context.now = 300_000;
            let length = runtime
                .handle_mms::<3, _, _>(model, None, request, d, &mut output)
                .unwrap()
                .unwrap();
            let fields = values(&output[..length]);
            assert_eq!(fields.iter().nth(2), Some(BorrowedData::Unsigned(0)));
            assert_eq!(fields.iter().nth(5), Some(BorrowedData::Unsigned(0)));
        });
    });
}
#[test]
fn parent_metadata_uses_original_types_and_requires_every_disclosed_leaf() {
    fixture(false, 100, |runtime, model| {
        dispatch(|d| {
            let mut unchanged = [0xa5; 32];
            assert!(
                runtime
                    .handle_mms::<3, _, _>(model, None, attributes(PARENT), d, &mut unchanged)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(unchanged, [0xa5; 32]);
            assert_eq!(d.policy.metadata_calls, 0);
            d.policy.metadata = true;
            d.limits.metadata = true;
            let request = attributes(PARENT);
            let mut output = [0; 1024];
            let length = runtime
                .handle_mms::<3, _, _>(model, None, request, d, &mut output)
                .unwrap()
                .unwrap();
            let (_, schema) =
                openiec61850_mms::variable_access::type_description::decode_response_borrowed(
                    &output[..length],
                    TypeLimits::default(),
                )
                .unwrap();
            let BorrowedTypeDescription::Structure(fields) = schema.description.node() else {
                panic!("schema")
            };
            assert_eq!(fields.len(), 6);
            assert_eq!(
                fields.iter().nth(5).unwrap().name,
                Some(b"ResvTms".as_slice())
            );
            assert_eq!(
                fields.iter().nth(5).unwrap().description.node(),
                BorrowedTypeDescription::Unsigned(16)
            );
            for capacity in 0..length {
                let calls = d.policy.metadata_calls;
                let mut out = [0xa5; 1024];
                assert!(
                    runtime
                        .handle_mms::<3, _, _>(model, None, request, d, &mut out[..capacity])
                        .is_err()
                );
                assert_eq!(out, [0xa5; 1024]);
                assert_eq!(calls, d.policy.metadata_calls);
            }
            d.policy.deny_name = Some(NAMES[7]);
            output.fill(0xa5);
            assert!(
                runtime
                    .handle_mms::<3, _, _>(model, None, request, d, &mut output)
                    .is_err()
            );
            assert_eq!(output, [0xa5; 1024]);
            d.policy.deny_name = None;
            assert!(
                runtime
                    .handle_mms::<3, _, _>(model, None, attributes(SE), d, &mut output)
                    .unwrap()
                    .is_some()
            );
            assert!(
                runtime
                    .handle_mms::<3, _, _>(model, None, attributes(name(b"other")), d, &mut output)
                    .unwrap()
                    .is_none()
            );
        });
    });
}
#[test]
fn parent_component_commands_use_original_scalar_lifecycle_and_both_permissions() {
    fixture(false, 100, |runtime, model| {
        dispatch(|d| {
            let variables = [BorrowedVariableSpecification {
                name: PARENT,
                alternate_access: Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::Component(b"EditSG"),
                )),
            }];
            let data = [BorrowedData::Unsigned(2)];
            let mut output = [0; 1024];
            let request = write(1, &variables, &data);
            let length = runtime
                .handle_mms::<3, _, _>(model, None, request, d, &mut output)
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&output[..length])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Failure(3))
            );
            assert!(runtime.core().current_edit(0).is_none());
            d.policy.parent = true;
            d.policy.deny_name = Some(NAMES[4]);
            let length = runtime
                .handle_mms::<3, _, _>(model, None, request, d, &mut output)
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&output[..length])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Failure(3))
            );
            assert!(runtime.core().current_edit(0).is_none());
            d.policy.deny_name = None;
            let length = runtime
                .handle_mms::<3, _, _>(model, None, request, d, &mut output)
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&output[..length])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Success)
            );
            assert_eq!(runtime.core().current_edit(0).unwrap().group, 2);
            let length = runtime
                .handle_mms::<3, _, _>(model, None, read(2, &variables), d, &mut output)
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_read_response_borrowed(&output[..length])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(BorrowedAccessResult::Success(BorrowedData::Unsigned(2)))
            );
            let length = runtime
                .handle_mms::<3, _, _>(
                    model,
                    None,
                    write(3, &[scalar(PARENT)], &[BorrowedData::Boolean(false)]),
                    d,
                    &mut output,
                )
                .unwrap()
                .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&output[..length])
                    .unwrap()
                    .1
                    .iter()
                    .next(),
                Some(WriteResult::Failure(10))
            );
            assert_eq!(runtime.core().current_edit(0).unwrap().group, 2);
            assert_eq!(d.handler.calls, 0);
        });
    });
}
#[test]
fn optional_reservation_is_absent_from_five_field_parent_and_schema() {
    fixture_profile(false, 100, false, |runtime, model| {
        dispatch(|d| {
            d.policy.parent = true;
            d.policy.metadata = true;
            d.limits.metadata = true;
            let mut output = [0; 1024];
            let length = runtime
                .handle_mms::<3, _, _>(model, None, read(1, &[scalar(PARENT)]), d, &mut output)
                .unwrap()
                .unwrap();
            assert_eq!(values(&output[..length]).len(), 5);
            let length = runtime
                .handle_mms::<3, _, _>(model, None, attributes(PARENT), d, &mut output)
                .unwrap()
                .unwrap();
            let (_, schema) =
                openiec61850_mms::variable_access::type_description::decode_response_borrowed(
                    &output[..length],
                    TypeLimits::default(),
                )
                .unwrap();
            let BorrowedTypeDescription::Structure(fields) = schema.description.node() else {
                panic!("schema")
            };
            assert_eq!(fields.len(), 5);
        });
    });
}

#[test]
fn conflicting_registered_parent_schema_refuses_composite_access_but_preserves_scalar_service() {
    fixture_bound(false, 100, true, true, |runtime, model| {
        dispatch(|d| {
            d.policy.parent = true;
            d.policy.metadata = true;
            d.limits.metadata = true;
            let mut output = [0xa5; 1024];
            assert!(matches!(
                runtime.handle_mms::<3, _, _>(
                    model,
                    None,
                    read(1, &[scalar(PARENT)]),
                    d,
                    &mut output
                ),
                Err(CallerSettingServiceError::Binding(_))
            ));
            assert_eq!(output, [0xa5; 1024]);
            assert_eq!(d.policy.parent_calls, 0);
            assert!(matches!(
                runtime.handle_mms::<3, _, _>(model, None, attributes(PARENT), d, &mut output),
                Err(CallerSettingServiceError::Binding(_))
            ));
            assert_eq!(output, [0xa5; 1024]);
            assert_eq!(d.policy.metadata_calls, 0);
            assert!(
                runtime
                    .handle_mms::<3, _, _>(
                        model,
                        None,
                        read(1, &[scalar(NAMES[3])]),
                        d,
                        &mut output
                    )
                    .unwrap()
                    .is_some()
            );
            assert_eq!(runtime.core().state().active_group(), 1);
        });
    });
}
