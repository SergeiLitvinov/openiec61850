//! Denied/expired private reads compose with the original finite negative responder.
use super::*;
#[test]
fn negative_envelope_preflight_precedes_sgcb_selection_and_mapping_preserves_original_error() {
    fixture(false, 100, |runtime, model| {
        dispatch(|d| {
            let vars = [scalar(SE)];
            let mut input = [0; 256];
            let size = encode_read_request_into_with_limits(
                77,
                BorrowedReadRequest {
                    specification_with_result: false,
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_slice(&vars),
                    ),
                },
                d.limits.services.services.variables,
                &mut input,
            )
            .unwrap();
            let mut output = [0; 256];
            let invocations = core::cell::Cell::new(0);
            let length = {
                let limits = d.limits.services;
                let mut service = runtime.mms_service::<3, _, _>(model, None, d);
                let mut mapper =
                    |request: BorrowedServerRequest<'_>, error: &CallerSettingServiceError| {
                        invocations.set(invocations.get() + 1);
                        negative_class(request, error)
                    };
                let mut errors = CallerMmsErrorResponder::new(
                    &mut service,
                    &mut mapper,
                    &NEGATIVE_CLASSES,
                    limits,
                )
                .unwrap();
                errors
                    .adapter()
                    .handle_pdu(&input[..size], &mut output)
                    .unwrap()
            };
            assert_eq!(invocations.get(), 1);
            let negative =
                openiec61850_mms::error_pdu::decode_confirmed_error(&output[..length]).unwrap();
            assert_eq!(negative.invoke_id, 77);
            assert_eq!(negative.service_error.error_class, NEGATIVE_CLASSES[0]);
            let vars = [scalar(NAMES[4])];
            let data = [BorrowedData::Unsigned(2)];
            let size = encode_write_request_into_with_limits(
                77,
                BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_slice(&vars),
                    ),
                    values: BorrowedDataValues::from_slice(&data),
                },
                d.limits.services.services.variables,
                &mut input,
            )
            .unwrap();
            for capacity in 0..length {
                let mut out = [0xa5; 256];
                let calls = d.policy.batch;
                {
                    let limits = d.limits.services;
                    let mut service = runtime.mms_service::<3, _, _>(model, None, d);
                    let mut mapper = negative_class;
                    let mut errors = CallerMmsErrorResponder::new(
                        &mut service,
                        &mut mapper,
                        &NEGATIVE_CLASSES,
                        limits,
                    )
                    .unwrap();
                    assert!(
                        errors
                            .adapter()
                            .handle_pdu(&input[..size], &mut out[..capacity])
                            .is_err()
                    );
                }
                assert_eq!(out, [0xa5; 256]);
                assert_eq!(d.policy.batch, calls);
                assert!(runtime.core().current_edit(0).is_none());
            }
        });
    });
}
