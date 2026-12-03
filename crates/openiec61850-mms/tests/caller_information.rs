//! Information services compose with the original handler and shared typed MMS adapter.
use openiec61850_mms::{confirmed::*, runner::BorrowedMmsRequest, server::*, services::*};
fn identity() -> IdentifyResponse<'static> {
    IdentifyResponse {
        vendor_name: b"openiec61850",
        model_name: b"caller IED",
        revision: b"test",
    }
}
fn status() -> StatusResponse<'static> {
    StatusResponse {
        logical: LogicalStatus::StateChangesAllowed,
        physical: PhysicalStatus::Operational,
        local_detail: None,
    }
}
#[test]
fn identity_and_status_share_typed_dispatch_and_do_not_call_fallback() {
    let mut calls = 0;
    let fallback = |_: BorrowedServerRequest<'_>, _: &mut [u8]| {
        calls += 1;
        Err::<usize, _>(7u8)
    };
    let mut handler = CallerMmsInformationServices::new(
        fallback,
        identity(),
        status(),
        ServerServiceLimits::default(),
    );
    let mut request = [0; 64];
    let mut response = [0x55; 128];
    let used = encode_identify_request_into(129, &mut request).unwrap();
    let n = handler
        .adapter()
        .handle_pdu(&request[..used], &mut response)
        .unwrap();
    assert_eq!(
        decode_identify_response(&response[..n]).unwrap(),
        (129, identity())
    );
    assert!(response[n..].iter().all(|b| *b == 0x55));
    for extended in [false, true] {
        let used = encode_status_request_into(2, extended, &mut request).unwrap();
        let n = handler
            .adapter()
            .handle_pdu(&request[..used], &mut response)
            .unwrap();
        assert_eq!(
            decode_status_response(&response[..n]).unwrap(),
            (2, status())
        );
    }
    let changed = StatusResponse {
        physical: PhysicalStatus::NeedsCommissioning,
        ..status()
    };
    handler.set_status(changed);
    let used = encode_status_request_into(3, true, &mut request).unwrap();
    let n = handler
        .adapter()
        .handle_pdu(&request[..used], &mut response)
        .unwrap();
    assert_eq!(
        decode_status_response(&response[..n]).unwrap(),
        (3, changed)
    );
    let _ = handler.into_services();
    assert_eq!(calls, 0);
}
#[test]
fn information_short_output_preserves_bytes_and_delegation_preserves_error() {
    let mut calls = 0;
    let fallback = |_: BorrowedServerRequest<'_>, _: &mut [u8]| {
        calls += 1;
        Err::<usize, _>(7u8)
    };
    let mut handler = CallerMmsInformationServices::new(
        fallback,
        identity(),
        status(),
        ServerServiceLimits::default(),
    );
    for value in [
        BorrowedMmsRequest::Identify,
        BorrowedMmsRequest::Status(true),
    ] {
        let request = BorrowedServerRequest {
            invoke_id: 129,
            value,
        };
        let mut complete = [0; 128];
        let required = handler.handle_service(request, &mut complete).unwrap();
        for capacity in 0..required {
            let mut output = [0x55; 128];
            assert!(
                handler
                    .handle_service(request, &mut output[..capacity])
                    .is_err()
            );
            assert_eq!(output, [0x55; 128]);
        }
    }
    let mut output = [0x55; 128];
    assert_eq!(
        handler.handle_service(
            BorrowedServerRequest {
                invoke_id: 1,
                value: BorrowedMmsRequest::GetNameList(GetNameListRequest {
                    object_class: ObjectClass::NamedVariable,
                    object_scope: ObjectScope::VmdSpecific,
                    continue_after: None
                })
            },
            &mut output
        ),
        Err(CallerMmsInformationError::Service(7))
    );
    assert_eq!(output, [0x55; 128]);
    let _ = handler.into_services();
    assert_eq!(calls, 1);
}
#[test]
fn information_pdu_cap_is_applied_before_emission() {
    let fallback = |_: BorrowedServerRequest<'_>, _: &mut [u8]| Err::<usize, _>(7u8);
    let mut handler = CallerMmsInformationServices::new(
        fallback,
        identity(),
        status(),
        ServerServiceLimits {
            max_pdu_size: 1,
            ..Default::default()
        },
    );
    let mut output = [0x55; 128];
    assert!(
        handler
            .handle_service(
                BorrowedServerRequest {
                    invoke_id: 1,
                    value: BorrowedMmsRequest::Identify
                },
                &mut output
            )
            .is_err()
    );
    assert_eq!(output, [0x55; 128]);
}
