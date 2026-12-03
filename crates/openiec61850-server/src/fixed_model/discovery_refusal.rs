//! Original GetNameList refusal regression; existing access/error mapping is retained.
use super::*;
use crate::authorization::{AuthenticationEvidence, DenyAll};
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::{
    error_pdu::decode_confirmed_error,
    services::{GetNameListRequest, encode_get_name_list_request},
};
#[test]
fn denied_directory_is_correlated_validated_and_does_not_prevent_next_dispatch() {
    let mut model =
        FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap();
    let subject = AuthorizationSubject {
        association: AssociationId(7),
        principal: None,
        evidence: AuthenticationEvidence::default(),
    };
    let mut request = Vec::new();
    encode_get_name_list_request(
        17,
        GetNameListRequest {
            object_class: ObjectClass::Domain,
            object_scope: ObjectScope::VmdSpecific,
            continue_after: None,
        },
        &mut request,
    )
    .unwrap();
    let response = model
        .dispatch_authorized(&request, subject, &DenyAll)
        .unwrap();
    let error = decode_confirmed_error(&response).unwrap();
    assert_eq!(error.invoke_id, 17);
    assert_eq!(error.service_error.error_class.class, 7);
    assert_eq!(error.service_error.error_class.value, 3);
    assert!(model.dispatch(&request).is_ok());
    request.pop();
    assert!(
        model
            .dispatch_authorized(&request, subject, &DenyAll)
            .is_err()
    );
}
