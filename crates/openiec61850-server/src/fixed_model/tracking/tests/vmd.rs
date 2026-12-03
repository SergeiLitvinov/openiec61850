//! Synthetic VMD audit references match the authorization namespace on success and denial.
use super::*;
use openiec61850_mms::{
    confirmed::encode_identify_request,
    services::{
        GetNameListRequest, ObjectClass, ObjectScope, encode_get_name_list_request,
        encode_status_request,
    },
};

#[test]
fn vmd_history_uses_exact_policy_references_for_success_and_denial() {
    let mut model = model();
    let owner = AssociationId(11);
    let mut identify = Vec::new();
    encode_identify_request(1, &mut identify);
    let mut names = Vec::new();
    encode_get_name_list_request(
        2,
        GetNameListRequest {
            object_class: ObjectClass::Domain,
            object_scope: ObjectScope::VmdSpecific,
            continue_after: None,
        },
        &mut names,
    )
    .unwrap();
    let mut status = Vec::new();
    encode_status_request(3, true, &mut status);
    for (request, reference) in [
        (identify, "$MMS/Identify"),
        (names, "$MMS/GetNameList"),
        (status, "$MMS/Status"),
    ] {
        model.dispatch_association(&request, owner).unwrap();
        let record = model.service_tracking().unwrap().latest().unwrap();
        assert_eq!(record.object_reference, reference);
        assert_eq!(record.service, TrackedService::Read);
        assert_eq!(record.association, owner);
        assert_eq!(record.result, ServiceResult::Success);
        model
            .dispatch_authorized(&request, subject(owner), &DenyAll)
            .unwrap();
        let record = model.service_tracking().unwrap().latest().unwrap();
        assert_eq!(record.object_reference, reference);
        assert_eq!(
            record.result,
            ServiceResult::Failure {
                error_class: 7,
                error_code: 3
            }
        );
    }
    assert_eq!(
        model
            .service_tracking()
            .unwrap()
            .query(0, Some(owner), 10)
            .unwrap()
            .len(),
        6
    );
}
