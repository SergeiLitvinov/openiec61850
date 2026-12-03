//! Disabled file profile: bounded correlated Reject, not fatal model dispatch.
//! ISO 9506-2:2003 profile remains PROVISIONAL. Uses the existing project Reject
//! contract (confirmed-request reason 1/1), not a third-party implementation.
use super::FixedModelError;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::{
    error_pdu::{RejectPdu, RejectReason, encode_reject},
    file_service::{FileLimits, decode_file_request_borrowed},
};

pub(super) fn disabled(request: &[u8]) -> Result<Vec<u8>, FixedModelError> {
    // Preserve malformed-PDU behavior: only recognized, structurally valid file
    // requests receive the disabled-profile rejection. No backend/policy is called.
    let (id, _) = decode_file_request_borrowed(request, FileLimits::default())
        .map_err(FixedModelError::File)?;
    let mut response = Vec::new();
    encode_reject(
        RejectPdu {
            original_invoke_id: Some(id),
            reason: RejectReason {
                pdu_type: 1,
                value: 1,
            },
        },
        &mut response,
    )
    .expect("fixed legal Reject reason and correlated unsigned ID");
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authorization::{AuthenticationEvidence, AuthorizationSubject, DenyAll},
        fixed_model::{FixedMmsModel, FixedModelLimits},
        report_control::AssociationId,
        service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService},
    };
    use openiec61850_mms::{
        confirmed::{decode_identify_response, encode_identify_request},
        error_pdu::decode_reject,
        file_service as f,
    };

    fn requests() -> Vec<(u32, Vec<u8>)> {
        let name = f::FileName {
            components: vec![b"source"],
        };
        let dest = f::FileName {
            components: vec![b"destination"],
        };
        let mut requests = Vec::new();
        for kind in 0..7 {
            let id = 100 + kind;
            let mut bytes = Vec::new();
            match kind {
                0 => f::encode_file_open_request(id, &name, 0, FileLimits::default(), &mut bytes)
                    .unwrap(),
                1 => f::encode_file_read_request(id, 1, &mut bytes),
                2 => f::encode_file_close_request(id, 1, &mut bytes),
                3 => f::encode_file_rename_request(
                    id,
                    &name,
                    &dest,
                    FileLimits::default(),
                    &mut bytes,
                )
                .unwrap(),
                4 => f::encode_file_delete_request(id, &name, FileLimits::default(), &mut bytes)
                    .unwrap(),
                5 => f::encode_file_directory_request(
                    id,
                    None,
                    None,
                    FileLimits::default(),
                    &mut bytes,
                )
                .unwrap(),
                _ => f::encode_obtain_file_request(
                    id,
                    &name,
                    &dest,
                    FileLimits::default(),
                    &mut bytes,
                )
                .unwrap(),
            }
            requests.push((id, bytes));
        }
        requests
    }

    #[test]
    fn disabled_file_profile_rejects_all_seven_services_with_owned_ids_and_failure_history() {
        let requests = requests();
        for authorized in [false, true] {
            let mut model = FixedMmsModel::new_variables(
                b"vendor",
                b"model",
                b"revision",
                Vec::new(),
                FixedModelLimits::default(),
            )
            .unwrap();
            model
                .enable_service_tracking(ServiceTrackingLimits::default())
                .unwrap();
            let owner = AssociationId(9);
            for (id, request) in &requests {
                let budget = disabled(request).unwrap().len();
                let dispatch = |model: &mut FixedMmsModel, maximum| {
                    if authorized {
                        let subject = AuthorizationSubject {
                            association: owner,
                            principal: None,
                            evidence: AuthenticationEvidence {
                                acse: false,
                                tls: false,
                            },
                        };
                        model.dispatch_for_connection(
                            request,
                            owner,
                            Some((subject, &DenyAll)),
                            maximum,
                        )
                    } else {
                        model.dispatch_association_with_response_limit(request, owner, maximum)
                    }
                };
                assert!(matches!(
                    dispatch(&mut model, budget - 1),
                    Err(FixedModelError::ResourceLimit("negative response bytes"))
                ));
                let response = dispatch(&mut model, budget).unwrap();
                assert_eq!(response.len(), budget);
                let rejection = decode_reject(&response).unwrap();
                assert_eq!(rejection.original_invoke_id, Some(*id));
                assert_eq!(
                    rejection.reason,
                    RejectReason {
                        pdu_type: 1,
                        value: 1
                    }
                );
                let history = model.service_tracking().unwrap();
                let record = history.latest().unwrap();
                assert_eq!(record.association, owner);
                assert_eq!(record.service, TrackedService::File);
                assert!(model.files.is_none());
            }
            let records = model
                .service_tracking()
                .unwrap()
                .query(0, Some(owner), 100)
                .unwrap();
            // Rename contributes source and destination records with the same refusal.
            assert_eq!(records.len(), 2 * (requests.len() + 1));
            assert!(records.iter().all(|record| record.result
                == ServiceResult::Failure {
                    error_class: 4,
                    error_code: 0,
                }));
            let mut request = Vec::new();
            encode_identify_request(200, &mut request);
            let response = model.dispatch_association(&request, owner).unwrap();
            assert_eq!(decode_identify_response(&response).unwrap().0, 200);
        }
    }

    #[test]
    fn malformed_file_request_does_not_become_disabled_profile_rejection() {
        let mut model = FixedMmsModel::new_variables(
            b"vendor",
            b"model",
            b"revision",
            Vec::new(),
            FixedModelLimits::default(),
        )
        .unwrap();
        // Valid confirmed envelope, FileClose with missing INTEGER contents.
        let request = b"\xa0\x06\x02\x01\x01\x9f\x4a\x00";
        assert!(matches!(
            model.dispatch(request),
            Err(FixedModelError::File(_))
        ));
        let mut request = Vec::new();
        encode_identify_request(2, &mut request);
        assert_eq!(
            decode_identify_response(&model.dispatch(&request).unwrap())
                .unwrap()
                .0,
            2
        );
    }
}
