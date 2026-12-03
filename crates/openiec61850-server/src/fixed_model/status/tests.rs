//! Original hosted Status dispatch, ownership, policy and wire-budget scenarios.
use super::*;
use crate::{
    authorization::{
        AuthenticationEvidence, AuthorizationDecision, AuthorizationPolicy, AuthorizationRequest,
        AuthorizationSubject, AuthorizedService, DenyAll,
    },
    fixed_model::FixedModelLimits,
    report_control::AssociationId,
};
use openiec61850_mms::services::{decode_status_response, encode_status_request};
mod handler;

fn model() -> FixedMmsModel {
    FixedMmsModel::new_variables(
        b"test",
        b"status",
        b"1",
        Vec::new(),
        FixedModelLimits::default(),
    )
    .unwrap()
}
struct Permit;
impl AuthorizationPolicy for Permit {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        assert_eq!(request.object_reference, "$MMS/Status");
        assert_eq!(request.service, AuthorizedService::Read);
        AuthorizationDecision::Permit
    }
}
fn subject() -> AuthorizationSubject<'static> {
    AuthorizationSubject {
        association: AssociationId(7),
        principal: None,
        evidence: AuthenticationEvidence {
            acse: false,
            tls: false,
        },
    }
}

#[test]
fn configured_states_and_both_derivation_flags_return_a_copied_snapshot() {
    let mut model = model();
    assert_eq!(model.status().logical, LogicalStatus::StateChangesAllowed);
    assert_eq!(model.status().physical, PhysicalStatus::Operational);
    assert!(model.status().local_detail.is_none());
    for logical in [
        LogicalStatus::StateChangesAllowed,
        LogicalStatus::NoStateChangesAllowed,
        LogicalStatus::LimitedServicesPermitted,
        LogicalStatus::SupportServicesAllowed,
    ] {
        for physical in [
            PhysicalStatus::Operational,
            PhysicalStatus::PartiallyOperational,
            PhysicalStatus::Inoperable,
            PhysicalStatus::NeedsCommissioning,
        ] {
            let mut detail = [0xa0];
            model
                .set_status(StatusResponse {
                    logical,
                    physical,
                    local_detail: Some(BitString {
                        unused_bits: 4,
                        bytes: &detail,
                    }),
                })
                .unwrap();
            detail[0] = 0xf0;
            assert_eq!(detail, [0xf0]);
            for extended in [false, true] {
                let mut request = Vec::new();
                encode_status_request(128, extended, &mut request);
                let response = model
                    .dispatch_authorized(&request, subject(), &Permit)
                    .unwrap();
                let (id, state) = decode_status_response(&response).unwrap();
                assert_eq!(id, 128);
                assert_eq!(state.logical, logical);
                assert_eq!(state.physical, physical);
                assert_eq!(
                    state.local_detail,
                    Some(BitString {
                        unused_bits: 4,
                        bytes: &[0xa0]
                    })
                );
            }
        }
    }
}

#[test]
fn denied_malformed_and_too_small_requests_do_not_mutate_the_status() {
    let mut model = model();
    let initial = (model.status().logical, model.status().physical);
    let mut request = Vec::new();
    encode_status_request(9, true, &mut request);
    let denied = model
        .dispatch_authorized(&request, subject(), &DenyAll)
        .unwrap();
    let error = openiec61850_mms::error_pdu::decode_confirmed_error(&denied).unwrap();
    assert_eq!(error.invoke_id, 9);
    assert_eq!(error.service_error.error_class.class, 7);
    assert_eq!(error.service_error.error_class.value, 3);
    let response = model.dispatch(&request).unwrap();
    assert_eq!(
        model
            .dispatch_association_with_response_limit(&request, AssociationId(0), response.len())
            .unwrap(),
        response
    );
    assert!(
        model
            .dispatch_association_with_response_limit(
                &request,
                AssociationId(0),
                response.len() - 1
            )
            .is_err()
    );
    request.pop();
    request[1] -= 1;
    *request.last_mut().unwrap() = 0;
    assert!(
        model
            .dispatch_authorized(&request, subject(), &DenyAll)
            .is_err()
    );
    assert_eq!(model.status().logical, initial.0);
    assert_eq!(model.status().physical, initial.1);
}

#[test]
fn detail_admission_is_atomic_at_padding_and_capacity_boundaries() {
    let mut model = model();
    let detail = [0u8; 256];
    let state = StatusResponse {
        logical: LogicalStatus::LimitedServicesPermitted,
        physical: PhysicalStatus::Inoperable,
        local_detail: Some(BitString {
            unused_bits: 0,
            bytes: &detail,
        }),
    };
    let owned_detail = detail.to_vec();
    let storage = owned_detail.as_ptr();
    model
        .set_owned_status(VmdStatus {
            logical: state.logical,
            physical: state.physical,
            local_detail: Some((0, owned_detail)),
        })
        .unwrap();
    assert_eq!(model.status().local_detail.unwrap().bytes.as_ptr(), storage);
    for invalid in [
        BitString {
            unused_bits: 8,
            bytes: &[0],
        },
        BitString {
            unused_bits: 1,
            bytes: &[1],
        },
        BitString {
            unused_bits: 1,
            bytes: &[],
        },
        BitString {
            unused_bits: 0,
            bytes: &[0; 257],
        },
    ] {
        assert!(
            model
                .set_status(StatusResponse {
                    local_detail: Some(invalid),
                    ..state
                })
                .is_err()
        );
        assert_eq!(model.status(), state);
    }
    model
        .set_status(StatusResponse {
            local_detail: None,
            ..state
        })
        .unwrap();
    assert!(model.status().local_detail.is_none());
}
