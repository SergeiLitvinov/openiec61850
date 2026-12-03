//! Request-handler admission, state/output atomicity and suppression on denied/bad requests.
use super::*;
use alloc::boxed::Box;
use std::sync::{Arc, Mutex};

struct Handler {
    calls: Arc<Mutex<Vec<(AssociationId, bool)>>>,
    action: u8,
}
impl StatusRequestHandler for Handler {
    fn status_requested(
        &mut self,
        owner: AssociationId,
        extended: bool,
        current: StatusResponse<'_>,
    ) -> Result<Option<VmdStatus>, StatusRequestError> {
        self.calls.lock().unwrap().push((owner, extended));
        assert_eq!(current.logical, LogicalStatus::StateChangesAllowed);
        if self.action == 0 {
            return Ok(None);
        }
        if self.action == 1 {
            return Err(StatusRequestError::Rejected);
        }
        Ok(Some(VmdStatus {
            logical: LogicalStatus::LimitedServicesPermitted,
            physical: PhysicalStatus::Inoperable,
            local_detail: Some((
                if self.action == 2 { 8 } else { 0 },
                vec![0; if self.action == 3 { 257 } else { 256 }],
            )),
        }))
    }
}

#[test]
fn malformed_denied_and_impossible_budgets_do_not_invoke_the_handler() {
    let mut model = model();
    let calls = Arc::new(Mutex::new(Vec::new()));
    model.set_status_request_handler(Some(Box::new(Handler {
        calls: calls.clone(),
        action: 0,
    })));
    let mut request = Vec::new();
    encode_status_request(8, true, &mut request);
    model
        .dispatch_authorized(&request, subject(), &DenyAll)
        .unwrap();
    assert!(
        model
            .dispatch_association_with_response_limit(&request, subject().association, 0)
            .is_err()
    );
    assert!(
        model
            .dispatch_authorized(&request[..request.len() - 1], subject(), &Permit)
            .is_err()
    );
    assert!(calls.lock().unwrap().is_empty());
    model
        .dispatch_authorized(&request, subject(), &Permit)
        .unwrap();
    assert_eq!(*calls.lock().unwrap(), [(subject().association, true)]);
    model.set_status_request_handler(None);
    model
        .dispatch_authorized(&request, subject(), &Permit)
        .unwrap();
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn rejected_invalid_and_unfittable_derived_snapshots_preserve_state_and_are_correlated() {
    for action in 1..=4 {
        let mut model = model();
        let calls = Arc::new(Mutex::new(Vec::new()));
        model.set_status_request_handler(Some(Box::new(Handler {
            calls: calls.clone(),
            action,
        })));
        let mut request = Vec::new();
        encode_status_request(128, false, &mut request);
        let response = model
            .dispatch_authorized_with_response_limit(&request, subject(), &Permit, 32)
            .unwrap();
        let error = openiec61850_mms::error_pdu::decode_confirmed_error(&response).unwrap();
        assert_eq!(error.invoke_id, 128);
        assert_eq!(error.service_error.error_class.class, 4);
        assert_eq!(error.service_error.error_class.value, 0);
        assert_eq!(model.status().logical, LogicalStatus::StateChangesAllowed);
        assert!(model.status().local_detail.is_none());
        assert_eq!(*calls.lock().unwrap(), [(subject().association, false)]);
    }
}

#[test]
fn status_audit_distinguishes_preflight_refusal_from_handler_rejection() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits};

    let mut model = model();
    model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    model.set_status_request_handler(Some(Box::new(Handler {
        calls: calls.clone(),
        action: 1,
    })));
    let id = 128;
    let owner = subject().association;
    let mut request = Vec::new();
    encode_status_request(id, true, &mut request);
    let minimum = measure_status_response(id, model.status()).unwrap();
    let before = model.status().logical;
    let refused = model
        .dispatch_for_connection(&request, owner, Some((subject(), &Permit)), minimum - 1)
        .unwrap();
    assert!(calls.lock().unwrap().is_empty());
    let rejected = model
        .dispatch_for_connection(&request, owner, Some((subject(), &Permit)), minimum)
        .unwrap();
    assert_eq!(*calls.lock().unwrap(), [(owner, true)]);
    assert_eq!(model.status().logical, before);
    let records = model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 2)
        .unwrap();
    assert_eq!(records.len(), 2);
    for ((reply, record), class) in [refused, rejected].iter().zip(records).zip([3, 4]) {
        let error = openiec61850_mms::error_pdu::decode_confirmed_error(reply).unwrap();
        assert_eq!(error.invoke_id, id);
        assert_eq!(error.service_error.error_class.class, class);
        assert_eq!(record.object_reference, "$MMS/Status");
        assert_eq!(
            record.result,
            ServiceResult::Failure {
                error_class: class,
                error_code: 0
            }
        );
    }
}

#[test]
fn exact_minimum_status_budget_invokes_derivation_once() {
    for id in [127, 128, u32::MAX] {
        let mut model = model();
        let calls = Arc::new(Mutex::new(Vec::new()));
        model.set_status_request_handler(Some(Box::new(Handler {
            calls: calls.clone(),
            action: 0,
        })));
        let mut request = Vec::new();
        encode_status_request(id, false, &mut request);
        let mut expected = Vec::new();
        openiec61850_mms::services::encode_status_response(id, model.status(), &mut expected)
            .unwrap();
        assert!(matches!(
            model.dispatch_authorized_with_response_limit(
                &request,
                subject(),
                &Permit,
                expected.len() - 1
            ),
            Err(FixedModelError::ResourceLimit("status response bytes"))
        ));
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(
            model
                .dispatch_authorized_with_response_limit(
                    &request,
                    subject(),
                    &Permit,
                    expected.len()
                )
                .unwrap(),
            expected
        );
        assert_eq!(*calls.lock().unwrap(), [(subject().association, false)]);
    }
}

#[test]
fn valid_derivation_commits_only_with_a_fitting_reply_and_delivers_current_state() {
    use openiec61850_mms::services::encode_status_response;

    for id in [127, 128, u32::MAX] {
        let mut model = model();
        let calls = Arc::new(Mutex::new(Vec::new()));
        model.set_status_request_handler(Some(Box::new(Handler {
            calls: calls.clone(),
            action: 4,
        })));
        let mut request = Vec::new();
        encode_status_request(id, true, &mut request);
        let expected = StatusResponse {
            logical: LogicalStatus::LimitedServicesPermitted,
            physical: PhysicalStatus::Inoperable,
            local_detail: Some(BitString {
                unused_bits: 0,
                bytes: &[0; 256],
            }),
        };
        let mut wire = Vec::new();
        encode_status_response(id, expected, &mut wire).unwrap();
        let refusal = model
            .dispatch_authorized_with_response_limit(&request, subject(), &Permit, wire.len() - 1)
            .unwrap();
        let error = openiec61850_mms::error_pdu::decode_confirmed_error(&refusal).unwrap();
        assert_eq!(error.invoke_id, id);
        assert_eq!(error.service_error.error_class.class, 4);
        assert!(model.status().local_detail.is_none());

        let response = model
            .dispatch_authorized_with_response_limit(&request, subject(), &Permit, wire.len())
            .unwrap();
        assert_eq!(response, wire);
        assert_eq!(decode_status_response(&response).unwrap(), (id, expected));
        assert_eq!(model.status(), expected);
        assert_eq!(*calls.lock().unwrap(), [(subject().association, true); 2]);
    }
}

#[cfg(not(feature = "std"))]
use alloc::vec;
