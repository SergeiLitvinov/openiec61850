//! Status derivation is never replayed when a completed response waits for transmit capacity.
use super::*;
use crate::{
    fixed_model::{StatusRequestError, StatusRequestHandler, VmdStatus},
    report_control::AssociationId,
    service_tracking::{ServiceResult, ServiceTrackingLimits},
};
use alloc::boxed::Box;
use openiec61850_mms::services::{
    LogicalStatus, PhysicalStatus, StatusResponse, decode_status_response, encode_status_request,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct Handler {
    calls: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
    mode: u8,
}
impl Drop for Handler {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}
impl StatusRequestHandler for Handler {
    fn status_requested(
        &mut self,
        owner: AssociationId,
        extended: bool,
        _current: StatusResponse<'_>,
    ) -> Result<Option<VmdStatus>, StatusRequestError> {
        assert_eq!(owner, AssociationId(0));
        assert!(extended);
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            0 => Ok(None),
            1 => Ok(Some(VmdStatus {
                logical: LogicalStatus::LimitedServicesPermitted,
                physical: PhysicalStatus::PartiallyOperational,
                local_detail: Some((4, vec![0xa0; 256])),
            })),
            _ => Err(StatusRequestError::Rejected),
        }
    }
}

#[test]
fn retained_status_survives_pressure_deadline_reconfiguration_and_handler_removal() {
    for mode in 0..3 {
        scenario(mode);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One original retained reply is followed through stop, configuration, handler teardown and eventual queue admission"
)]
fn scenario(mode: u8) {
    let (_client, mut server, _) = pair();
    let calls = Arc::new(AtomicUsize::new(0));
    let drops = Arc::new(AtomicUsize::new(0));
    server
        .model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    server
        .model
        .set_status_request_handler(Some(Box::new(Handler {
            calls: calls.clone(),
            drops: drops.clone(),
            mode,
        })));
    let blocked = server.connection.stream().block_transmit.clone();
    let receives = server.connection.stream().receive_calls.clone();
    blocked.set(true);
    let mut request = Vec::new();
    encode_status_request(128, true, &mut request);
    let runner = server.connection.runner_mut();
    while runner.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
    assert!(
        runner
            .dispatch_confirmed_pdu::<Infallible, _>(&request, &mut server.model)
            .is_err()
    );
    let saved = runner.prepared_server_output().unwrap().to_vec();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    if mode == 2 {
        assert_eq!(
            openiec61850_mms::error_pdu::decode_confirmed_error(&saved)
                .unwrap()
                .invoke_id,
            128
        );
    } else {
        let (id, status) = decode_status_response(&saved).unwrap();
        assert_eq!(id, 128);
        assert_eq!(status, server.model.status());
    }
    // Disconnect of one owner does not destroy a model-global derivation handler.
    server.model.disconnect(AssociationId(0));
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    server
        .model
        .set_status(StatusResponse {
            logical: LogicalStatus::SupportServicesAllowed,
            physical: PhysicalStatus::NeedsCommissioning,
            local_detail: None,
        })
        .unwrap();
    server.model.set_status_request_handler(None);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    let before = receives.get();
    for _ in 0..3 {
        assert_eq!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::WouldBlock
        );
        assert_eq!(
            server.connection.runner_mut().prepared_server_output(),
            Some(saved.as_slice())
        );
    }
    let expired = OperationContext::new(0, &Clock, &NeverCancel);
    assert!(server.pump(expired, 1).is_err());
    assert_eq!(
        server.connection.runner_mut().prepared_server_output(),
        Some(saved.as_slice())
    );
    assert_eq!(receives.get(), before);
    blocked.set(false);
    let mut admitted = false;
    for _ in 0..30000 {
        server.pump(context(), 1).unwrap();
        assert_eq!(receives.get(), before);
        if let Some(bytes) = server.connection.runner_mut().prepared_server_output() {
            assert_eq!(bytes, saved);
        } else {
            admitted = true;
            break;
        }
    }
    assert!(admitted);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(
        server.model.status().logical,
        LogicalStatus::SupportServicesAllowed
    );
    let records = server
        .model
        .service_tracking()
        .unwrap()
        .query(0, None, 10)
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].object_reference, "$MMS/Status");
    assert_eq!(
        records[0].result,
        if mode == 2 {
            ServiceResult::Failure {
                error_class: 4,
                error_code: 0,
            }
        } else {
            ServiceResult::Success
        }
    );
}
