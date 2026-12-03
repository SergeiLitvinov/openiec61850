//! Runtime-independent client operations for core MMS discovery services.
//!
//! Standard baseline: ISO 9506-1:2003 and ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::association::{AssociationError, ClientAssociation};
use crate::confirmed::{
    ConfirmedError, IdentifyResponse, decode_identify_response, encode_identify_request,
};
use crate::services::{
    GetNameListRequest, GetNameListResponse, ServiceError, StatusResponse,
    decode_get_name_list_response, decode_status_response, encode_get_name_list_request,
    encode_status_request,
};

/// Core MMS client-service operation error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientServiceError {
    /// Association state or invoke-ID tracking failed.
    Association(AssociationError),
    /// Confirmed Identify PDU decoding failed.
    Confirmed(ConfirmedError),
    /// Status or GetNameList codec failed.
    Service(ServiceError),
}

impl fmt::Display for ClientServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Association(error) => error.fmt(formatter),
            Self::Confirmed(error) => error.fmt(formatter),
            Self::Service(error) => error.fmt(formatter),
        }
    }
}

impl Error for ClientServiceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Association(error) => Some(error),
            Self::Confirmed(error) => Some(error),
            Self::Service(error) => Some(error),
        }
    }
}

impl From<AssociationError> for ClientServiceError {
    fn from(error: AssociationError) -> Self {
        Self::Association(error)
    }
}

impl From<ConfirmedError> for ClientServiceError {
    fn from(error: ConfirmedError) -> Self {
        Self::Confirmed(error)
    }
}

impl From<ServiceError> for ClientServiceError {
    fn from(error: ServiceError) -> Self {
        Self::Service(error)
    }
}

fn register_encoded(
    association: &mut ClientAssociation,
    invoke_id: u32,
    deadline: u64,
    encoded: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), ClientServiceError> {
    association.register_confirmed(invoke_id, deadline)?;
    output.extend_from_slice(encoded);
    Ok(())
}

/// Starts an Identify operation atomically.
///
/// # Errors
///
/// Returns [`ClientServiceError`] unless associated or when the invoke-ID limit is reached.
pub fn begin_identify(
    association: &mut ClientAssociation,
    invoke_id: u32,
    deadline: u64,
    output: &mut Vec<u8>,
) -> Result<(), ClientServiceError> {
    let mut encoded = Vec::new();
    encode_identify_request(invoke_id, &mut encoded);
    register_encoded(association, invoke_id, deadline, &encoded, output)
}

/// Completes an Identify operation before its deadline.
///
/// # Errors
///
/// Returns [`ClientServiceError`] for malformed, unknown, or expired responses.
pub fn finish_identify<'a>(
    association: &mut ClientAssociation,
    input: &'a [u8],
    now: u64,
) -> Result<IdentifyResponse<'a>, ClientServiceError> {
    let (invoke_id, response) = decode_identify_response(input)?;
    association.complete_confirmed_at(invoke_id, now)?;
    Ok(response)
}

/// Starts a Status operation atomically.
///
/// # Errors
///
/// Returns [`ClientServiceError`] unless associated or when the invoke-ID limit is reached.
pub fn begin_status(
    association: &mut ClientAssociation,
    invoke_id: u32,
    deadline: u64,
    extended_derivation: bool,
    output: &mut Vec<u8>,
) -> Result<(), ClientServiceError> {
    let mut encoded = Vec::new();
    encode_status_request(invoke_id, extended_derivation, &mut encoded);
    register_encoded(association, invoke_id, deadline, &encoded, output)
}

/// Completes a Status operation before its deadline.
///
/// # Errors
///
/// Returns [`ClientServiceError`] for malformed, unknown, or expired responses.
pub fn finish_status<'a>(
    association: &mut ClientAssociation,
    input: &'a [u8],
    now: u64,
) -> Result<StatusResponse<'a>, ClientServiceError> {
    let (invoke_id, response) = decode_status_response(input)?;
    association.complete_confirmed_at(invoke_id, now)?;
    Ok(response)
}

/// Starts one page of a GetNameList operation atomically.
///
/// # Errors
///
/// Returns [`ClientServiceError`] for invalid request fields, association state, or capacity.
pub fn begin_get_name_list(
    association: &mut ClientAssociation,
    invoke_id: u32,
    deadline: u64,
    request: GetNameListRequest<'_>,
    output: &mut Vec<u8>,
) -> Result<(), ClientServiceError> {
    let mut encoded = Vec::new();
    encode_get_name_list_request(invoke_id, request, &mut encoded)?;
    register_encoded(association, invoke_id, deadline, &encoded, output)
}

/// Completes one GetNameList page before its deadline.
///
/// # Errors
///
/// Returns [`ClientServiceError`] for malformed, unknown, expired, or oversized responses.
pub fn finish_get_name_list<'a>(
    association: &mut ClientAssociation,
    input: &'a [u8],
    now: u64,
) -> Result<GetNameListResponse<'a>, ClientServiceError> {
    let (invoke_id, response) = decode_get_name_list_response(input)?;
    association.complete_confirmed_at(invoke_id, now)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::association::AssociationState;
    use crate::confirmed::{IdentifyResponse, encode_identify_response};
    use crate::services::{
        LogicalStatus, ObjectClass, ObjectScope, PhysicalStatus, encode_get_name_list_response,
        encode_status_response,
    };
    use crate::{BitString, InitiateRequest, InitiateResponse, encode_initiate_response};

    const BITS: BitString<'static> = BitString {
        unused_bits: 0,
        bytes: &[0x80],
    };

    fn associated() -> ClientAssociation {
        let mut association = ClientAssociation::new();
        let request = InitiateRequest {
            local_detail_calling: None,
            proposed_max_outstanding_calling: 4,
            proposed_max_outstanding_called: 4,
            proposed_nesting_level: None,
            proposed_version: 1,
            proposed_parameter_cbb: BITS,
            services_supported_calling: BITS,
        };
        association
            .begin(request, 100, &mut Vec::new())
            .expect("begin association");
        let mut response = Vec::new();
        encode_initiate_response(
            InitiateResponse {
                local_detail_called: None,
                negotiated_max_outstanding_calling: 4,
                negotiated_max_outstanding_called: 4,
                negotiated_nesting_level: None,
                negotiated_version: 1,
                negotiated_parameter_cbb: BITS,
                services_supported_called: BITS,
            },
            &mut response,
        )
        .expect("initiate response encode");
        association
            .accept_response(&response, 99)
            .expect("accept association");
        assert_eq!(association.state(), AssociationState::Associated);
        association
    }

    #[test]
    fn executes_identify_and_rejects_late_response() {
        let mut association = associated();
        let mut request = Vec::new();
        begin_identify(&mut association, 1, 200, &mut request).expect("begin Identify");
        let identify = IdentifyResponse {
            vendor_name: b"OpenIEC",
            model_name: b"IED",
            revision: b"1",
        };
        let mut response = Vec::new();
        encode_identify_response(1, identify, &mut response).expect("Identify response encode");
        assert_eq!(
            finish_identify(&mut association, &response, 199),
            Ok(identify)
        );

        begin_identify(&mut association, 2, 300, &mut request).expect("begin Identify");
        response.clear();
        encode_identify_response(2, identify, &mut response).expect("Identify response encode");
        assert_eq!(
            finish_identify(&mut association, &response, 300),
            Err(ClientServiceError::Association(
                AssociationError::Confirmed(ConfirmedError::DeadlineElapsed(2))
            ))
        );
    }

    #[test]
    fn executes_status_and_name_list_page() {
        let mut association = associated();
        let mut request = Vec::new();
        begin_status(&mut association, 3, 200, false, &mut request).expect("begin Status");
        let status = StatusResponse {
            logical: LogicalStatus::StateChangesAllowed,
            physical: PhysicalStatus::Operational,
            local_detail: None,
        };
        let mut response = Vec::new();
        encode_status_response(3, status, &mut response).expect("Status response encode");
        assert_eq!(finish_status(&mut association, &response, 150), Ok(status));

        let name_request = GetNameListRequest {
            object_class: ObjectClass::Domain,
            object_scope: ObjectScope::VmdSpecific,
            continue_after: None,
        };
        begin_get_name_list(&mut association, 4, 300, name_request, &mut request)
            .expect("begin GetNameList");
        response.clear();
        encode_get_name_list_response(4, &[b"LD0"], false, &mut response)
            .expect("GetNameList response encode");
        assert_eq!(
            finish_get_name_list(&mut association, &response, 250),
            Ok(GetNameListResponse {
                identifiers: vec![b"LD0".as_slice()],
                more_follows: false,
            })
        );
    }
}
