//! Recoverable hosted-model service failures; malformed/internal failures stay distinct.
//! Duplicate (definition 2/5) and quota (resource 3/4) mappings: public-wire observations
//! against pinned peer 664aa00b447292afdf86330745df1b25328aa98f, independently authored
//! `mms_dataset_errors` probe. PROVISIONAL; peer evidence is not normative certification.
use super::{
    DataSetError, FixedModelError, decode_confirmed_request,
    decode_define_named_variable_list_request_with_access,
    decode_delete_named_variable_list_request, decode_get_named_variable_list_attributes_request,
    decode_identify_request,
};
use alloc::vec::Vec;

pub(crate) fn response_budget_refusal(
    request: &[u8],
    maximum: usize,
    error: FixedModelError,
) -> Result<Vec<u8>, FixedModelError> {
    if !is_response_budget_refusal(&error) {
        return Err(error);
    }
    let pdu = decode_confirmed_request(request).map_err(FixedModelError::Confirmed)?;
    // Use the existing hosted journal resource/other refusal profile.
    let reply = super::type_attributes::error(pdu.invoke_id, 3, 0);
    if reply.len() > maximum {
        return Err(error);
    }
    Ok(reply)
}

pub(super) fn is_response_budget_refusal(error: &FixedModelError) -> bool {
    use openiec61850_ber::SliceEncodeError::BufferTooSmall;
    use openiec61850_mms::{confirmed::ConfirmedError, variable_access::VariableAccessError};
    matches!(
        error,
        FixedModelError::ResourceLimit(
            "name-list response bytes"
                | "status response bytes"
                | "write response bytes"
                | "data-set define response bytes"
                | "data-set delete response bytes"
        ) | FixedModelError::Confirmed(ConfirmedError::BerSlice(BufferTooSmall { .. }))
            | FixedModelError::VariableAccess(
                VariableAccessError::BerSlice(BufferTooSmall { .. })
                    | VariableAccessError::ResourceLimitExceeded {
                        resource: "type bytes",
                        ..
                    }
            )
    )
}

/// Enforce the wire budget after the service outcome has been recorded.
pub(super) fn limit_negative_response(
    maximum: usize,
    result: Result<Vec<u8>, FixedModelError>,
) -> Result<Vec<u8>, FixedModelError> {
    let reply = result?;
    if matches!(reply.first(), Some(0xa2 | 0xa4)) && reply.len() > maximum {
        return Err(FixedModelError::ResourceLimit("negative response bytes"));
    }
    Ok(reply)
}

pub(super) fn response(
    request: &[u8],
    result: Result<Vec<u8>, FixedModelError>,
) -> Result<Vec<u8>, FixedModelError> {
    match &result {
        Err(FixedModelError::ResourceLimit(super::discovery::NAME_LIST_SCAN_ENTRIES)) => {
            let pdu = decode_confirmed_request(request).map_err(FixedModelError::Confirmed)?;
            return Ok(super::type_attributes::error(pdu.invoke_id, 3, 0));
        }
        Err(FixedModelError::DataSet(DataSetError::NotFound(_))) => {
            let pdu = decode_confirmed_request(request).map_err(FixedModelError::Confirmed)?;
            if matches!(pdu.service.tag_number, 4 | 5 | 12) {
                return Ok(super::type_attributes::error(pdu.invoke_id, 7, 2));
            }
        }
        Err(FixedModelError::DataSet(DataSetError::AlreadyExists(_))) => {
            let pdu = decode_confirmed_request(request).map_err(FixedModelError::Confirmed)?;
            if pdu.service.tag_number == 11 {
                return Ok(super::type_attributes::error(pdu.invoke_id, 2, 5));
            }
        }
        Err(FixedModelError::DataSet(DataSetError::ResourceLimit { .. })) => {
            let pdu = decode_confirmed_request(request).map_err(FixedModelError::Confirmed)?;
            if pdu.service.tag_number == 11 {
                return Ok(super::type_attributes::error(pdu.invoke_id, 3, 4));
            }
        }
        Err(FixedModelError::AccessDenied) => {
            let pdu = decode_confirmed_request(request).map_err(FixedModelError::Confirmed)?;
            // The policy is evaluated before object lookup or mutation. Still validate the
            // service body before treating the request as a recoverable access failure.
            match pdu.service.tag_number {
                0 => {
                    openiec61850_mms::services::decode_status_request(request)
                        .map_err(FixedModelError::Service)?;
                }
                2 => {
                    decode_identify_request(request).map_err(FixedModelError::Confirmed)?;
                }
                11 => {
                    decode_define_named_variable_list_request_with_access(request)
                        .map_err(FixedModelError::VariableAccess)?;
                }
                12 => {
                    decode_get_named_variable_list_attributes_request(request)
                        .map_err(FixedModelError::VariableAccess)?;
                }
                13 => {
                    decode_delete_named_variable_list_request(request)
                        .map_err(FixedModelError::VariableAccess)?;
                }
                _ => return result,
            }
            return Ok(super::type_attributes::error(pdu.invoke_id, 7, 3));
        }
        _ => {}
    }
    result
}
