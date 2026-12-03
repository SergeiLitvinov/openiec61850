//! C ABI for selected bounded stateless MMS request codecs.
//!
//! Standard baseline: ISO 9506-1:2003 and ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

use std::mem;
use std::ptr;
use std::slice;

use openiec61850_ber::DecodeError as BerDecodeError;
use openiec61850_mms::confirmed::{
    ConfirmedError, decode_confirmed_request, decode_identify_request, encode_identify_request,
};
use openiec61850_mms::services::{ServiceError, decode_status_request, encode_status_request};

use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INCOMPLETE_INPUT,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_OK, OPENIEC61850_STATUS_RESOURCE_LIMIT, ranges_overlap, valid_byte_range,
};

/// MMS Identify confirmed-request selector.
pub const OPENIEC61850_MMS_SERVICE_IDENTIFY: u8 = 1;
/// MMS Status confirmed-request selector.
pub const OPENIEC61850_MMS_SERVICE_STATUS: u8 = 2;

/// Resource limits for selected MMS request codecs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850MmsConfig {
    /// Maximum complete encoded MMS PDU size.
    pub max_pdu_octets: usize,
}

/// One supported MMS confirmed request.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850MmsRequest {
    /// Invocation identifier used to correlate the response.
    pub invoke_id: u32,
    /// One `OPENIEC61850_MMS_SERVICE_*` value.
    pub service: u8,
    /// For Status, zero or one; must be zero for Identify.
    pub extended_derivation: u8,
    /// Reserved for ABI-compatible extension; initialize to zero.
    pub reserved_0: [u8; 2],
}

/// Metadata returned by selected MMS request encoding and decoding.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850MmsRequestResult {
    /// Canonical decoded or encoded request fields.
    pub request: OpenIec61850MmsRequest,
    /// Encoded PDU length and required output capacity.
    pub encoded_octets: usize,
}

/// Encodes one supported MMS confirmed request into caller-owned storage.
///
/// No output bytes are written on failure. `result` is initialized after argument validation,
/// including for resource-limit and `OPENIEC61850_STATUS_BUFFER_TOO_SMALL` results.
///
/// # Safety
///
/// `result` must be valid, aligned, and writable. A non-zero output capacity requires a valid
/// writable pointer for that extent. Output and result ranges must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_mms_encode_request(
    config: OpenIec61850MmsConfig,
    request: OpenIec61850MmsRequest,
    output: *mut u8,
    output_capacity: usize,
    result: *mut OpenIec61850MmsRequestResult,
) -> i32 {
    let result_octets = mem::size_of::<OpenIec61850MmsRequestResult>();
    if result.is_null()
        || !result.is_aligned()
        || !valid_byte_range(output.cast_const(), output_capacity)
        || !valid_byte_range(result.cast::<u8>(), result_octets)
        || ranges_overlap(
            output.cast_const(),
            output_capacity,
            result.cast::<u8>(),
            result_octets,
        )
        || validate_request(request).is_none()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }

    let mut encoded = Vec::new();
    match request.service {
        OPENIEC61850_MMS_SERVICE_IDENTIFY => {
            encode_identify_request(request.invoke_id, &mut encoded);
        }
        OPENIEC61850_MMS_SERVICE_STATUS => {
            encode_status_request(
                request.invoke_id,
                request.extended_derivation != 0,
                &mut encoded,
            );
        }
        _ => unreachable!("request selector was validated"),
    }
    let request_result = OpenIec61850MmsRequestResult {
        request,
        encoded_octets: encoded.len(),
    };
    if encoded.len() > config.max_pdu_octets {
        // SAFETY: the checked caller contract provides one writable aligned result.
        unsafe { result.write(request_result) };
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    if output_capacity < encoded.len() {
        // SAFETY: the checked caller contract provides one writable aligned result.
        unsafe { result.write(request_result) };
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if !encoded.is_empty() {
        // SAFETY: capacity is sufficient and output/result overlap was rejected.
        unsafe { ptr::copy_nonoverlapping(encoded.as_ptr(), output, encoded.len()) };
    }
    // SAFETY: the checked caller contract provides one writable aligned result.
    unsafe { result.write(request_result) };
    OPENIEC61850_STATUS_OK
}

/// Decodes one supported MMS Identify or Status confirmed request.
///
/// `result` is initialized after argument validation, including for malformed, incomplete, and
/// resource-limited input. On those failures its fields are zero.
///
/// # Safety
///
/// `result` must be valid, aligned, and writable. A non-zero input length requires a valid readable
/// pointer for that extent. Input and result ranges must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_mms_decode_request(
    config: OpenIec61850MmsConfig,
    input: *const u8,
    input_octets: usize,
    result: *mut OpenIec61850MmsRequestResult,
) -> i32 {
    let result_octets = mem::size_of::<OpenIec61850MmsRequestResult>();
    if result.is_null()
        || !result.is_aligned()
        || !valid_byte_range(input, input_octets)
        || !valid_byte_range(result.cast::<u8>(), result_octets)
        || ranges_overlap(input, input_octets, result.cast::<u8>(), result_octets)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let empty_result = OpenIec61850MmsRequestResult {
        request: OpenIec61850MmsRequest {
            invoke_id: 0,
            service: 0,
            extended_derivation: 0,
            reserved_0: [0; 2],
        },
        encoded_octets: 0,
    };
    if input_octets > config.max_pdu_octets {
        // SAFETY: the checked caller contract provides one writable aligned result.
        unsafe { result.write(empty_result) };
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    let input = if input_octets == 0 {
        &[]
    } else {
        // SAFETY: the checked caller contract provides a readable non-null extent.
        unsafe { slice::from_raw_parts(input, input_octets) }
    };
    let pdu = match decode_confirmed_request(input) {
        Ok(pdu) => pdu,
        Err(error) => {
            // SAFETY: the checked caller contract provides one writable aligned result.
            unsafe { result.write(empty_result) };
            return confirmed_status(&error);
        }
    };
    let request = match pdu.service.tag_number {
        2 => match decode_identify_request(input) {
            Ok(invoke_id) => OpenIec61850MmsRequest {
                invoke_id,
                service: OPENIEC61850_MMS_SERVICE_IDENTIFY,
                extended_derivation: 0,
                reserved_0: [0; 2],
            },
            Err(error) => {
                // SAFETY: the checked caller contract provides one writable aligned result.
                unsafe { result.write(empty_result) };
                return confirmed_status(&error);
            }
        },
        0 => match decode_status_request(input) {
            Ok((invoke_id, extended_derivation)) => OpenIec61850MmsRequest {
                invoke_id,
                service: OPENIEC61850_MMS_SERVICE_STATUS,
                extended_derivation: u8::from(extended_derivation),
                reserved_0: [0; 2],
            },
            Err(error) => {
                // SAFETY: the checked caller contract provides one writable aligned result.
                unsafe { result.write(empty_result) };
                return service_status(&error);
            }
        },
        _ => {
            // SAFETY: the checked caller contract provides one writable aligned result.
            unsafe { result.write(empty_result) };
            return OPENIEC61850_STATUS_MALFORMED_INPUT;
        }
    };
    // SAFETY: the checked caller contract provides one writable aligned result.
    unsafe {
        result.write(OpenIec61850MmsRequestResult {
            request,
            encoded_octets: input.len(),
        });
    };
    OPENIEC61850_STATUS_OK
}

fn validate_request(request: OpenIec61850MmsRequest) -> Option<()> {
    if request.reserved_0 != [0; 2] || request.extended_derivation > 1 {
        return None;
    }
    match request.service {
        OPENIEC61850_MMS_SERVICE_IDENTIFY if request.extended_derivation == 0 => Some(()),
        OPENIEC61850_MMS_SERVICE_STATUS => Some(()),
        _ => None,
    }
}

fn confirmed_status(error: &ConfirmedError) -> i32 {
    match error {
        ConfirmedError::Ber(BerDecodeError::UnexpectedEof) => OPENIEC61850_STATUS_INCOMPLETE_INPUT,
        ConfirmedError::Ber(
            BerDecodeError::NestingLimitExceeded | BerDecodeError::ValueLengthLimitExceeded,
        )
        | ConfirmedError::OutstandingLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
        _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
    }
}

fn service_status(error: &ServiceError) -> i32 {
    match error {
        ServiceError::Confirmed(error) => confirmed_status(error),
        ServiceError::Ber(BerDecodeError::UnexpectedEof) => OPENIEC61850_STATUS_INCOMPLETE_INPUT,
        ServiceError::Ber(
            BerDecodeError::NestingLimitExceeded | BerDecodeError::ValueLengthLimitExceeded,
        )
        | ServiceError::ResourceLimitExceeded { .. } => OPENIEC61850_STATUS_RESOURCE_LIMIT,
        _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;

    fn config() -> OpenIec61850MmsConfig {
        OpenIec61850MmsConfig { max_pdu_octets: 64 }
    }

    fn request(service: u8, extended_derivation: u8) -> OpenIec61850MmsRequest {
        OpenIec61850MmsRequest {
            invoke_id: 7,
            service,
            extended_derivation,
            reserved_0: [0; 2],
        }
    }

    #[test]
    fn round_trips_identify_and_status_requests() {
        for expected in [
            request(OPENIEC61850_MMS_SERVICE_IDENTIFY, 0),
            request(OPENIEC61850_MMS_SERVICE_STATUS, 1),
        ] {
            let mut encoded = [0; 32];
            let mut result = MaybeUninit::uninit();
            // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
            assert_eq!(
                unsafe {
                    openiec61850_mms_encode_request(
                        config(),
                        expected,
                        encoded.as_mut_ptr(),
                        encoded.len(),
                        result.as_mut_ptr(),
                    )
                },
                OPENIEC61850_STATUS_OK
            );
            // SAFETY: success initializes the result.
            let encoded_result = unsafe { result.assume_init() };
            // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
            assert_eq!(
                unsafe {
                    openiec61850_mms_decode_request(
                        config(),
                        encoded.as_ptr(),
                        encoded_result.encoded_octets,
                        result.as_mut_ptr(),
                    )
                },
                OPENIEC61850_STATUS_OK
            );
            // SAFETY: success initializes the result.
            assert_eq!(unsafe { result.assume_init() }.request, expected);
        }
    }

    #[test]
    fn reports_capacity_and_rejects_invalid_or_overlapping_ranges() {
        let expected = request(OPENIEC61850_MMS_SERVICE_IDENTIFY, 0);
        let mut short = [0x55; 1];
        let mut result = MaybeUninit::uninit();
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_mms_encode_request(
                    config(),
                    expected,
                    short.as_mut_ptr(),
                    short.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(short, [0x55]);
        // SAFETY: buffer-too-small initializes the result.
        assert!(unsafe { result.assume_init() }.encoded_octets > short.len());

        let limited = OpenIec61850MmsConfig { max_pdu_octets: 1 };
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_mms_encode_request(
                    limited,
                    expected,
                    short.as_mut_ptr(),
                    short.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_RESOURCE_LIMIT
        );
        assert_eq!(short, [0x55]);

        let incomplete = [0xa0];
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_mms_decode_request(
                    config(),
                    incomplete.as_ptr(),
                    incomplete.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_INCOMPLETE_INPUT
        );
        // SAFETY: classified decoding failures initialize the result.
        assert_eq!(unsafe { result.assume_init() }.encoded_octets, 0);

        let invalid = OpenIec61850MmsRequest {
            extended_derivation: 1,
            ..expected
        };
        // SAFETY: pointers are valid; the request fields are intentionally invalid.
        assert_eq!(
            unsafe {
                openiec61850_mms_encode_request(
                    config(),
                    invalid,
                    ptr::null_mut(),
                    0,
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );

        let mut encoded = [0; 32];
        // SAFETY: the live output/result overlap is intentionally supplied for rejection.
        assert_eq!(
            unsafe {
                openiec61850_mms_encode_request(
                    config(),
                    expected,
                    encoded.as_mut_ptr(),
                    encoded.len(),
                    encoded.as_mut_ptr().cast(),
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
}
