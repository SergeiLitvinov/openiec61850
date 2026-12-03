//! C ABI for bounded synchronous MMS server association negotiation.
//!
//! Standard baseline: ISO 9506-1:2003 and ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

use std::mem;
use std::ptr;
use std::slice;

use openiec61850_ber::DecodeError as BerDecodeError;
use openiec61850_mms::server::{ServerAssociation, ServerError, ServerPolicy, ServerState};
use openiec61850_mms::{BitString, MmsError};

use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INCOMPLETE_INPUT,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_OK,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, ranges_overlap, valid_byte_range,
};

/// Idle MMS server association state.
pub const OPENIEC61850_SERVER_STATE_IDLE: u8 = 0;
/// Negotiated MMS server association state.
pub const OPENIEC61850_SERVER_STATE_ASSOCIATED: u8 = 1;

/// Owned synchronous MMS server association.
///
/// Calls require exclusive external synchronization. Destruction cancels no external work because
/// this handle starts no threads, retains no callbacks, and performs no I/O.
#[derive(Clone, Debug)]
pub struct OpenIec61850Server {
    association: ServerAssociation,
    max_pdu_octets: usize,
}

use crate::OpenIec61850ServerConfig;
pub(super) use crate::server_abi::{valid_bit_string, valid_config};

/// Result of one MMS server operation.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850ServerResult {
    /// One `OPENIEC61850_SERVER_STATE_*` value after the operation.
    pub state: u8,
    /// Reserved for ABI-compatible extension; always zero.
    pub reserved_0: [u8; 7],
    /// Encoded response length and required output capacity.
    pub output_octets: usize,
}

/// Creates an idle server handle and copies both capability bit strings.
///
/// On success the caller owns `out_server` and must eventually call
/// [`openiec61850_server_destroy`]. No pointer or callback is retained.
///
/// # Safety
///
/// `out_server` must be valid, aligned, and writable for one pointer. Non-zero capability lengths
/// require readable pointers for those extents. The output-pointer range must not overlap either
/// capability range.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_server_create(
    config: OpenIec61850ServerConfig,
    parameter_cbb: *const u8,
    parameter_cbb_octets: usize,
    services_supported: *const u8,
    services_supported_octets: usize,
    out_server: *mut *mut OpenIec61850Server,
) -> i32 {
    let out_octets = mem::size_of::<*mut OpenIec61850Server>();
    if out_server.is_null()
        || !out_server.is_aligned()
        || !valid_byte_range(parameter_cbb, parameter_cbb_octets)
        || !valid_byte_range(services_supported, services_supported_octets)
        || !valid_byte_range(out_server.cast::<u8>(), out_octets)
        || ranges_overlap(
            parameter_cbb,
            parameter_cbb_octets,
            out_server.cast::<u8>(),
            out_octets,
        )
        || ranges_overlap(
            services_supported,
            services_supported_octets,
            out_server.cast::<u8>(),
            out_octets,
        )
        || !valid_config(config, parameter_cbb_octets, services_supported_octets)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let parameter_cbb = if parameter_cbb_octets == 0 {
        &[]
    } else {
        // SAFETY: the checked caller contract provides a readable non-null extent.
        unsafe { slice::from_raw_parts(parameter_cbb, parameter_cbb_octets) }
    };
    let services_supported = if services_supported_octets == 0 {
        &[]
    } else {
        // SAFETY: the checked caller contract provides a readable non-null extent.
        unsafe { slice::from_raw_parts(services_supported, services_supported_octets) }
    };
    if !valid_bit_string(config.parameter_cbb_unused_bits, parameter_cbb)
        || !valid_bit_string(config.services_supported_unused_bits, services_supported)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let association = ServerAssociation::new(ServerPolicy {
        max_confirmed_pdu_size: config.max_pdu_octets,
        local_detail_called: (config.has_local_detail_called != 0)
            .then_some(config.local_detail_called),
        max_outstanding_calling: config.max_outstanding_calling,
        max_outstanding_called: config.max_outstanding_called,
        max_nesting_level: (config.has_max_nesting_level != 0).then_some(config.max_nesting_level),
        version: config.version,
        parameter_cbb: BitString {
            unused_bits: config.parameter_cbb_unused_bits,
            bytes: parameter_cbb,
        },
        services_supported: BitString {
            unused_bits: config.services_supported_unused_bits,
            bytes: services_supported,
        },
    });
    let server = Box::new(OpenIec61850Server {
        association,
        max_pdu_octets: config.max_pdu_octets,
    });
    // SAFETY: the checked caller contract provides one writable aligned output pointer.
    unsafe { out_server.write(Box::into_raw(server)) };
    OPENIEC61850_STATUS_OK
}

/// Destroys a server handle; a null handle is ignored.
///
/// # Safety
///
/// `server` must be null or a live handle returned by [`openiec61850_server_create`]. No concurrent
/// call may use the handle. Each non-null handle must be destroyed exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_server_destroy(server: *mut OpenIec61850Server) {
    if !server.is_null() {
        // SAFETY: the caller promises unique ownership of one live handle.
        drop(unsafe { Box::from_raw(server) });
    }
}

/// Accepts one MMS Initiate Request and atomically returns its encoded response.
///
/// No output bytes or lifecycle changes occur on failure. A buffer-too-small result reports the
/// exact required capacity and leaves the server idle, so the same request can be retried.
///
/// # Safety
///
/// `server` and `result` must be live, aligned, and exclusively writable for the call. Non-zero
/// input/output lengths require readable/writable pointers for those extents. The server, input,
/// output, and result ranges must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_server_accept_initiate(
    server: *mut OpenIec61850Server,
    input: *const u8,
    input_octets: usize,
    output: *mut u8,
    output_capacity: usize,
    result: *mut OpenIec61850ServerResult,
) -> i32 {
    let server_octets = mem::size_of::<OpenIec61850Server>();
    let result_octets = mem::size_of::<OpenIec61850ServerResult>();
    if server.is_null()
        || !server.is_aligned()
        || result.is_null()
        || !result.is_aligned()
        || !valid_byte_range(server.cast::<u8>(), server_octets)
        || !valid_byte_range(input, input_octets)
        || !valid_byte_range(output.cast_const(), output_capacity)
        || !valid_byte_range(result.cast::<u8>(), result_octets)
        || any_overlap(
            server.cast::<u8>(),
            server_octets,
            input,
            input_octets,
            output.cast_const(),
            output_capacity,
            result.cast::<u8>(),
            result_octets,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: the caller promises exclusive access to one live handle for the call.
    let server = unsafe { &mut *server };
    let initial_state = state_code(server.association.state());
    let empty_result = OpenIec61850ServerResult {
        state: initial_state,
        reserved_0: [0; 7],
        output_octets: 0,
    };
    if input_octets > server.max_pdu_octets {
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
    let mut candidate = server.association.clone();
    let mut encoded = Vec::new();
    if let Err(error) = candidate.accept_initiate(input, &mut encoded) {
        // SAFETY: the checked caller contract provides one writable aligned result.
        unsafe { result.write(empty_result) };
        return server_error_status(&error);
    }
    let preview = OpenIec61850ServerResult {
        state: initial_state,
        reserved_0: [0; 7],
        output_octets: encoded.len(),
    };
    if encoded.len() > server.max_pdu_octets {
        // SAFETY: the checked caller contract provides one writable aligned result.
        unsafe { result.write(preview) };
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    if output_capacity < encoded.len() {
        // SAFETY: the checked caller contract provides one writable aligned result.
        unsafe { result.write(preview) };
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if !encoded.is_empty() {
        // SAFETY: capacity is sufficient and all overlap was rejected.
        unsafe { ptr::copy_nonoverlapping(encoded.as_ptr(), output, encoded.len()) };
    }
    server.association = candidate;
    // SAFETY: the checked caller contract provides one writable aligned result.
    unsafe {
        result.write(OpenIec61850ServerResult {
            state: state_code(server.association.state()),
            reserved_0: [0; 7],
            output_octets: encoded.len(),
        });
    };
    OPENIEC61850_STATUS_OK
}

/// Closes an association and clears request tracking. Closing an idle handle is idempotent.
///
/// # Safety
///
/// `server` must be one live, aligned handle with exclusive access for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_server_close(server: *mut OpenIec61850Server) -> i32 {
    let server_octets = mem::size_of::<OpenIec61850Server>();
    if server.is_null()
        || !server.is_aligned()
        || !valid_byte_range(server.cast::<u8>(), server_octets)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: the caller promises exclusive access to one live handle for the call.
    unsafe { &mut *server }.association.close();
    OPENIEC61850_STATUS_OK
}

#[allow(
    clippy::too_many_arguments,
    reason = "four pointer/length extents are checked"
)]
fn any_overlap(
    server: *const u8,
    server_octets: usize,
    input: *const u8,
    input_octets: usize,
    output: *const u8,
    output_octets: usize,
    result: *const u8,
    result_octets: usize,
) -> bool {
    ranges_overlap(server, server_octets, input, input_octets)
        || ranges_overlap(server, server_octets, output, output_octets)
        || ranges_overlap(server, server_octets, result, result_octets)
        || ranges_overlap(input, input_octets, output, output_octets)
        || ranges_overlap(input, input_octets, result, result_octets)
        || ranges_overlap(output, output_octets, result, result_octets)
}

const fn state_code(state: ServerState) -> u8 {
    match state {
        ServerState::Idle => OPENIEC61850_SERVER_STATE_IDLE,
        ServerState::Associated => OPENIEC61850_SERVER_STATE_ASSOCIATED,
    }
}

fn server_error_status(error: &ServerError) -> i32 {
    match error {
        ServerError::InvalidState { .. } => OPENIEC61850_STATUS_INVALID_STATE,
        ServerError::ConfirmedPduLimit(_)
        | ServerError::Confirmed(openiec61850_mms::confirmed::ConfirmedError::OutstandingLimit(
            _,
        ))
        | ServerError::Mms(
            MmsError::Ber(
                BerDecodeError::NestingLimitExceeded | BerDecodeError::ValueLengthLimitExceeded,
            )
            | MmsError::ResourceLimitExceeded { .. },
        ) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
        ServerError::Mms(MmsError::Ber(BerDecodeError::UnexpectedEof)) => {
            OPENIEC61850_STATUS_INCOMPLETE_INPUT
        }
        _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openiec61850_mms::{InitiateRequest, encode_initiate_request};
    use std::mem::MaybeUninit;

    fn config() -> OpenIec61850ServerConfig {
        OpenIec61850ServerConfig {
            max_pdu_octets: 256,
            local_detail_called: 65_000,
            max_outstanding_calling: 2,
            max_outstanding_called: 1,
            max_nesting_level: 8,
            version: 1,
            has_local_detail_called: 1,
            has_max_nesting_level: 1,
            parameter_cbb_unused_bits: 4,
            services_supported_unused_bits: 4,
            reserved_0: [0; 4],
        }
    }

    fn create() -> *mut OpenIec61850Server {
        let bits = [0xf0];
        let mut server = ptr::null_mut();
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_server_create(
                    config(),
                    bits.as_ptr(),
                    bits.len(),
                    bits.as_ptr(),
                    bits.len(),
                    &raw mut server,
                )
            },
            OPENIEC61850_STATUS_OK
        );
        server
    }

    fn initiate() -> Vec<u8> {
        let mut encoded = Vec::new();
        encode_initiate_request(
            InitiateRequest {
                local_detail_calling: None,
                proposed_max_outstanding_calling: 4,
                proposed_max_outstanding_called: 3,
                proposed_nesting_level: Some(12),
                proposed_version: 1,
                proposed_parameter_cbb: BitString {
                    unused_bits: 4,
                    bytes: &[0xc0],
                },
                services_supported_calling: BitString {
                    unused_bits: 4,
                    bytes: &[0xf0],
                },
            },
            &mut encoded,
        )
        .expect("Initiate request encode");
        assert_eq!(
            encoded,
            [
                0xa8, 0x16, 0x81, 0x01, 0x04, 0x82, 0x01, 0x03, 0x83, 0x01, 0x0c, 0xa4, 0x0b, 0x80,
                0x01, 0x01, 0x81, 0x02, 0x04, 0xc0, 0x82, 0x02, 0x04, 0xf0,
            ]
        );
        encoded
    }

    #[test]
    fn retries_buffer_then_closes_without_callbacks() {
        let server = create();
        let request = initiate();
        let mut short = [0x55; 1];
        let mut result = MaybeUninit::<OpenIec61850ServerResult>::uninit();
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_server_accept_initiate(
                    server,
                    request.as_ptr(),
                    request.len(),
                    short.as_mut_ptr(),
                    short.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(short, [0x55]);
        // SAFETY: buffer-too-small initializes the result.
        let required = unsafe { result.assume_init() };
        assert_eq!(required.state, OPENIEC61850_SERVER_STATE_IDLE);

        let mut response = vec![0; required.output_octets];
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_server_accept_initiate(
                    server,
                    request.as_ptr(),
                    request.len(),
                    response.as_mut_ptr(),
                    response.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_OK
        );
        // SAFETY: success initializes the result.
        assert_eq!(
            unsafe { result.assume_init() }.state,
            OPENIEC61850_SERVER_STATE_ASSOCIATED
        );
        // SAFETY: the handle is live and exclusively accessed.
        assert_eq!(
            unsafe { openiec61850_server_close(server) },
            OPENIEC61850_STATUS_OK
        );
        // SAFETY: this is the unique live handle and no call is concurrent.
        unsafe { openiec61850_server_destroy(server) };
    }

    #[test]
    fn rejects_invalid_capabilities_and_overlapping_output() {
        let invalid_bits = [0xff];
        let mut server = ptr::null_mut();
        // SAFETY: pointers are valid; invalid padding is intentionally supplied.
        assert_eq!(
            unsafe {
                openiec61850_server_create(
                    config(),
                    invalid_bits.as_ptr(),
                    invalid_bits.len(),
                    invalid_bits.as_ptr(),
                    invalid_bits.len(),
                    &raw mut server,
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );

        let server = create();
        let request = initiate();
        let mut result = MaybeUninit::<OpenIec61850ServerResult>::uninit();
        // SAFETY: live output/result overlap is intentionally supplied for rejection.
        assert_eq!(
            unsafe {
                openiec61850_server_accept_initiate(
                    server,
                    request.as_ptr(),
                    request.len(),
                    result.as_mut_ptr().cast(),
                    mem::size_of::<OpenIec61850ServerResult>(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        // SAFETY: this is the unique live handle and no call is concurrent.
        unsafe { openiec61850_server_destroy(server) };
    }
}
