//! Stable C ABI for selected open-libiec61850 APIs.
//!
//! Standard baselines: ITU-T X.690 (02/2021), including Erratum 1 (09/2021), ISO 9506-1:2003
//! and ISO 9506-2:2003 Edition 2, IEC 61850-6:2009+A1:2018+A2:2024 CSV Edition 2.2,
//! IEC 61850-8-1:2011+A1:2020 CSV Edition 2.1, and IEEE 802.1Q-2022.
//! Verification: `OPEN-NORMATIVE` for X.690 and `PROVISIONAL` otherwise.
//!
//! # Safety boundary
//!
//! This crate is the reviewed exception to the workspace `unsafe` prohibition. Every exported
//! function validates null pointers, lengths, output capacity, and input/output overlap before
//! creating Rust references. See docs/DEVELOPMENT.md for caller obligations and review rules.

#![cfg_attr(not(feature = "hosted"), no_std)]

// Native host smoke tests use the OS panic runtime. Bare-metal caller-only builds
// never import std and supply the C application's panic hook instead.
#[cfg(all(not(feature = "hosted"), not(target_os = "none")))]
extern crate std;
#[cfg(all(not(feature = "hosted"), feature = "c-runtime", target_os = "none"))]
mod runtime;

#[cfg(feature = "hosted")]
use core::{mem, ptr, slice};

#[cfg(any(feature = "hosted", feature = "caller-goose"))]
use openiec61850_ber::DecodeError;
#[cfg(feature = "hosted")]
use openiec61850_ber::{Class, DecodeLimits, DecodePolicy, decode_tlv_with_limits};

#[cfg(feature = "caller-goose")]
mod caller_goose;
#[cfg(feature = "caller-goose")]
pub use caller_goose::*;
#[cfg(feature = "caller-goose")]
mod sv_samples;
#[cfg(feature = "caller-goose")]
pub use sv_samples::*;
mod sntp;
pub use sntp::*;
#[cfg(any(
    feature = "caller-mms",
    feature = "caller-r-session",
    feature = "caller-goose"
))]
mod bytes_abi;
#[cfg(any(
    feature = "caller-mms",
    feature = "caller-r-session",
    feature = "caller-goose"
))]
pub use bytes_abi::*;
#[cfg(feature = "caller-mms")]
mod stream_abi;
#[cfg(feature = "caller-mms")]
pub use stream_abi::*;
#[cfg(feature = "caller-r-session")]
mod r_session;
#[cfg(feature = "caller-r-session")]
pub use r_session::*;
#[cfg(any(
    feature = "caller-mms",
    feature = "caller-server",
    feature = "caller-r-session",
    feature = "caller-goose"
))]
mod abi_support;
#[cfg(feature = "caller-mms")]
mod arena_poll_group;
#[cfg(feature = "caller-server")]
mod source_identity;
#[cfg(all(feature = "caller-server", not(feature = "hosted")))]
pub use source_identity::{
    OpenIec61850SclCallerPlan, OpenIec61850SclDataSetPlan, OpenIec61850SclEngineering,
};
#[cfg(feature = "hosted")]
mod application;
#[cfg(feature = "caller-server")]
mod server_abi;
#[cfg(feature = "hosted")]
pub use application::*;
#[cfg(feature = "caller-server")]
pub use server_abi::OpenIec61850ServerConfig;
#[cfg(feature = "caller-server")]
mod arena_server;
#[cfg(feature = "caller-mms")]
mod arena_support;
#[cfg(feature = "caller-server")]
pub use arena_server::*;
#[cfg(feature = "caller-mms")]
mod arena_client;
#[cfg(feature = "caller-mms")]
pub use arena_client::*;
#[cfg(feature = "hosted")]
mod ethernet;
#[cfg(feature = "hosted")]
mod xml_reader;
#[cfg(feature = "hosted")]
pub use xml_reader::*;
#[cfg(feature = "hosted")]
mod multicast_codec;
#[cfg(feature = "hosted")]
pub use multicast_codec::*;
#[cfg(any(feature = "hosted", feature = "caller-goose"))]
mod goose_codec;
#[cfg(any(feature = "hosted", feature = "caller-goose"))]
pub use goose_codec::*;
#[cfg(feature = "hosted")]
mod iec_values;
#[cfg(feature = "hosted")]
pub use iec_values::*;
#[cfg(feature = "hosted")]
mod data_tree;
#[cfg(feature = "hosted")]
mod mms;
#[cfg(feature = "hosted")]
pub use data_tree::*;
#[cfg(feature = "hosted")]
mod scl;
#[cfg(feature = "hosted")]
mod scl_data_set;
#[cfg(feature = "hosted")]
mod scl_engineering;
#[cfg(feature = "hosted")]
mod scl_runtime;
#[cfg(feature = "hosted")]
mod scl_source;
#[cfg(feature = "hosted")]
pub use scl_data_set::*;
#[cfg(feature = "hosted")]
pub use scl_engineering::*;
#[cfg(feature = "hosted")]
pub use scl_runtime::*;
#[cfg(feature = "hosted")]
pub use scl_source::*;
#[cfg(feature = "hosted")]
mod scl_types;
#[cfg(feature = "hosted")]
pub use scl_types::*;
#[cfg(feature = "hosted")]
mod server;

#[cfg(feature = "hosted")]
pub use ethernet::{
    OpenIec61850EthernetConfig, OpenIec61850EthernetFrameResult, openiec61850_ethernet_decode_frame,
};
#[cfg(feature = "hosted")]
pub use mms::{
    OPENIEC61850_MMS_SERVICE_IDENTIFY, OPENIEC61850_MMS_SERVICE_STATUS, OpenIec61850MmsConfig,
    OpenIec61850MmsRequest, OpenIec61850MmsRequestResult, openiec61850_mms_decode_request,
    openiec61850_mms_encode_request,
};
#[cfg(feature = "hosted")]
pub use scl::{
    OPENIEC61850_SCL_DIAGNOSTIC_DUPLICATE_ELEMENT, OPENIEC61850_SCL_DIAGNOSTIC_DUPLICATE_KEY,
    OPENIEC61850_SCL_DIAGNOSTIC_ENCODED_ATTRIBUTE,
    OPENIEC61850_SCL_DIAGNOSTIC_INCOMPATIBLE_EDITION, OPENIEC61850_SCL_DIAGNOSTIC_INVALID_ROOT,
    OPENIEC61850_SCL_DIAGNOSTIC_MISSING_ATTRIBUTE, OPENIEC61850_SCL_DIAGNOSTIC_MISSING_ELEMENT,
    OPENIEC61850_SCL_DIAGNOSTIC_NAMESPACE, OPENIEC61850_SCL_DIAGNOSTIC_NONE,
    OPENIEC61850_SCL_DIAGNOSTIC_RESOURCE_LIMIT, OPENIEC61850_SCL_DIAGNOSTIC_ROOT_ELEMENT_ORDER,
    OPENIEC61850_SCL_DIAGNOSTIC_UNEXPECTED_ROOT_ELEMENT,
    OPENIEC61850_SCL_DIAGNOSTIC_UNEXPECTED_ROOT_TEXT,
    OPENIEC61850_SCL_DIAGNOSTIC_UNKNOWN_IED_REFERENCE, OPENIEC61850_SCL_DIAGNOSTIC_VERSION,
    OPENIEC61850_SCL_EDITION_1, OPENIEC61850_SCL_EDITION_2_0, OPENIEC61850_SCL_EDITION_2_1,
    OPENIEC61850_SCL_EDITION_2_2, OPENIEC61850_SCL_FINGERPRINT_EDITION_1,
    OPENIEC61850_SCL_FINGERPRINT_EDITION_2_0, OPENIEC61850_SCL_FINGERPRINT_EDITION_2_0_REVISION_A,
    OPENIEC61850_SCL_FINGERPRINT_EDITION_2_1, OPENIEC61850_SCL_FINGERPRINT_EDITION_2_2,
    OPENIEC61850_SCL_POLICY_EXACT, OPENIEC61850_SCL_POLICY_THROUGH, OpenIec61850SclConfig,
    OpenIec61850SclValidationResult, openiec61850_scl_validate_core,
};
#[cfg(feature = "hosted")]
pub use server::{
    OPENIEC61850_SERVER_STATE_ASSOCIATED, OPENIEC61850_SERVER_STATE_IDLE, OpenIec61850Server,
    OpenIec61850ServerResult, openiec61850_server_accept_initiate, openiec61850_server_close,
    openiec61850_server_create, openiec61850_server_destroy,
};

/// First stable open-libiec61850 C ABI version.
pub const OPENIEC61850_ABI_VERSION_1: u32 = 1;

/// Operation succeeded.
pub const OPENIEC61850_STATUS_OK: i32 = 0;
/// A pointer, length, limit, or aliasing relationship is invalid.
pub const OPENIEC61850_STATUS_INVALID_ARGUMENT: i32 = 1;
/// More input bytes are required for a complete TLV.
pub const OPENIEC61850_STATUS_INCOMPLETE_INPUT: i32 = 2;
/// Input is complete enough to classify but violates strict BER.
pub const OPENIEC61850_STATUS_MALFORMED_INPUT: i32 = 3;
/// Configured resource policy or an explicitly documented operation deadline was exceeded.
pub const OPENIEC61850_STATUS_RESOURCE_LIMIT: i32 = 4;
/// Caller output is too small; the result reports the required size.
pub const OPENIEC61850_STATUS_BUFFER_TOO_SMALL: i32 = 5;
/// The requested operation is invalid in the current lifecycle state.
pub const OPENIEC61850_STATUS_INVALID_STATE: i32 = 6;
/// Cooperative cancellation observed; failed creation/connection publishes no new handle.
pub const OPENIEC61850_STATUS_CANCELLED: i32 = 9;

/// Underlying transport/protocol operation failed.
pub const OPENIEC61850_STATUS_OPERATION_FAILED: i32 = 8;
/// The complete hosted API is present.
pub const OPENIEC61850_BUILD_HOSTED: u32 = 1;
/// The caller-region SNTP API is present.
pub const OPENIEC61850_BUILD_CALLER_SNTP: u32 = 2;
/// The caller-region MMS client and service APIs are present.
pub const OPENIEC61850_BUILD_CALLER_MMS: u32 = 4;
/// The caller-region IED/MMS server API is present. Offline SCL engineering requires hosted.
pub const OPENIEC61850_BUILD_CALLER_SERVER: u32 = 8;
/// The caller-region routed GOOSE/SV session API is present.
pub const OPENIEC61850_BUILD_CALLER_R_SESSION: u32 = 16;
/// The caller-region GOOSE publisher and frame codec APIs are present.
pub const OPENIEC61850_BUILD_CALLER_GOOSE: u32 = 32;
/// Returns the compiled API profile flags; ABI version alone does not imply every API family.
#[unsafe(no_mangle)]
pub extern "C" fn openiec61850_build_features() -> u32 {
    OPENIEC61850_BUILD_CALLER_SNTP
        | if cfg!(feature = "caller-mms") {
            OPENIEC61850_BUILD_CALLER_MMS
        } else {
            0
        }
        | if cfg!(feature = "caller-server") {
            OPENIEC61850_BUILD_CALLER_SERVER
        } else {
            0
        }
        | if cfg!(feature = "caller-r-session") {
            OPENIEC61850_BUILD_CALLER_R_SESSION
        } else {
            0
        }
        | if cfg!(feature = "caller-goose") {
            OPENIEC61850_BUILD_CALLER_GOOSE
        } else {
            0
        }
        | if cfg!(feature = "hosted") {
            OPENIEC61850_BUILD_HOSTED
        } else {
            0
        }
}

/// Configuration for one strict bounded BER decoder handle.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(feature = "hosted")]
pub struct OpenIec61850BerDecoderConfig {
    /// Maximum constructed-value nesting depth.
    pub max_depth: usize,
    /// Maximum contents length of one decoded value.
    pub max_value_octets: usize,
}

/// Result metadata for one decoded BER TLV.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(feature = "hosted")]
pub struct OpenIec61850BerTlvResult {
    /// BER class: 0 universal, 1 application, 2 context-specific, 3 private.
    pub tag_class: u8,
    /// One when the constructed bit is set; zero otherwise.
    pub constructed: u8,
    /// Numeric BER tag number.
    pub tag_number: u32,
    /// Complete input prefix consumed by this TLV.
    pub consumed_octets: usize,
    /// Decoded contents length and required output capacity.
    pub value_octets: usize,
}

/// Opaque immutable strict BER decoder.
///
/// Decode calls may share a handle across threads. Destruction requires exclusive ownership and
/// external synchronization.
#[derive(Debug)]
#[cfg(feature = "hosted")]
pub struct OpenIec61850BerDecoder {
    limits: DecodeLimits,
}

/// Returns the newest ABI version implemented by this library.
#[unsafe(no_mangle)]
pub extern "C" fn openiec61850_abi_version() -> u32 {
    OPENIEC61850_ABI_VERSION_1
}

/// Creates an opaque strict BER decoder.
///
/// # Safety
///
/// `out_decoder` must be valid and writable for one pointer. On success the caller owns the
/// returned handle and must eventually call [`openiec61850_ber_decoder_destroy`].
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_ber_decoder_create(
    config: OpenIec61850BerDecoderConfig,
    out_decoder: *mut *mut OpenIec61850BerDecoder,
) -> i32 {
    if out_decoder.is_null()
        || !out_decoder.is_aligned()
        || config.max_depth == 0
        || config.max_value_octets == 0
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let decoder = Box::new(OpenIec61850BerDecoder {
        limits: DecodeLimits {
            max_depth: config.max_depth,
            max_value_len: config.max_value_octets,
        },
    });
    // SAFETY: null was rejected and the caller contract requires one writable pointer.
    unsafe { out_decoder.write(Box::into_raw(decoder)) };
    OPENIEC61850_STATUS_OK
}

/// Destroys a decoder handle; a null handle is ignored.
///
/// # Safety
///
/// `decoder` must be null or a live handle returned by [`openiec61850_ber_decoder_create`]. No
/// concurrent call may use the handle. Each non-null handle must be destroyed exactly once.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_ber_decoder_destroy(decoder: *mut OpenIec61850BerDecoder) {
    if !decoder.is_null() {
        // SAFETY: the caller promises unique ownership of one live handle.
        drop(unsafe { Box::from_raw(decoder) });
    }
}

/// Decodes one strict bounded BER TLV and copies its contents to caller-owned output.
///
/// No output bytes are written on failure. `result` is written for success and
/// `OPENIEC61850_STATUS_BUFFER_TOO_SMALL`; in the latter case `value_octets` is the required
/// capacity.
///
/// # Safety
///
/// `decoder` and `result` must be valid for reads/writes of their pointee types. Non-zero input and
/// output lengths require readable/writable pointers for those lengths. Input and output ranges
/// must not overlap. The decoder must remain live for the complete call.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_ber_decode_tlv(
    decoder: *const OpenIec61850BerDecoder,
    input: *const u8,
    input_octets: usize,
    output: *mut u8,
    output_capacity: usize,
    result: *mut OpenIec61850BerTlvResult,
) -> i32 {
    let decoder_octets = mem::size_of::<OpenIec61850BerDecoder>();
    let result_octets = mem::size_of::<OpenIec61850BerTlvResult>();
    if decoder.is_null()
        || !decoder.is_aligned()
        || result.is_null()
        || !result.is_aligned()
        || !valid_byte_range(input, input_octets)
        || !valid_byte_range(output.cast_const(), output_capacity)
        || !valid_byte_range(decoder.cast::<u8>(), decoder_octets)
        || !valid_byte_range(result.cast::<u8>(), result_octets)
        || ranges_overlap(input, input_octets, output.cast_const(), output_capacity)
        || ranges_overlap(input, input_octets, result.cast::<u8>(), result_octets)
        || ranges_overlap(
            output.cast_const(),
            output_capacity,
            result.cast::<u8>(),
            result_octets,
        )
        || ranges_overlap(
            decoder.cast::<u8>(),
            decoder_octets,
            output.cast_const(),
            output_capacity,
        )
        || ranges_overlap(
            decoder.cast::<u8>(),
            decoder_octets,
            result.cast::<u8>(),
            result_octets,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }

    // SAFETY: the caller promises a live shared handle for the duration of the call.
    let decoder = unsafe { &*decoder };
    let input = if input_octets == 0 {
        &[]
    } else {
        // SAFETY: non-null and readable extent are caller obligations checked above.
        unsafe { slice::from_raw_parts(input, input_octets) }
    };
    let (tlv, remainder) = match decode_tlv_with_limits(input, DecodePolicy::Strict, decoder.limits)
    {
        Ok(pair) => pair,
        Err(error) => return decode_status(error),
    };
    let tlv_result = OpenIec61850BerTlvResult {
        tag_class: match tlv.tag.class {
            Class::Universal => 0,
            Class::Application => 1,
            Class::ContextSpecific => 2,
            Class::Private => 3,
        },
        constructed: u8::from(tlv.tag.constructed),
        tag_number: tlv.tag.number,
        consumed_octets: input.len() - remainder.len(),
        value_octets: tlv.value.len(),
    };
    if output_capacity < tlv.value.len() {
        // SAFETY: the caller promises one writable result and null was rejected above.
        unsafe { result.write(tlv_result) };
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if !tlv.value.is_empty() {
        // SAFETY: capacity is sufficient, output is non-null, and overlap was rejected.
        unsafe { ptr::copy_nonoverlapping(tlv.value.as_ptr(), output, tlv.value.len()) };
    }
    // SAFETY: the caller promises one writable result and null was rejected above.
    unsafe { result.write(tlv_result) };
    OPENIEC61850_STATUS_OK
}

#[cfg(any(feature = "hosted", feature = "caller-goose"))]
fn decode_status(error: DecodeError) -> i32 {
    match error {
        DecodeError::UnexpectedEof => OPENIEC61850_STATUS_INCOMPLETE_INPUT,
        DecodeError::NestingLimitExceeded | DecodeError::ValueLengthLimitExceeded => {
            OPENIEC61850_STATUS_RESOURCE_LIMIT
        }
        _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
    }
}

fn ranges_overlap(
    first: *const u8,
    first_len: usize,
    second: *const u8,
    second_len: usize,
) -> bool {
    if first_len == 0 || second_len == 0 {
        return false;
    }
    let first_start = first.addr();
    let second_start = second.addr();
    let Some(first_end) = first_start.checked_add(first_len) else {
        return true;
    };
    let Some(second_end) = second_start.checked_add(second_len) else {
        return true;
    };
    first_start < second_end && second_start < first_end
}

fn valid_byte_range(pointer: *const u8, length: usize) -> bool {
    if length == 0 {
        return true;
    }
    !pointer.is_null()
        && isize::try_from(length).is_ok()
        && pointer.addr().checked_add(length).is_some()
}

#[cfg(all(test, feature = "hosted"))]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;

    fn decoder() -> *mut OpenIec61850BerDecoder {
        let mut decoder = ptr::null_mut();
        // SAFETY: the output pointer is valid for one handle.
        assert_eq!(
            unsafe {
                openiec61850_ber_decoder_create(
                    OpenIec61850BerDecoderConfig {
                        max_depth: 4,
                        max_value_octets: 16,
                    },
                    &raw mut decoder,
                )
            },
            OPENIEC61850_STATUS_OK
        );
        decoder
    }

    #[test]
    fn reports_required_capacity_without_partial_output() {
        let decoder = decoder();
        let input = [0x04, 0x03, 0xaa, 0xbb, 0xcc];
        let mut output = [0x55; 2];
        let mut result = MaybeUninit::uninit();
        // SAFETY: all pointers and lengths refer to live non-overlapping objects.
        let status = unsafe {
            openiec61850_ber_decode_tlv(
                decoder,
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
                result.as_mut_ptr(),
            )
        };
        assert_eq!(status, OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        assert_eq!(output, [0x55; 2]);
        // SAFETY: buffer-too-small initializes result by contract.
        let result = unsafe { result.assume_init() };
        assert_eq!(result.value_octets, 3);
        assert_eq!(result.consumed_octets, input.len());
        // SAFETY: this is the unique live handle and no call is concurrent.
        unsafe { openiec61850_ber_decoder_destroy(decoder) };
    }

    #[test]
    fn copies_value_and_classifies_failures() {
        let decoder = decoder();
        let input = [0x63, 0x03, 0x04, 0x01, 0xaa, 0xff];
        let mut output = [0; 3];
        let mut result = MaybeUninit::uninit();
        // SAFETY: all pointers and lengths refer to live non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_ber_decode_tlv(
                    decoder,
                    input.as_ptr(),
                    input.len(),
                    output.as_mut_ptr(),
                    output.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_OK
        );
        // SAFETY: success initializes result by contract.
        let result = unsafe { result.assume_init() };
        assert_eq!(output, [0x04, 0x01, 0xaa]);
        assert_eq!(result.tag_class, 1);
        assert_eq!(result.constructed, 1);
        assert_eq!(result.tag_number, 3);
        assert_eq!(result.consumed_octets, 5);

        let mut ignored = MaybeUninit::uninit();
        // SAFETY: empty input permits a null input pointer and output capacity is zero.
        assert_eq!(
            unsafe {
                openiec61850_ber_decode_tlv(
                    decoder,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    0,
                    ignored.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_INCOMPLETE_INPUT
        );
        // SAFETY: this is the unique live handle and no call is concurrent.
        unsafe { openiec61850_ber_decoder_destroy(decoder) };
    }

    #[test]
    fn rejects_invalid_and_overlapping_ranges() {
        #[repr(align(16))]
        struct AlignedBytes([u8; 32]);

        let decoder = decoder();
        let mut bytes = [0x04, 0x01, 0xaa];
        let mut result = MaybeUninit::uninit();
        // SAFETY: pointers are live; overlap is intentionally supplied for validation.
        assert_eq!(
            unsafe {
                openiec61850_ber_decode_tlv(
                    decoder,
                    bytes.as_ptr(),
                    bytes.len(),
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        let mut aligned = AlignedBytes([0; 32]);
        // SAFETY: adding one remains within `aligned`; the deliberately misaligned result is
        // rejected before dereference.
        let misaligned_result = unsafe { aligned.0.as_mut_ptr().add(1) }.cast();
        // SAFETY: all byte pointers are live and the invalid alignment is checked by the API.
        assert_eq!(
            unsafe {
                openiec61850_ber_decode_tlv(
                    decoder,
                    bytes.as_ptr(),
                    bytes.len(),
                    ptr::null_mut(),
                    0,
                    misaligned_result,
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        // SAFETY: this is the unique live handle and no call is concurrent.
        unsafe { openiec61850_ber_decoder_destroy(decoder) };
    }
}
