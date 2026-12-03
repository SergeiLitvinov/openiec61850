//! Explicit ACSE/presentation decisions, reusing complete borrowed codecs.
use super::{checkpoint, input, state};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_RESOURCE_LIMIT, OpenIec61850Bytes,
    ranges_overlap, valid_byte_range,
};
use core::{convert::Infallible, ffi::c_void, mem, slice};
use openiec61850_acse::{
    BorrowedAssociateResponse, decode_abort_borrowed, decode_associate_response_borrowed,
    decode_release_response_borrowed,
};
use openiec61850_ber::ObjectIdentifierRef;
use openiec61850_presentation::{BorrowedContextResult, BorrowedContextResults, ContextResultKind};
/// One presentation result in proposal order. Transfer syntax contains BER OID contents.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerContextResult {
    /// 0 acceptance, 1 user rejection, 2 provider rejection.
    pub result: u32,
    /// Zero/one; reason is absent when zero.
    pub has_provider_reason: u32,
    /// Explicit signed provider reason.
    pub provider_reason: i64,
    /// Empty means absent; acceptance normally supplies the selected BER transfer syntax.
    pub transfer_syntax: OpenIec61850Bytes,
}
/// Application decision over a retained AARQ. No authorization or context acceptance is inferred.
/// Accepted AARE must omit user information; the shared runner inserts negotiated MMS Initiate.
/// Empty selectors are absent; at most 32 presentation results are accepted in proposal order.
/// Queue refusal preserves the decision and can be retried with no application callback.
/// # Safety
/// Initialized stable exclusive arena; response, context array, all syntax and selector extents
/// are readable and disjoint from the entire arena. Inputs are used only during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_associate(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    response: OpenIec61850Bytes,
    contexts: *const OpenIec61850ArenaServerContextResult,
    count: usize,
    session_selector: OpenIec61850Bytes,
    presentation_selector: OpenIec61850Bytes,
) -> i32 {
    if count > 32
        || contexts.is_null() && count != 0
        || !contexts.is_aligned()
        || !valid_byte_range(
            contexts.cast(),
            count * mem::size_of::<OpenIec61850ArenaServerContextResult>(),
        )
        || ranges_overlap(
            arena.cast(),
            length,
            contexts.cast(),
            count * mem::size_of::<OpenIec61850ArenaServerContextResult>(),
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let maximum = s.maximum_pdu;
    let (Some(bytes), Some(session), Some(presentation)) = (
        input(arena, length, response, maximum),
        input(arena, length, session_selector, 256),
        input(arena, length, presentation_selector, 256),
    ) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let limits = openiec61850_acse::DecodeLimits {
        max_apdu_size: bytes.len(),
        ..Default::default()
    };
    let Ok(decoded) = decode_associate_response_borrowed(bytes, limits) else {
        return OPENIEC61850_STATUS_MALFORMED_INPUT;
    };
    let response = BorrowedAssociateResponse {
        application_context: decoded.application_context,
        result: decoded.result,
        diagnostic: decoded.diagnostic,
        responding: Some(decoded.responding),
        authentication: decoded.authentication,
        application_context_names: decoded.application_context_names,
        implementation_information: decoded.implementation_information,
        user_information: decoded.user_information,
    };
    let source = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(contexts, count) }
    };
    let mut results = [BorrowedContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: None,
        provider_reason: None,
    }; 32];
    for (slot, item) in results.iter_mut().zip(source.iter()) {
        if item.has_provider_reason > 1 {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        let Ok(result) = ContextResultKind::try_from(i64::from(item.result)) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        let Some(oid) = input(arena, length, item.transfer_syntax, 256) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        let syntax = if oid.is_empty() {
            None
        } else {
            let Ok(syntax) = ObjectIdentifierRef::from_ber_contents(oid) else {
                return OPENIEC61850_STATUS_MALFORMED_INPUT;
            };
            Some(syntax)
        };
        *slot = BorrowedContextResult {
            result,
            transfer_syntax: syntax,
            provider_reason: (item.has_provider_reason != 0).then_some(item.provider_reason),
        };
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if s.waiting != 1 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.runner
        .respond::<Infallible>(
            (!session.is_empty()).then_some(session),
            (!presentation.is_empty()).then_some(presentation),
            BorrowedContextResults::from_slice(&results[..count]),
            &response,
        )
        .is_err()
    {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    s.waiting = 0;
    0
}
/// Respond to the retained Release with an explicitly encoded RLRE. NotFinished preserves
/// the previous association phase. Accepted release must still drain through poll before IO closes.
/// # Safety
/// Live exclusive arena; readable complete APDU outside it, used only during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_release(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    response: OpenIec61850Bytes,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(bytes) = input(arena, length, response, s.maximum_pdu) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(response) =
        decode_release_response_borrowed(bytes, openiec61850_acse::DecodeLimits::default())
    else {
        return OPENIEC61850_STATUS_MALFORMED_INPUT;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if s.waiting != 4 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.runner.respond_release::<Infallible>(response).is_err() {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    s.waiting = 0;
    0
}
/// Admit an explicit application Abort without IO. It clears pending decisions/saved replies
/// only after lower queue admission. Drain accepted Abort through poll before closing the backend.
/// # Safety
/// Live exclusive stable arena and readable complete ABRT outside it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_abort(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    abort: OpenIec61850Bytes,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(bytes) = input(arena, length, abort, s.maximum_pdu) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(abort) = decode_abort_borrowed(bytes, openiec61850_acse::DecodeLimits::default()) else {
        return OPENIEC61850_STATUS_MALFORMED_INPUT;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if s.runner.abort::<Infallible>(abort).is_err() {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    s.waiting = 0;
    0
}
