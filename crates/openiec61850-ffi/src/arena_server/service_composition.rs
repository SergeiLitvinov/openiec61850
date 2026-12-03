//! Association-scoped device information and file handlers for the common IED dispatcher.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED, OpenIec61850ArenaServerHandler,
    OpenIec61850ArenaServerRcbAssociation, c_void, openiec61850_arena_server_dispatch, ptr,
    ranges_overlap, slice, state,
};
use openiec61850_mms::{
    confirmed,
    server::{ServerServiceLimits, decode_server_request, validate_server_response},
};

#[derive(Clone, Copy)]
pub(super) struct Services {
    mask: u32,
    callback:
        unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u8, usize, *mut usize) -> i32,
    context: *mut c_void,
}

/// Install optional confirmed services on a server already bound to this association.
/// Mask bits select Status (1), Identify (2), and file services (4). Use zero mask,
/// null callback and null context to remove. Replacement takes effect on the next
/// dispatch. Other services retain the original protected IED routing and permissions.
/// Requests and replies are checked using the typed MMS codecs. Return a correlated
/// MMS error for a normal application denial. A callback failure stops this association.
/// # Safety
/// Exclusive live server. Keep the callback and its original context valid until
/// removal, replacement or deinit, including across detach. Context and any callback
/// storage must be disjoint from all active arenas, descriptors and temporary buffers.
/// Serialize operations and never reenter from a callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_set_ied_services(
    server: *mut c_void,
    length: usize,
    owner: OpenIec61850ArenaServerRcbAssociation,
    mask: u32,
    callback: OpenIec61850ArenaServerHandler,
    context: *mut c_void,
) -> i32 {
    if mask & !7 != 0
        || (mask == 0) != callback.is_none()
        || (callback.is_none() && !context.is_null())
        || ranges_overlap(server.cast(), length, context.cast(), 1)
    {
        return ARG;
    }
    let Some(s) = (unsafe { state(server, length) }) else {
        return STATE;
    };
    if s.service_owner != Some((owner.id, owner.generation)) || s.terminal != 0 || s.finished {
        return STATE;
    }
    s.services = callback.map(|callback| Services {
        mask,
        callback,
        context,
    });
    0
}

struct Route {
    services: Services,
    model: OpenIec61850ArenaServerHandler,
    model_context: *mut c_void,
}
unsafe extern "C" fn route(
    ctx: *mut c_void,
    input: *const u8,
    size: usize,
    output: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    let route = unsafe { &*ctx.cast::<Route>() };
    let bytes = unsafe { slice::from_raw_parts(input, size) };
    let limits = ServerServiceLimits {
        max_pdu_size: size.max(capacity),
        ..Default::default()
    };
    let Ok(envelope) = confirmed::decode_confirmed_request_with_limits(bytes, limits.confirmed)
    else {
        return MALFORMED;
    };
    let bit = match envelope.service.tag_number {
        0 => 1,
        2 => 2,
        46 | 72..=77 => 4,
        _ => 0,
    };
    if route.services.mask & bit == 0 {
        let Some(model) = route.model else {
            return STATE;
        };
        return unsafe { model(route.model_context, input, size, output, capacity, used) };
    }
    let Ok(request) = decode_server_request(bytes, &limits) else {
        return MALFORMED;
    };
    let mut n = 0;
    let status = unsafe {
        (route.services.callback)(
            route.services.context,
            input,
            size,
            output,
            capacity,
            &raw mut n,
        )
    };
    if status != 0 {
        return status;
    }
    if n > capacity
        || validate_server_response(
            request,
            unsafe { slice::from_raw_parts(output, n) },
            &limits,
        )
        .is_err()
    {
        return MALFORMED;
    }
    unsafe { used.write(n) };
    0
}
pub(super) unsafe fn dispatch(
    server: *mut c_void,
    length: usize,
    now: u64,
    model: OpenIec61850ArenaServerHandler,
    model_context: *mut c_void,
) -> i32 {
    let Some(s) = (unsafe { state(server, length) }) else {
        return STATE;
    };
    if let Some(services) = s.services {
        let mut route_context = Route {
            services,
            model,
            model_context,
        };
        unsafe {
            openiec61850_arena_server_dispatch(
                server,
                length,
                now,
                Some(route),
                ptr::from_mut(&mut route_context).cast(),
            )
        }
    } else {
        unsafe { openiec61850_arena_server_dispatch(server, length, now, model, model_context) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openiec61850_mms::services::{
        LogicalStatus, PhysicalStatus, StatusResponse, encode_status_response_into,
    };

    // Return a well-formed Status response to exercise service and invocation matching.
    unsafe extern "C" fn reply(
        ctx: *mut c_void,
        _: *const u8,
        _: usize,
        output: *mut u8,
        capacity: usize,
        used: *mut usize,
    ) -> i32 {
        let calls = unsafe { &mut *ctx.cast::<usize>() };
        *calls += 1;
        let output = unsafe { slice::from_raw_parts_mut(output, capacity) };
        let n = encode_status_response_into(
            1,
            StatusResponse {
                logical: LogicalStatus::StateChangesAllowed,
                physical: PhysicalStatus::Operational,
                local_detail: None,
            },
            output,
        )
        .unwrap();
        unsafe { used.write(n) };
        0
    }

    #[test]
    fn selected_service_requires_valid_request_and_correlated_typed_reply() {
        let mut calls = 0usize;
        let mut routing = Route {
            services: Services {
                mask: 3,
                callback: reply,
                context: ptr::from_mut(&mut calls).cast(),
            },
            model: None,
            model_context: ptr::null_mut(),
        };
        let mut output = [0u8; 64];
        let mut attempt = |input: &[u8]| {
            let mut used = usize::MAX;
            let result = unsafe {
                route(
                    ptr::from_mut(&mut routing).cast(),
                    input.as_ptr(),
                    input.len(),
                    output.as_mut_ptr(),
                    output.len(),
                    &raw mut used,
                )
            };
            (result, used)
        };
        let mut input = [0u8; 32];
        let n = confirmed::encode_identify_request_into(1, &mut input).unwrap();
        assert_eq!(attempt(&input[..n]), (MALFORMED, usize::MAX));
        let n =
            openiec61850_mms::services::encode_status_request_into(2, false, &mut input).unwrap();
        assert_eq!(attempt(&input[..n]), (MALFORMED, usize::MAX));
        // Empty Status value. Envelope valid, request validation must precede callback.
        assert_eq!(
            attempt(&[0xa0, 5, 2, 1, 1, 0x80, 0]),
            (MALFORMED, usize::MAX)
        );
        let n =
            openiec61850_mms::services::encode_status_request_into(1, false, &mut input).unwrap();
        assert_eq!(attempt(&input[..n]).0, 0);
        assert_eq!(calls, 3);
    }
}
