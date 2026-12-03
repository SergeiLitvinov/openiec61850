//! Original retained server request -> shared protected RCB endpoint -> saved lower reply.
use super::{
    ARGUMENT, CallerRcbAttribute, OpenIec61850ArenaServerRcbAssociation, RcbState, STATE, c_void,
    limits, ptr, ranges_overlap, slice, state, valid_byte_range,
};
use openiec61850_mms::{
    data::BorrowedData,
    error_pdu::{
        ConfirmedErrorPdu, ErrorClass, ErrorPduLimits, ServiceError, encode_confirmed_error_into,
    },
    server::{
        BorrowedServerRequest, CallerConfirmedPduHandler, CallerMmsErrorResponder,
        CallerMmsRcbAccessPolicy, CallerMmsRcbService, CallerMmsRcbServiceContext,
        CallerMmsRcbServiceError, CallerMmsRcbServiceWorkspace,
    },
};
/// Trusted original connection context and explicit default-deny permission/error profile.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerRcbPolicy {
    /// Original authenticated application association/generation, never taken from the wire PDU.
    pub association: OpenIec61850ArenaServerRcbAssociation,
    /// Bit 0 scalar/whole-RCB Read, bit 1 Write, bit 2 confirm/hold external configuration
    /// quiescence; other bits zero. Whole Read still applies every nested attribute check.
    pub permissions: u32,
    /// Zero/one; one maps local endpoint refusal to this explicit finite Confirmed Error class.
    pub has_error: u32,
    /// Common error class validated by the existing negative encoder; zero when absent.
    pub error_class: u32,
    /// Explicit class value, zero when absent. No normative mapping is guessed.
    pub error_value: i64,
}
impl CallerMmsRcbAccessPolicy for OpenIec61850ArenaServerRcbPolicy {
    fn authorize_read_control(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: super::CallerRcbReference<'_>,
    ) -> bool {
        self.permissions & 1 != 0
    }
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, write: bool, _: usize) -> bool {
        self.permissions & (if write { 2 } else { 1 }) != 0
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbAttribute,
        value: Option<BorrowedData<'_>>,
    ) -> bool {
        self.permissions & (if value.is_some() { 2 } else { 1 }) != 0
    }
    fn authorize_configuration(&mut self, _: CallerMmsRcbServiceContext) -> bool {
        self.permissions & 4 != 0
    }
}
pub(in crate::arena_server) fn valid(policy: OpenIec61850ArenaServerRcbPolicy) -> bool {
    if policy.permissions & !7 != 0
        || policy.has_error > 1
        || (policy.has_error == 0 && (policy.error_class != 0 || policy.error_value != 0))
    {
        return false;
    }
    if policy.has_error == 0 {
        return true;
    }
    let Ok(class) = u8::try_from(policy.error_class) else {
        return false;
    };
    encode_confirmed_error_into(
        ConfirmedErrorPdu {
            invoke_id: 0,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass {
                    class,
                    value: policy.error_value,
                },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        ErrorPduLimits::default(),
        &mut [0; 64],
    )
    .is_ok()
}
struct Context<'a> {
    state: &'a mut RcbState,
    policy: OpenIec61850ArenaServerRcbPolicy,
    now: u64,
    history: Option<(
        &'a mut openiec61850_mms::server::CallerBrcbReportRuntime<'static, 'static>,
        openiec61850_mms::server::CallerBrcbPrincipal,
    )>,
}
impl RcbState {
    fn dispatch(
        &mut self,
        mut policy: OpenIec61850ArenaServerRcbPolicy,
        now: u64,
        request: &[u8],
        response: &mut [u8],
        history: Option<(
            &mut openiec61850_mms::server::CallerBrcbReportRuntime<'static, 'static>,
            openiec61850_mms::server::CallerBrcbPrincipal,
        )>,
    ) -> Result<usize, ()> {
        let limits = limits(self.config);
        let errors = policy;
        let mut endpoint = CallerMmsRcbService::new(
            &mut self.runtime,
            self.binding,
            CallerMmsRcbServiceContext {
                association: policy.association.into(),
                now,
            },
            CallerMmsRcbServiceWorkspace {
                attributes: self.attributes,
                commands: self.commands,
                results: self.results,
            },
            &mut policy,
            limits,
        )
        .map_err(|_| ())?;
        if let Some((history, principal)) = history {
            endpoint = endpoint
                .with_brcb_history(history, principal)
                .map_err(|_| ())?;
        }
        if errors.has_error == 0 {
            return endpoint
                .adapter()
                .handle_pdu(request, response)
                .map_err(|_| ());
        }
        let classes = [ErrorClass {
            class: u8::try_from(errors.error_class).map_err(|_| ())?,
            value: errors.error_value,
        }];
        let mut mapping = |_: BorrowedServerRequest<'_>, _: &CallerMmsRcbServiceError| Some(0);
        let mut negative =
            CallerMmsErrorResponder::new(&mut endpoint, &mut mapping, &classes, limits)
                .map_err(|_| ())?;
        negative
            .adapter()
            .handle_pdu(request, response)
            .map_err(|_| ())
    }
}
unsafe extern "C" fn dispatch(
    context: *mut c_void,
    request: *const u8,
    length: usize,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    let context = unsafe { &mut *context.cast::<Context<'_>>() };
    let request = unsafe { slice::from_raw_parts(request, length) };
    let response = unsafe { slice::from_raw_parts_mut(response, capacity) };
    match context.state.dispatch(
        context.policy,
        context.now,
        request,
        response,
        context
            .history
            .as_mut()
            .map(|(history, principal)| (&mut **history, *principal)),
    ) {
        Ok(length) => {
            unsafe {
                used.write(length);
            }
            0
        }
        Err(()) => super::super::OPENIEC61850_STATUS_RESOURCE_LIMIT,
    }
}
/// Dispatch one original retained DATA request through the same Rust RCB scalar/control runtime.
/// Both complete regions must be disjoint. Positive and every declared negative response
/// preflight before mutation; configuration permission asserts application-held external
/// quiescence through this call. Saved reply status 4 means a successful command may already
/// have committed: drain/poll the original reply, never redispatch the mutation. Unmapped/local
/// callback errors retain the server's permanent-stop contract. No allocation, I/O, callback
/// pointer retention, native event staging or report publication is introduced by this call.
/// # Safety
/// Both original live exclusive fixed regions; trusted original association and policy;
/// serialized calls without callback reentry. All transport/source/destination leases remain valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_rcb(
    server: *mut c_void,
    server_length: usize,
    now_ms: u64,
    rcb: *mut c_void,
    rcb_length: usize,
    policy: OpenIec61850ArenaServerRcbPolicy,
) -> i32 {
    if !valid_byte_range(server.cast(), server_length)
        || !valid_byte_range(rcb.cast(), rcb_length)
        || ranges_overlap(server.cast(), server_length, rcb.cast(), rcb_length)
        || !valid(policy)
    {
        return ARGUMENT;
    }
    let Some(state) = (unsafe { state(rcb, rcb_length) }) else {
        return STATE;
    };
    let mut context = Context {
        state,
        policy,
        now: now_ms,
        history: None,
    };
    unsafe {
        super::super::openiec61850_arena_server_dispatch(
            server,
            server_length,
            now_ms,
            Some(dispatch),
            ptr::from_mut(&mut context).cast(),
        )
    }
}

/// Dispatch the original BR endpoint with retained history, stable-principal reservation and
/// EntryID/PurgeBuf/TimeOfEntry through the same protected Rust scalar transaction. All three
/// complete regions and principal span must be disjoint. Keep the original history across
/// transient connections; choose the stable principal from authenticated application context.
/// Saved-reply status 4 may follow a committed command: drain rather than redispatch it.
/// Caller guarantees that this history, original RCB and event engineering belong together.
/// # Safety
/// Original exclusive stable server/RCB/history regions; readable principal outside every
/// region; original trusted policy/association. No reentry, allocation or source pointer retention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_rcb_history(
    server: *mut c_void,
    server_length: usize,
    now_ms: u64,
    rcb: *mut c_void,
    rcb_length: usize,
    history: crate::OpenIec61850ArenaBrcbHistoryRef,
    principal: crate::OpenIec61850Bytes,
    policy: OpenIec61850ArenaServerRcbPolicy,
) -> i32 {
    let regions = [
        (server, server_length),
        (rcb, rcb_length),
        (history.arena, history.length),
    ];
    if !valid(policy) || !valid_byte_range(principal.data, principal.length) {
        return ARGUMENT;
    }
    for (index, &(base, length)) in regions.iter().enumerate() {
        if !valid_byte_range(base.cast(), length)
            || super::super::ranges_overlap(base.cast(), length, principal.data, principal.length)
            || regions[..index]
                .iter()
                .any(|&(other, size)| ranges_overlap(base.cast(), length, other.cast(), size))
        {
            return ARGUMENT;
        }
    }
    if principal.length == 0 || principal.length > 64 {
        return ARGUMENT;
    }
    let Ok(principal) = openiec61850_mms::server::CallerBrcbPrincipal::new(unsafe {
        slice::from_raw_parts(principal.data, principal.length)
    }) else {
        return ARGUMENT;
    };
    let Some(state) = (unsafe { state(rcb, rcb_length) }) else {
        return STATE;
    };
    let Some(buffered) = (unsafe { super::super::brcb_history::state(history) }) else {
        return STATE;
    };
    if state.config.class_ != 2 {
        return ARGUMENT;
    }
    let mut context = Context {
        state,
        policy,
        now: now_ms,
        history: Some((&mut buffered.runtime, principal)),
    };
    unsafe {
        super::super::openiec61850_arena_server_dispatch(
            server,
            server_length,
            now_ms,
            Some(dispatch),
            ptr::from_mut(&mut context).cast(),
        )
    }
}

/// Retire the exact original association in both RCB sampling and retained history atomically.
/// Both original clocks and reservation overflow are checked before either owner changes.
/// Stale-generation callbacks succeed without observing their time; records and reservation
/// survive. Principal is explicit application context, never inferred from the association.
/// Queued/lower packets and socket closure remain application-owned.
/// # Safety
/// Original live exclusive disjoint RCB/history regions; readable nonempty principal outside
/// both, serialized calls without reentry. No principal pointer survives the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_history_disconnect(
    rcb: *mut c_void,
    rcb_length: usize,
    history: crate::OpenIec61850ArenaBrcbHistoryRef,
    principal: crate::OpenIec61850Bytes,
    association: OpenIec61850ArenaServerRcbAssociation,
    now_ms: u64,
) -> i32 {
    unsafe {
        history_disconnect(
            rcb,
            rcb_length,
            history,
            principal,
            association,
            now_ms,
            true,
        )
    }
}
pub(super) unsafe fn history_disconnect(
    rcb: *mut c_void,
    rcb_length: usize,
    history: crate::OpenIec61850ArenaBrcbHistoryRef,
    principal: crate::OpenIec61850Bytes,
    association: OpenIec61850ArenaServerRcbAssociation,
    now_ms: u64,
    commit: bool,
) -> i32 {
    if !valid_byte_range(rcb.cast(), rcb_length)
        || !valid_byte_range(history.arena.cast(), history.length)
        || ranges_overlap(rcb.cast(), rcb_length, history.arena.cast(), history.length)
        || principal.length == 0
        || principal.length > 64
        || !valid_byte_range(principal.data, principal.length)
        || ranges_overlap(rcb.cast(), rcb_length, principal.data, principal.length)
        || ranges_overlap(
            history.arena.cast(),
            history.length,
            principal.data,
            principal.length,
        )
    {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(rcb, rcb_length) }) else {
        return STATE;
    };
    let Some(buffered) = (unsafe { super::super::brcb_history::state(history) }) else {
        return STATE;
    };
    if s.config.class_ != 2 {
        return ARGUMENT;
    }
    let Ok(principal) = openiec61850_mms::server::CallerBrcbPrincipal::new(unsafe {
        slice::from_raw_parts(principal.data, principal.length)
    }) else {
        return ARGUMENT;
    };
    let mut policy = super::super::rcb::OpenIec61850ArenaServerRcbPolicy {
        association,
        permissions: 0,
        has_error: 0,
        error_class: 0,
        error_value: 0,
    };
    let limits = limits(s.config);
    let endpoint = CallerMmsRcbService::new(
        &mut s.runtime,
        s.binding,
        CallerMmsRcbServiceContext {
            association: association.into(),
            now: now_ms,
        },
        CallerMmsRcbServiceWorkspace {
            attributes: s.attributes,
            commands: s.commands,
            results: s.results,
        },
        &mut policy,
        limits,
    )
    .and_then(|endpoint| endpoint.with_brcb_history(&mut buffered.runtime, principal));
    match endpoint {
        Ok(mut endpoint) => {
            if commit {
                endpoint
                    .disconnect(association.into(), now_ms)
                    .map_or(STATE, |_| 0)
            } else {
                endpoint
                    .validate_disconnect(association.into(), now_ms)
                    .map_or(STATE, |()| 0)
            }
        }
        Err(_) => STATE,
    }
}
