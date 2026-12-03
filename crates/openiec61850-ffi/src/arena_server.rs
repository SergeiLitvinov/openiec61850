//! Caller-region server connection using the same borrowed MMS/ACSE/OSI engine.
mod brcb_history;
mod group;
pub use group::*;
mod control;
pub use control::*;
mod device;
pub use device::*;
mod control_group;
pub use control_group::*;
pub(in crate::arena_server) mod engineering;
mod log_control;
mod obtain_file;
mod service_composition;
pub use brcb_history::*;
pub use engineering::*;
pub use obtain_file::*;
pub use service_composition::openiec61850_arena_server_set_ied_services;
mod model;
pub use log_control::*;
mod rcb;
mod reports;
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_OK,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, OpenIec61850ArenaClientIo, OpenIec61850Bytes,
    OpenIec61850ReadCallback, OpenIec61850ServerConfig, OpenIec61850WriteCallback,
    arena_support::{Clock, Stream, protocol_buffers},
    ranges_overlap,
    server_abi::{valid_bit_string, valid_config},
    valid_byte_range,
};
use core::{convert::Infallible, ffi::c_void, mem, ptr, slice};
pub use model::*;
use openiec61850_mms::{
    BitString,
    confirmed::ConfirmedSlot,
    runner::{BorrowedMmsEvent, BorrowedMmsRunner, MmsPhase},
    server::{BorrowedServerBuffers, ServerPolicy},
};
use openiec61850_osi::{
    SessionRunnerConfig, TpktReceiveStatus, TpktStreamLimits, TpktTransmitStatus,
};
use openiec61850_platform::{NeverCancel, OperationContext};
pub use rcb::*;
pub use reports::*;
const MAGIC: u64 = 0x6185_0a00_5e7e_0001;
const REGIONS: usize = 18;
const FAILED: i32 = 8;
const CANCELLED: i32 = 9;
/// Caller-region server connection limits. No listener/socket/thread is created.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerConfig {
    /// Complete MMS bound, 256..=1048576 bytes.
    pub maximum_pdu: usize,
    /// Complete TPKT bound, 256..=65535 bytes.
    pub maximum_packet: usize,
    /// Incoming and outgoing invocation slots each, 1..=64.
    pub maximum_operations: usize,
    /// Original absolute connection deadline in the injected monotonic clock.
    pub deadline_ms: u64,
    /// Explicit server capability/negotiation policy; capabilities are supplied at init.
    pub policy: OpenIec61850ServerConfig,
}
/// Exact required storage for this build, not a frozen Rust-layout ABI.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerLayout {
    /// Minimum writable region length.
    pub bytes: usize,
    /// Required base alignment; address must remain fixed until deinit.
    pub alignment: usize,
}
/// Borrowed promptly returning device callbacks; ownership remains with the application.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerIo {
    /// Exclusive callback backend, disjoint from arena and outputs.
    pub context: *mut c_void,
    /// >0 bytes, 0 EOF, -1 would-block, other negative fatal.
    pub receive: OpenIec61850ReadCallback,
    /// >0 bytes, 0/-1 would-block, other negative fatal.
    pub transmit: OpenIec61850WriteCallback,
}
/// One bounded transport turn and retained application decision.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerEvent {
    /// 0 none, 1 AARQ awaiting decision, 2 DATA awaiting dispatch, 3 Conclude,
    /// 4 Release awaiting response, 5 peer Abort/rejection/lifecycle event.
    pub kind: u32,
    /// 1 starting, 2 requested, 3 associated, 4 Conclude requested, 5 concluded,
    /// 6 releasing, 7 closed, 8 aborted, 9 rejected, 10 other.
    pub phase: u32,
    /// Permanent stop reason, 0 normal, 8 failure/deadline/regression, 9 cancellation.
    pub terminal: i32,
    /// One when EOF was observed; EOF alone is not graceful release.
    pub eof: u32,
    /// One when lower transmit is idle; drain accepted Release/Abort/rejection before closing IO.
    pub transmit_idle: u32,
    /// One when an exact prepared reply waits for queue admission; dispatch must not repeat.
    pub saved_reply: u32,
    /// 0 none, 1 deadline, 2 clock regression, 3 cancellation, 4 transport/protocol/EOF,
    /// 5 callback failure, 6 invalid callback reply. Stable after permanent stop.
    pub failure_kind: u32,
    /// Original nonzero application handler status on callback failure; otherwise zero.
    pub handler_status: i32,
}
/// A complete confirmed request callback. Return zero and write the response length on success.
/// Preflight response capacity before application mutation. Any entered callback failure or
/// invalid reply stops the connection permanently; external application effects are not rolled back.
/// Pointers are transient private arena views; do not retain, mutate request, or reenter the arena.
pub type OpenIec61850ArenaServerHandler =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u8, usize, *mut usize) -> i32>;
#[repr(C)]
struct State {
    magic: u64,
    length: usize,
    deadline: u64,
    maximum_pdu: usize,
    last_now: u64,
    have_clock: bool,
    service_owner: Option<(u64, u64)>,
    services: Option<service_composition::Services>,
    terminal: i32,
    failure_kind: u32,
    handler_status: i32,
    waiting: u32,
    finished: bool,
    scratch: &'static mut [u8],
    runner: BorrowedMmsRunner<'static, 'static>,
    obtain_file: Option<obtain_file::Transfer>,
}
fn layout(c: OpenIec61850ArenaServerConfig) -> Option<OpenIec61850ArenaServerLayout> {
    if !(256..=1_048_576).contains(&c.maximum_pdu)
        || !(256..=65535).contains(&c.maximum_packet)
        || !(1..=64).contains(&c.maximum_operations)
        || c.policy.max_pdu_octets > c.maximum_pdu
        || !valid_config(c.policy, 0, 0)
        || usize::from(c.policy.max_outstanding_calling) > c.maximum_operations
        || usize::from(c.policy.max_outstanding_called) > c.maximum_operations
        || c.policy.parameter_cbb_unused_bits > 7
        || c.policy.services_supported_unused_bits > 7
    {
        return None;
    }
    let alignment = mem::align_of::<State>().max(mem::align_of::<ConfirmedSlot>());
    let start = mem::size_of::<State>()
        .div_ceil(alignment)
        .checked_mul(alignment)?;
    let slots = mem::size_of::<ConfirmedSlot>()
        .checked_mul(c.maximum_operations)?
        .checked_mul(2)?;
    let width = c.maximum_pdu.checked_add(1024)?.max(c.maximum_packet);
    let bytes = start
        .checked_add(slots)?
        .checked_add(width.checked_mul(REGIONS)?)?;
    Some(OpenIec61850ArenaServerLayout { bytes, alignment })
}
fn output<T>(arena: *const c_void, length: usize, out: *mut T) -> bool {
    !out.is_null()
        && out.is_aligned()
        && valid_byte_range(out.cast(), mem::size_of::<T>())
        && !ranges_overlap(arena.cast(), length, out.cast(), mem::size_of::<T>())
}
unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut State> {
    if length < mem::size_of::<State>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<State>())
    {
        return None;
    }
    if unsafe { arena.cast::<u64>().read() } != MAGIC {
        return None;
    }
    let state = unsafe { &mut *arena.cast::<State>() };
    (state.length == length).then_some(state)
}
fn input<'a>(
    arena: *const c_void,
    length: usize,
    bytes: OpenIec61850Bytes,
    maximum: usize,
) -> Option<&'a [u8]> {
    if bytes.length > maximum
        || !valid_byte_range(bytes.data, bytes.length)
        || ranges_overlap(arena.cast(), length, bytes.data, bytes.length)
    {
        return None;
    }
    Some(if bytes.length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(bytes.data, bytes.length) }
    })
}
fn checkpoint(s: &mut State, now: u64, cancelled: u32) -> i32 {
    if s.terminal != 0 {
        return s.terminal;
    }
    if cancelled != 0 {
        s.terminal = CANCELLED;
        s.failure_kind = 3;
    } else if s.have_clock && now < s.last_now {
        s.terminal = FAILED;
        s.failure_kind = 2;
    } else if now >= s.deadline {
        s.terminal = FAILED;
        s.failure_kind = 1;
    } else {
        s.last_now = now;
        s.have_clock = true;
    }
    s.terminal
}
fn phase(p: MmsPhase) -> u32 {
    match p {
        MmsPhase::Starting => 1,
        MmsPhase::Requested => 2,
        MmsPhase::Associated => 3,
        MmsPhase::ConcludeRequested => 4,
        MmsPhase::Concluded => 5,
        MmsPhase::Releasing => 6,
        MmsPhase::Closed => 7,
        MmsPhase::Aborted => 8,
        MmsPhase::Rejected => 9,
        MmsPhase::Concluding => 10,
    }
}
/// Read the effective outgoing MMS PDU budget of an associated connection without I/O.
/// This combines local capacity and retained peer receive detail; it does not reserve queue space.
/// On failure the output remains unchanged.
/// # Safety
/// Live exclusive arena and a writable aligned output outside the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_transmit_limit(
    arena: *mut c_void,
    length: usize,
    out: *mut usize,
) -> i32 {
    unsafe { read_transmit_limit(arena, length, out, false) }
}

/// Read the maximum MMS PDU fitting the encoding buffers and an empty framed transmit queue.
/// The result includes the negotiated transmit limit and is independent of current occupancy.
/// On failure the output remains unchanged.
/// # Safety
/// Live exclusive arena and a writable aligned output outside the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_framed_transmit_limit(
    arena: *mut c_void,
    length: usize,
    out: *mut usize,
) -> i32 {
    unsafe { read_transmit_limit(arena, length, out, true) }
}

unsafe fn read_transmit_limit(
    arena: *mut c_void,
    length: usize,
    out: *mut usize,
    framed: bool,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.terminal != 0 {
        return s.terminal;
    }
    if s.runner.phase() != MmsPhase::Associated {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    unsafe {
        out.write(if framed {
            s.runner.framed_transmit_pdu_limit()
        } else {
            s.runner.transmit_pdu_limit()
        });
    }
    0
}
/// Query caller memory requirements without allocation or IO; failed outputs stay unchanged.
/// # Safety
/// `out` is a writable aligned layout object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_layout(
    config: OpenIec61850ArenaServerConfig,
    out: *mut OpenIec61850ArenaServerLayout,
) -> i32 {
    if !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(required) = layout(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        out.write(required);
    }
    OPENIEC61850_STATUS_OK
}
/// Initialize an application-owned stable zeroed region, copying capability bytes without IO.
/// Scratch can change on failure; live state is published only after complete construction.
/// # Safety
/// Supply queried alignment/length, zero magic and no overlapping live objects. Never initialize
/// over live state. Keep region fixed/exclusive until deinit; all input extents are readable and
/// disjoint from the entire arena. Serialize calls and forbid callback reentry/retained pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerConfig,
    parameter_cbb: OpenIec61850Bytes,
    services: OpenIec61850Bytes,
) -> i32 {
    let Some(required) = layout(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < required.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(required.alignment)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let (Some(cbb), Some(supported)) = (
        input(arena, length, parameter_cbb, config.policy.max_pdu_octets),
        input(arena, length, services, config.policy.max_pdu_octets),
    ) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !valid_config(config.policy, cbb.len(), supported.len())
        || !valid_bit_string(config.policy.parameter_cbb_unused_bits, cbb)
        || !valid_bit_string(config.policy.services_supported_unused_bits, supported)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(value) = (unsafe { build_state(arena, length, config, required, cbb, supported) })
    else {
        return FAILED;
    };
    unsafe {
        arena.cast::<State>().write(value);
    }
    OPENIEC61850_STATUS_OK
}
unsafe fn build_state(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerConfig,
    required: OpenIec61850ArenaServerLayout,
    cbb: &[u8],
    supported: &[u8],
) -> Option<State> {
    let start = mem::size_of::<State>().div_ceil(required.alignment) * required.alignment;
    let incoming_ptr = unsafe { arena.byte_add(start).cast::<ConfirmedSlot>() };
    let outgoing_ptr = unsafe { incoming_ptr.add(config.maximum_operations) };
    for i in 0..config.maximum_operations {
        unsafe {
            incoming_ptr.add(i).write(ConfirmedSlot::EMPTY);
            outgoing_ptr.add(i).write(ConfirmedSlot::EMPTY);
        }
    }
    let incoming = unsafe { slice::from_raw_parts_mut(incoming_ptr, config.maximum_operations) };
    let outgoing = unsafe { slice::from_raw_parts_mut(outgoing_ptr, config.maximum_operations) };
    let offset = start + mem::size_of::<ConfirmedSlot>() * config.maximum_operations * 2;
    let width = (config.maximum_pdu + 1024).max(config.maximum_packet);
    let bytes =
        unsafe { slice::from_raw_parts_mut(arena.cast::<u8>().add(offset), width * REGIONS) };
    let (protocol, extras) = bytes.split_at_mut(width * 14);
    let (scratch, extras) = extras.split_at_mut(width);
    let (intersection, extras) = extras.split_at_mut(width);
    let (cbb_store, service_store) = extras.split_at_mut(width);
    cbb_store[..cbb.len()].copy_from_slice(cbb);
    service_store[..supported.len()].copy_from_slice(supported);
    let p = config.policy;
    let policy = ServerPolicy {
        max_confirmed_pdu_size: p.max_pdu_octets,
        local_detail_called: (p.has_local_detail_called != 0).then_some(p.local_detail_called),
        max_outstanding_calling: p.max_outstanding_calling,
        max_outstanding_called: p.max_outstanding_called,
        max_nesting_level: (p.has_max_nesting_level != 0).then_some(p.max_nesting_level),
        version: p.version,
        parameter_cbb: BitString {
            unused_bits: p.parameter_cbb_unused_bits,
            bytes: &cbb_store[..cbb.len()],
        },
        services_supported: BitString {
            unused_bits: p.services_supported_unused_bits,
            bytes: &service_store[..supported.len()],
        },
    };
    let runner = BorrowedMmsRunner::responder::<Infallible>(
        1,
        TpktStreamLimits {
            maximum_packet_len: config.maximum_packet,
            maximum_pending_transmit: width,
        },
        width,
        SessionRunnerConfig {
            give_tokens_prefix: true,
            maximum_ssdu_len: width,
            maximum_segment_payload: width - 64,
            ..Default::default()
        },
        openiec61850_presentation::DecodeLimits::default(),
        1,
        3,
        openiec61850_acse::DecodeLimits::default(),
        openiec61850_mms::DecodeLimits {
            max_pdu_size: config.maximum_pdu,
            ..Default::default()
        },
        policy,
        protocol_buffers(protocol, width),
        BorrowedServerBuffers {
            parameter_cbb: intersection,
            incoming,
            outgoing,
        },
    );
    let runner = runner.ok()?;
    Some(State {
        magic: MAGIC,
        length,
        deadline: config.deadline_ms,
        maximum_pdu: config.maximum_pdu,
        last_now: 0,
        have_clock: false,
        service_owner: None,
        services: None,
        terminal: 0,
        failure_kind: 0,
        handler_status: 0,
        waiting: 0,
        finished: false,
        obtain_file: None,
        scratch,
        runner,
    })
}
/// Opt into reducing peer COTP size offers of 4096/8192 bytes to the configured
/// standard class-0 framing bound. Disabled at init; only an idle responder can change it.
/// Does not increase buffers or relax initiator confirmation validation.
/// # Safety
/// Initialized, stable, exclusively owned server arena, as for server polling.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_extended_peer_size_offers(
    arena: *mut c_void,
    length: usize,
    enabled: u32,
) -> i32 {
    if enabled > 1 {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.terminal != 0 || s.finished {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    match s
        .runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .set_extended_peer_size_offers::<Infallible>(enabled != 0)
    {
        Ok(()) => OPENIEC61850_STATUS_OK,
        Err(_) => OPENIEC61850_STATUS_INVALID_STATE,
    }
}
/// One bounded TX/RX turn. Application decisions retain original bytes and suppress receive;
/// accepted lower TX can drain while a decision is pending. Saved replies retry without callbacks.
/// Deadline/regression/cancellation/backend/invalid-callback failure permanently stops IO. EOF
/// alone fails; graceful closure is complete only after the accepted final output drains.
/// # Safety
/// Initialized stable exclusive arena; valid disjoint event output and promptly returning IO
/// callbacks. Backend context is disjoint from arena/output; callback ownership is not transferred.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_poll(
    arena: *mut c_void,
    length: usize,
    io: OpenIec61850ArenaServerIo,
    now_ms: u64,
    cancelled: u32,
    out: *mut OpenIec61850ArenaServerEvent,
) -> i32 {
    if io.receive.is_none()
        || io.transmit.is_none()
        || !output(arena, length, out)
        || ranges_overlap(arena.cast(), length, io.context.cast(), 1)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaServerEvent>(),
            io.context.cast(),
            1,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut result = OpenIec61850ArenaServerEvent::default();
    if s.finished && s.terminal == 0 {
        result.phase = phase(s.runner.phase());
        result.transmit_idle = 1;
        unsafe {
            out.write(result);
        }
        return 0;
    }
    if checkpoint(s, now_ms, cancelled) == 0 {
        let closed = matches!(
            s.runner.phase(),
            MmsPhase::Closed | MmsPhase::Aborted | MmsPhase::Rejected
        );
        let stream = OpenIec61850ArenaClientIo {
            context: io.context,
            receive: io.receive,
            transmit: io.transmit,
        };
        let clock = Clock(now_ms);
        let context = OperationContext::new(s.deadline, &clock, &NeverCancel);
        if s.waiting != 0 || closed {
            if let Ok(turn) = s.runner.pump_io(&mut Stream(stream, true), context) {
                result.transmit_idle = u32::from(turn.transmit == TpktTransmitStatus::Idle);
            } else {
                s.terminal = FAILED;
                s.failure_kind = 4;
            }
        } else {
            if let Ok(turn) = s.runner.poll_next(&mut Stream(stream, false), context) {
                result.transmit_idle = u32::from(turn.io.transmit == TpktTransmitStatus::Idle);
                result.eof = u32::from(turn.io.receive == Some(TpktReceiveStatus::EndOfStream));
                s.waiting = match turn.event {
                    Some(BorrowedMmsEvent::AssociationRequested { .. }) => 1,
                    Some(BorrowedMmsEvent::Data(_)) => 2,
                    Some(BorrowedMmsEvent::ConcludeRequested) => 3,
                    Some(BorrowedMmsEvent::ReleaseRequested(_)) => 4,
                    Some(
                        BorrowedMmsEvent::Aborted(_) | BorrowedMmsEvent::AssociationRejected(_),
                    ) => {
                        result.kind = 5;
                        0
                    }
                    _ => 0,
                };
                if result.eof != 0 && s.runner.phase() != MmsPhase::Closed {
                    s.terminal = FAILED;
                    s.failure_kind = 4;
                }
            } else {
                s.terminal = FAILED;
                s.failure_kind = 4;
            }
        }
        if s.runner.prepared_response().is_some() {
            let _ = s.runner.retry_prepared_response::<Infallible>();
        }
        if closed && result.transmit_idle != 0 {
            s.finished = true;
        }
    }
    if s.waiting != 0 {
        result.kind = s.waiting;
    }
    result.phase = phase(s.runner.phase());
    result.terminal = s.terminal;
    result.failure_kind = s.failure_kind;
    result.handler_status = s.handler_status;
    result.saved_reply = u32::from(s.runner.prepared_response().is_some());
    unsafe {
        out.write(result);
    }
    s.terminal
}
/// Copy the retained AARQ/DATA/Release payload. A short buffer writes only required length.
/// # Safety
/// Initialized exclusive arena and mutually disjoint writable output/length objects outside it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_copy_pending(
    arena: *mut c_void,
    length: usize,
    bytes: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    if !output(arena, length, required)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(bytes, capacity, required.cast(), mem::size_of::<usize>())
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.terminal != 0 || !matches!(s.waiting, 1 | 2 | 4) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(payload) = s.runner.received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        required.write(payload.len());
    }
    if capacity < payload.len() {
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if !payload.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(payload.as_ptr(), bytes, payload.len());
        }
    }
    0
}
/// Dispatch one retained confirmed request without IO. If queue admission fails, the exact reply
/// is retained and poll retries it without calling the handler again. Callback failure/invalid
/// reply makes the connection terminal so uncertain external mutation cannot be replayed.
/// # Safety
/// Exclusive initialized arena. Handler/context obey the callback contract and remain outside arena.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    handler: OpenIec61850ArenaServerHandler,
    context: *mut c_void,
) -> i32 {
    if handler.is_none() || ranges_overlap(arena.cast(), length, context.cast(), 1) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if s.waiting != 2 || s.runner.prepared_response().is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(callback) = handler else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let mut entered = false;
    let mut handler_status = 0;
    let mut call = |request: &[u8], response: &mut [u8]| {
        entered = true;
        let mut used = 0;
        let status = unsafe {
            callback(
                context,
                request.as_ptr(),
                request.len(),
                response.as_mut_ptr(),
                response.len(),
                &raw mut used,
            )
        };
        handler_status = status;
        if status == 0 { Ok(used) } else { Err(status) }
    };
    let result = s
        .runner
        .dispatch_received_pdu::<Infallible, _>(s.scratch, &mut call);
    if result.is_ok() {
        s.waiting = 0;
        return 0;
    }
    if s.runner.prepared_response().is_some() {
        s.waiting = 0;
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    if entered {
        s.waiting = 0;
        s.terminal = FAILED;
        s.handler_status = handler_status;
        s.failure_kind = if handler_status == 0 { 6 } else { 5 };
        FAILED
    } else {
        OPENIEC61850_STATUS_MALFORMED_INPUT
    }
}
/// Accept peer Conclude after queue admission; refusal preserves the retained decision.
/// # Safety
/// Initialized stable exclusive arena, supplied current monotonic clock.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_conclude(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if s.waiting != 3 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.runner.respond_conclude::<Infallible>().is_err() {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    s.waiting = 0;
    0
}
/// End Rust borrows without freeing/closing application memory/backend or performing IO.
/// # Safety
/// Live exclusive stable arena, all callbacks and operations have returned; deinitialize once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    s.magic = 0;
    s.obtain_file = None;
    unsafe {
        ptr::drop_in_place(ptr::addr_of_mut!(s.runner));
    }
    0
}
mod decisions;
pub use decisions::*;

// Group metadata borrows the original owner only after all complete regions were preflighted.
pub(crate) unsafe fn service_owner(
    arena: *mut c_void,
    length: usize,
) -> Result<Option<(u64, u64)>, i32> {
    Ok(unsafe { state(arena, length) }
        .ok_or(crate::OPENIEC61850_STATUS_INVALID_STATE)?
        .service_owner)
}
unsafe fn check_ied_owner(
    arena: *mut c_void,
    length: usize,
    owner: OpenIec61850ArenaServerRcbAssociation,
) -> Result<(), i32> {
    if unsafe { service_owner(arena, length) }?
        .is_some_and(|bound| bound != (owner.id, owner.generation))
    {
        return Err(crate::OPENIEC61850_STATUS_INVALID_STATE);
    }
    Ok(())
}
pub(crate) fn group_minimum() -> usize {
    mem::size_of::<State>()
}
pub(crate) unsafe fn group_metadata(
    arena: *mut c_void,
    length: usize,
) -> Option<crate::arena_poll_group::Metadata> {
    let s = unsafe { state(arena, length) }?;
    Some(crate::arena_poll_group::Metadata {
        phase: s.runner.phase(),
        stopped: s.terminal != 0 || s.finished,
    })
}
