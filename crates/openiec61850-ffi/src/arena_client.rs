//! Caller-region C binding to the existing borrowed MMS engine; no protocol duplication.
mod group;
use crate::arena_support::{Clock, Stream, protocol_buffers};
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OPENIEC61850_STATUS_OK, OpenIec61850ReadCallback,
    OpenIec61850WriteCallback, ranges_overlap, valid_byte_range,
};
use core::{convert::Infallible, ffi::c_void, mem, ptr, slice};
pub use group::*;
use openiec61850_acse::{
    BorrowedAssociateRequest, BorrowedContextNames, BorrowedExternals, BorrowedReleaseRequest,
    ReleaseRequestReason,
};
use openiec61850_ber::ObjectIdentifierRef;
use openiec61850_mms::{
    BitString, InitiateRequest,
    confirmed::ConfirmedSlot,
    runner::{
        BorrowedMmsClient, BorrowedMmsEvent, BorrowedMmsNegative, BorrowedMmsRequest,
        BorrowedMmsResponseValue, BorrowedMmsRunner, MmsBuffers, MmsOperation, MmsOperationSlot,
        MmsPhase, MmsResponseLimits,
    },
};
use openiec61850_osi::{
    SessionConnectionOptions, SessionRunnerConfig, TpktReceiveStatus, TpktStreamLimits,
    TpktTransmitStatus,
};
use openiec61850_platform::{NeverCancel, OperationContext};
use openiec61850_presentation::{
    BorrowedContextDefinition, BorrowedContexts, BorrowedTransferSyntaxes,
};

const MAGIC: u64 = 0x6185_0a00_c11e_0001;
const FAILED: i32 = 8;
const REGIONS: usize = 15;
/// Release current DATA backpressure without retiring any original invocation.
/// No result, cancellation, request, replay or I/O is implied; the next poll may
/// overwrite these bytes. Route unsolicited data before discarding it.
/// # Safety
/// Initialized exclusive stable arena; the application finished inspecting current DATA.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discard_data(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.terminal != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    s.awaiting_data = false;
    if let Some(download) = &mut s.download {
        download.stream_delivered = false;
    }
    0
}
mod values;
pub use values::*;
#[cfg(feature = "hosted")]
mod owned;
#[cfg(feature = "hosted")]
pub use owned::*;

/// Limits for the initial caller-region MMS client profile.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaClientConfig {
    /// Complete MMS PDU bound: 256..=1048576 bytes.
    pub maximum_pdu: usize,
    /// Complete TPKT bound: 256..=65535 bytes.
    pub maximum_packet: usize,
    /// Invocation slots: 1..=64.
    pub maximum_operations: usize,
    /// Original absolute association deadline in the application's monotonic clock.
    pub deadline_ms: u64,
}
/// Exact storage requirements for this build; layout is not a frozen binary ABI.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaClientLayout {
    /// Writable bytes required, including state, slots and protocol buffers.
    pub bytes: usize,
    /// Required base alignment; arena address must remain fixed.
    pub alignment: usize,
}
/// Borrowed promptly returning callbacks. Context and connection remain application-owned.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaClientIo {
    /// Serialized application backend, alive through arena deinitialization.
    pub context: *mut c_void,
    /// >0 bytes, 0 EOF, -1 would-block, other negative fatal; never exceed capacity.
    pub receive: OpenIec61850ReadCallback,
    /// >0 accepted bytes, 0/-1 would-block, other negative fatal; never exceed length.
    pub transmit: OpenIec61850WriteCallback,
}
/// Copy of one bounded polling turn; no borrowed result pointer escapes the arena.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaClientEvent {
    /// 0 none, 1 associated, 2 DATA awaiting explicit acceptance, 3 concluded,
    /// 4 released, 5 rejected/aborted, 6 other lifecycle event.
    pub kind: u32,
    /// 1 starting, 2 associated, 3 concluding, 4 concluded, 5 releasing,
    /// 6 closed, 7 aborted, 8 rejected, 9 other.
    pub phase: u32,
    /// One when the stream reported EOF. EOF is not successful protocol release.
    pub eof: u32,
    /// Permanent stop reason, or zero. No automatic reconnect/replay.
    pub terminal: i32,
    /// One when this turn had no queued lower transmit bytes. A later upper event may queue more.
    pub transmit_idle: u32,
}
/// Sizes and original identity for concatenated vendor/model/revision bytes (no terminators).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaIdentity {
    /// Original correlated request ID.
    pub invoke_id: u32,
    /// Always zero.
    pub reserved: u32,
    /// Vendor name prefix length.
    pub vendor_bytes: usize,
    /// Following model name length.
    pub model_bytes: usize,
    /// Following revision length. Sum of lengths is the required buffer size.
    pub revision_bytes: usize,
}
/// Correlated peer failure; optional descriptions remain in the original retained packet.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaNegative {
    /// Original request ID.
    pub invoke_id: u32,
    /// 1 ConfirmedError, 2 Reject.
    pub kind: u32,
    /// ErrorClass or Reject reason alternative.
    pub category: u32,
    /// Always zero.
    pub reserved: u32,
    /// Exact signed peer error/reason code.
    pub value: i64,
}
#[repr(C)]
struct ArenaState {
    magic: u64,
    length: usize,
    allocation_owned: bool,
    allocation_alignment: usize,
    managed_reports: usize,
    rcb_generation: u64,
    rcb_serial: u64,
    rcb_pool: Option<values::RcbPoolRef>,
    last_now: u64,
    have_clock: bool,
    terminal: i32,
    awaiting_data: bool,
    deadline: u64,
    maximum_pdu: usize,
    storage_end: usize,
    names: Option<NameScan>,
    models: Option<ModelDiscovery>,
    directory: Option<values::DirectoryScan>,
    download: Option<values::Download>,
    upload: Option<values::Upload>,
    settings: Option<values::SettingSession>,
    control: Option<values::Control>,
    control_discovery: Option<values::ControlDiscovery>,
    journal: Option<values::JournalScan>,
    rcb: Option<values::RcbSession>,
    lcb: Option<values::LcbSession>,
    control_numbers: Option<openiec61850_mms::caller_ied::control::CallerControlNumbers>,
    item: &'static mut [u8],
    runner: BorrowedMmsClient<'static, 'static, 'static>,
}
struct NameScan {
    scan: openiec61850_mms::services::CallerNameListScan<'static, 'static>,
    pending: Option<u32>,
}
struct ModelDiscovery {
    batch: openiec61850_mms::runner::CallerMmsDiscoveryBatch<
        'static,
        'static,
        'static,
        'static,
        'static,
    >,
    pending: Option<u32>,
    model_revision: Option<u64>,
    refresh_allowed: bool,
    highest_invoke: Option<u32>,
    invoke_floor: Option<u32>,
    types: openiec61850_mms::variable_access::type_description::TypeLimits,
}
fn alignment() -> usize {
    mem::align_of::<ArenaState>()
        .max(mem::align_of::<ConfirmedSlot>())
        .max(mem::align_of::<MmsOperationSlot>())
}
fn layout(c: OpenIec61850ArenaClientConfig) -> Option<OpenIec61850ArenaClientLayout> {
    if !(256..=1_048_576).contains(&c.maximum_pdu)
        || !(256..=65535).contains(&c.maximum_packet)
        || !(1..=64).contains(&c.maximum_operations)
    {
        return None;
    }
    let alignment = alignment();
    let state = mem::size_of::<ArenaState>().div_ceil(alignment) * alignment;
    let confirmed_end =
        state.checked_add(mem::size_of::<ConfirmedSlot>().checked_mul(c.maximum_operations)?)?;
    let operation_start = confirmed_end.div_ceil(alignment).checked_mul(alignment)?;
    let buffer_start = operation_start
        .checked_add(mem::size_of::<MmsOperationSlot>().checked_mul(c.maximum_operations)?)?;
    let width = c.maximum_pdu.checked_add(1024)?.max(c.maximum_packet);
    let bytes = buffer_start.checked_add(width.checked_mul(REGIONS)?)?;
    Some(OpenIec61850ArenaClientLayout { bytes, alignment })
}
fn phase(p: MmsPhase) -> u32 {
    match p {
        MmsPhase::Starting => 1,
        MmsPhase::Associated => 2,
        MmsPhase::Concluding => 3,
        MmsPhase::Concluded => 4,
        MmsPhase::Releasing => 5,
        MmsPhase::Closed => 6,
        MmsPhase::Aborted => 7,
        MmsPhase::Rejected => 8,
        _ => 9,
    }
}
// SAFETY: exported callers must supply an initialized, exclusive, stable arena. Extents
// and alignment are checked before reading state. Rust borrows cover state only, disjoint
// from the private buffer/slot regions referred to by runner.
unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut ArenaState> {
    if !valid_byte_range(arena.cast(), length)
        || length < mem::size_of::<ArenaState>()
        || !arena.addr().is_multiple_of(mem::align_of::<ArenaState>())
    {
        return None;
    }
    if unsafe { arena.cast::<u64>().read() } != MAGIC {
        return None;
    }
    let value = unsafe { &mut *arena.cast::<ArenaState>() };
    (value.magic == MAGIC && value.length == length).then_some(value)
}
fn output<T>(arena: *const c_void, length: usize, out: *mut T) -> bool {
    !out.is_null()
        && out.addr().is_multiple_of(mem::align_of::<T>())
        && valid_byte_range(out.cast(), mem::size_of::<T>())
        && !ranges_overlap(arena.cast(), length, out.cast(), mem::size_of::<T>())
}
/// Query layout without allocation or I/O. Invalid arguments leave output unchanged.
/// # Safety
/// `out` must be writable and aligned for one layout value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_layout(
    config: OpenIec61850ArenaClientConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(value) = layout(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    unsafe {
        out.write(value);
    }
    OPENIEC61850_STATUS_OK
}
/// Read the effective outgoing MMS PDU budget of an associated connection without I/O.
/// Local capacity and retained peer receive detail apply independently of queue availability.
/// On failure the output remains unchanged.
/// # Safety
/// Live exclusive arena and a writable aligned output outside the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_transmit_limit(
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
pub unsafe extern "C" fn openiec61850_arena_client_framed_transmit_limit(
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
    if s.runner.runner().phase() != MmsPhase::Associated {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    unsafe {
        out.write(if framed {
            s.runner.runner().framed_transmit_pdu_limit()
        } else {
            s.runner.runner().transmit_pdu_limit()
        });
    }
    0
}
/// Initialize a caller region and queue the original association, without I/O or allocation.
/// Scratch bytes may change on construction failure; no live state is published on failure.
/// # Safety
/// Supply at least queried bytes at queried alignment, initially zeroed and disjoint from
/// all other live objects. Keep the arena fixed, writable and inaccessible to application
/// mutation/copy until deinit. Never initialize over a live instance. Serialize all calls;
/// callbacks must not re-enter or retain pointers. Backend ownership is never transferred.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaClientConfig,
) -> i32 {
    let Some(required) = layout(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !valid_byte_range(arena.cast(), length)
        || length < required.bytes
        || !arena.addr().is_multiple_of(required.alignment)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: initial zeroing is a caller precondition; subsequent deinit leaves zero magic.
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let offset = mem::size_of::<ArenaState>().div_ceil(required.alignment) * required.alignment;
    // SAFETY: checked layout creates nonoverlapping aligned initialized slot and byte regions.
    let slots_ptr = unsafe { arena.byte_add(offset).cast::<ConfirmedSlot>() };
    for i in 0..config.maximum_operations {
        unsafe {
            slots_ptr.add(i).write(ConfirmedSlot::EMPTY);
        }
    }
    let slots = unsafe { slice::from_raw_parts_mut(slots_ptr, config.maximum_operations) };
    let operation_offset = (offset + mem::size_of::<ConfirmedSlot>() * config.maximum_operations)
        .div_ceil(required.alignment)
        * required.alignment;
    let operation_ptr = unsafe { arena.byte_add(operation_offset).cast::<MmsOperationSlot>() };
    for i in 0..config.maximum_operations {
        unsafe {
            operation_ptr.add(i).write(MmsOperationSlot::EMPTY);
        }
    }
    let operations = unsafe { slice::from_raw_parts_mut(operation_ptr, config.maximum_operations) };
    let buffer_start =
        operation_offset + mem::size_of::<MmsOperationSlot>() * config.maximum_operations;
    let width = (config.maximum_pdu + 1024).max(config.maximum_packet);
    let bytes =
        unsafe { slice::from_raw_parts_mut(arena.cast::<u8>().add(buffer_start), width * REGIONS) };
    let (protocol, item) = bytes.split_at_mut(width * (REGIONS - 1));
    let buffers = protocol_buffers(protocol, width);
    let Some(runner) = make_runner(config, width, buffers, slots, operations) else {
        return FAILED;
    };
    // SAFETY: runner references only private regions after state; no reference escapes C calls.
    unsafe {
        arena.cast::<ArenaState>().write(ArenaState {
            magic: MAGIC,
            length,
            allocation_owned: false,
            allocation_alignment: 0,
            managed_reports: 0,
            rcb_generation: 0,
            rcb_serial: 0,
            rcb_pool: None,
            last_now: 0,
            have_clock: false,
            terminal: 0,
            awaiting_data: false,
            deadline: config.deadline_ms,
            maximum_pdu: config.maximum_pdu,
            storage_end: required.bytes,
            names: None,
            models: None,
            directory: None,
            download: None,
            upload: None,
            settings: None,
            control: None,
            control_discovery: None,
            journal: None,
            rcb: None,
            lcb: None,
            control_numbers: None,
            item,
            runner,
        });
    }
    OPENIEC61850_STATUS_OK
}
// Private construction helpers receive only the checked, disjoint region partitions.
fn make_runner(
    config: OpenIec61850ArenaClientConfig,
    width: usize,
    buffers: MmsBuffers<'static>,
    slots: &'static mut [ConfirmedSlot],
    operations: &'static mut [MmsOperationSlot],
) -> Option<BorrowedMmsClient<'static, 'static, 'static>> {
    let oid = |arcs| ObjectIdentifierRef::from_arcs(arcs).expect("constant valid OID");
    let syntaxes = [oid(&[2, 1, 1])];
    let contexts = [
        BorrowedContextDefinition {
            identifier: 1,
            abstract_syntax: oid(&[2, 2, 1, 0, 1]),
            transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(&syntaxes),
        },
        BorrowedContextDefinition {
            identifier: 3,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(&syntaxes),
        },
    ];
    let request = BorrowedAssociateRequest {
        application_context: oid(&[1, 0, 9506, 2, 3]),
        called: None,
        calling: None,
        authentication: None,
        application_context_names: BorrowedContextNames::default(),
        implementation_information: None,
        user_information: BorrowedExternals::from_slice(&[]),
    };
    let runner = BorrowedMmsRunner::initiator::<Infallible>(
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
        SessionConnectionOptions {
            version: 2,
            session_requirements: Some(2),
            ..Default::default()
        },
        openiec61850_presentation::DecodeLimits::default(),
        None,
        None,
        BorrowedContexts::from_slice(&contexts),
        1,
        3,
        openiec61850_acse::DecodeLimits::default(),
        openiec61850_mms::DecodeLimits {
            max_pdu_size: config.maximum_pdu,
            ..Default::default()
        },
        &request,
        InitiateRequest {
            local_detail_calling: u32::try_from(config.maximum_pdu).ok(),
            proposed_max_outstanding_calling: u16::try_from(config.maximum_operations)
                .expect("checked slots"),
            proposed_max_outstanding_called: 1,
            proposed_nesting_level: Some(8),
            proposed_version: 1,
            proposed_parameter_cbb: BitString {
                unused_bits: 4,
                bytes: &[0xf0],
            },
            services_supported_calling: BitString {
                unused_bits: 3,
                bytes: &[0xee, 0x1c, 0, 0, 0, 0x02, 0, 0, 0, 0xfc, 0],
            },
        },
        config.deadline_ms,
        buffers,
        slots,
    );
    let mut runner = runner.ok()?;
    // COTP advertises a power-of-two TPDU that must fit inside the TPKT bound.
    let exponent = u8::try_from((config.maximum_packet - 4).ilog2()).ok()?;
    runner
        .begin::<Infallible>(None, None, Some(exponent))
        .ok()?;
    BorrowedMmsClient::new(runner, operations).ok()
}
fn checkpoint(s: &mut ArenaState, now: u64, cancelled: u32) -> i32 {
    if s.terminal != 0 {
        return s.terminal;
    }
    s.terminal = if cancelled != 0 {
        9
    } else if (s.have_clock && now < s.last_now) || now >= s.deadline {
        FAILED
    } else {
        0
    };
    if s.terminal != 0 {
        let error = if cancelled != 0 {
            openiec61850_mms::caller_ied::lcb::CallerLcbError::Cancelled
        } else if s.have_clock && now < s.last_now {
            openiec61850_mms::caller_ied::lcb::CallerLcbError::Clock
        } else {
            openiec61850_mms::caller_ied::lcb::CallerLcbError::Deadline
        };
        values::lcb_fail(s, error);
    }
    if s.terminal == 0 {
        s.last_now = now;
        s.have_clock = true;
    }
    s.terminal
}
/// One partial TX/RX turn and one upper event; DATA remains for explicit acceptance.
/// Original clock regression, cancellation, deadline or transport/protocol failure stops
/// the arena permanently. EOF stops it unless protocol release already completed.
/// # Safety
/// Valid initialized exclusive arena; writable aligned output disjoint from the entire
/// arena. Callback context must not alias arena or output; callbacks obey the IO contract.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "One bounded original transport turn and all exclusive service stop accounting"
)]
pub unsafe extern "C" fn openiec61850_arena_client_poll(
    arena: *mut c_void,
    length: usize,
    io: OpenIec61850ArenaClientIo,
    now_ms: u64,
    cancelled: u32,
    out: *mut OpenIec61850ArenaClientEvent,
) -> i32 {
    if io.receive.is_none()
        || io.transmit.is_none()
        || !output(arena, length, out)
        || (io.context.addr() >= arena.addr()
            && io.context.addr() < arena.addr().saturating_add(length))
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut result = OpenIec61850ArenaClientEvent {
        phase: phase(s.runner.phase()),
        ..Default::default()
    };
    if matches!(
        s.runner.phase(),
        MmsPhase::Closed | MmsPhase::Aborted | MmsPhase::Rejected
    ) && s.terminal == 0
    {
        unsafe {
            out.write(result);
        }
        return OPENIEC61850_STATUS_OK;
    }
    if checkpoint(s, now_ms, cancelled) == 0 {
        if !values::setting_engineering_current(s) {
            result.terminal = FAILED;
            unsafe {
                out.write(result);
            }
            return FAILED;
        }
        if !values::control_current(s, now_ms)
            || !values::control_discovery_current(s, now_ms)
            || !values::journal_current(s, now_ms)
            || !values::rcb_current(s, now_ms)
            || !values::lcb_current(s, now_ms)
        {
            result.terminal = FAILED;
            unsafe {
                out.write(result);
            }
            return FAILED;
        }
        if s.awaiting_data {
            result.kind = 2;
            unsafe {
                out.write(result);
            }
            return OPENIEC61850_STATUS_OK;
        }
        let clock = Clock(now_ms);
        let suppress_receive = s
            .upload
            .as_ref()
            .is_some_and(values::Upload::has_saved_reverse);
        let mut backend = Stream(io, suppress_receive);
        let mut metered = openiec61850_mms::caller_ied::lcb::CallerLcbTransport::new(&mut backend);
        match s.runner.poll_next(
            &mut metered,
            OperationContext::new(s.deadline, &clock, &NeverCancel),
        ) {
            Ok(turn) => {
                result.transmit_idle = u32::from(turn.io.transmit == TpktTransmitStatus::Idle);
                result.eof = u32::from(turn.io.receive == Some(TpktReceiveStatus::EndOfStream));
                result.kind = match turn.event {
                    None => 0,
                    Some(BorrowedMmsEvent::Associated { .. }) => 1,
                    Some(BorrowedMmsEvent::Data(_)) => 2,
                    Some(BorrowedMmsEvent::Concluded) => 3,
                    Some(BorrowedMmsEvent::Released(_)) => 4,
                    Some(
                        BorrowedMmsEvent::AssociationRejected(_) | BorrowedMmsEvent::Aborted(_),
                    ) => 5,
                    _ => 6,
                };
                s.awaiting_data = result.kind == 2;
                if result.eof != 0 && s.runner.phase() != MmsPhase::Closed {
                    s.terminal = FAILED;
                }
            }
            Err(_) => s.terminal = FAILED,
        }
        if metered.transmit_started() {
            values::lcb_transmitted(s);
        }
        if s.terminal != 0
            || matches!(
                s.runner.phase(),
                MmsPhase::Closed | MmsPhase::Aborted | MmsPhase::Rejected
            )
        {
            values::lcb_fail(
                s,
                openiec61850_mms::caller_ied::lcb::CallerLcbError::Transport,
            );
        }
    }
    result.phase = phase(s.runner.phase());
    result.terminal = s.terminal;
    unsafe {
        out.write(result);
    }
    s.terminal
}
/// Queue one Identify using the original invoke ID and absolute deadline; no I/O.
/// # Safety
/// Initialized exclusive arena, stable until deinit. Request deadline must not exceed session deadline.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_identify(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.terminal != 0 {
        return s.terminal;
    }
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if deadline_ms > s.deadline || (s.have_clock && deadline_ms <= s.last_now) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if s.runner
        .queue::<Infallible>(
            invoke_id,
            deadline_ms,
            BorrowedMmsRequest::Identify,
            openiec61850_mms::variable_access::VariableAccessLimits::default(),
        )
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}
/// Copy Identify vendor/model/revision bytes after correlation and capacity preflight.
/// Metadata supplies required sizes on capacity refusal; no request is retired then.
/// # Safety
/// Initialized exclusive arena. Both outputs are valid, aligned where needed, mutually
/// disjoint and disjoint from the entire arena. `bytes` holds at least capacity bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_identify(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    required: *mut OpenIec61850ArenaIdentity,
) -> i32 {
    if !output(arena, length, required)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(
            bytes,
            capacity,
            required.cast(),
            mem::size_of::<OpenIec61850ArenaIdentity>(),
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok((id, identity)) = openiec61850_mms::confirmed::decode_identify_response(payload) else {
        return FAILED;
    };
    if s.runner.pending_operation(id) != Some(MmsOperation::Identify) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let metadata = OpenIec61850ArenaIdentity {
        invoke_id: id,
        reserved: 0,
        vendor_bytes: identity.vendor_name.len(),
        model_bytes: identity.model_name.len(),
        revision_bytes: identity.revision.len(),
    };
    let needed = metadata.vendor_bytes + metadata.model_bytes + metadata.revision_bytes;
    unsafe {
        required.write(metadata);
    }
    if needed > capacity {
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let Ok(response) = s
        .runner
        .accept_response::<Infallible>(now_ms, MmsResponseLimits::default())
    else {
        return FAILED;
    };
    let BorrowedMmsResponseValue::Identify(identity) = response.value else {
        return FAILED;
    };
    s.awaiting_data = false;
    let mut offset = 0;
    for value in [identity.vendor_name, identity.model_name, identity.revision] {
        if !value.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(value.as_ptr(), bytes.add(offset), value.len());
            }
        }
        offset += value.len();
    }
    0
}
/// Admit Conclude (release=0) or ACSE Release (release=1); no I/O or backend shutdown.
/// # Safety
/// Initialized exclusive stable arena. Complete backend close remains application-owned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_close(
    arena: *mut c_void,
    length: usize,
    release: u32,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.terminal != 0 {
        return s.terminal;
    }
    if s.names.is_some()
        || s.models.is_some()
        || s.directory.is_some()
        || s.download.is_some()
        || s.upload.is_some()
        || s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let result = match release {
        0 => s.runner.queue_conclude::<Infallible>(),
        1 => s
            .runner
            .begin_release::<Infallible>(BorrowedReleaseRequest {
                reason: Some(ReleaseRequestReason::Normal),
                user_information: BorrowedExternals::from_slice(&[]),
            }),
        _ => return OPENIEC61850_STATUS_INVALID_ARGUMENT,
    };
    if result.is_ok() {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}
/// Admit the original correlated Error/Reject without treating it as transport failure.
/// A wrong ID, positive response or malformed packet preserves pending ownership/output.
/// # Safety
/// Initialized exclusive arena and valid aligned output disjoint from the entire region.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Retire one exact negative and route it to its exclusive original service owner before publishing."
)]
pub unsafe extern "C" fn openiec61850_arena_client_take_negative(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaNegative,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !values::lcb_current(s, now_ms) {
        return FAILED;
    }
    if !s.awaiting_data
        || !matches!(
            s.runner.runner().received_payload().and_then(|p| p.first()),
            Some(0xa2 | 0xa4)
        )
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(response) = s
        .runner
        .accept_response::<Infallible>(now_ms, MmsResponseLimits::default())
    else {
        return FAILED;
    };
    let mut value = OpenIec61850ArenaNegative {
        invoke_id: response.invoke_id,
        ..Default::default()
    };
    match response.value {
        BorrowedMmsResponseValue::Negative(BorrowedMmsNegative::Service(error)) => {
            value.kind = 1;
            value.category = u32::from(error.service_error.error_class.class);
            value.value = error.service_error.error_class.value;
        }
        BorrowedMmsResponseValue::Negative(BorrowedMmsNegative::Rejected(error)) => {
            value.kind = 2;
            value.category = u32::from(error.reason.pdu_type);
            value.value = error.reason.value;
        }
        _ => return OPENIEC61850_STATUS_INVALID_STATE,
    }
    if let Some(lcb) = &mut s.lcb
        && !lcb.negative(value.invoke_id)
    {
        s.terminal = FAILED;
        return FAILED;
    }
    if let Some(scan) = &mut s.names
        && scan.pending == Some(value.invoke_id)
    {
        scan.pending = None;
        scan.scan.cancel();
    }
    if let Some(model) = &mut s.models
        && model.pending == Some(value.invoke_id)
    {
        model.pending = None;
        model.batch.discard_results();
    }
    if let Some(rcb) = &mut s.rcb
        && !rcb.negative(value.invoke_id)
    {
        s.terminal = FAILED;
        return FAILED;
    }
    if let Some(scan) = &mut s.journal
        && scan.pending == Some(value.invoke_id)
    {
        scan.pending = None;
        scan.traversal.cancel();
    }
    if let Some(scan) = &mut s.directory
        && scan.pending == Some(value.invoke_id)
    {
        scan.pending = None;
        scan.retained.discard();
    }
    if let Some(download) = &mut s.download
        && download.pending == Some(value.invoke_id)
    {
        download.pending = None;
        if download.retained.negative().is_err() {
            s.terminal = FAILED;
            return FAILED;
        }
        download.stream_delivered = false;
    }
    if let Some(upload) = &mut s.upload
        && upload.pending == Some(value.invoke_id)
    {
        upload.pending = None;
        upload.negative();
    }
    if let Some(settings) = &mut s.settings
        && settings.lifecycle.recovery().pending == Some(value.invoke_id)
        && settings
            .lifecycle
            .negative::<Infallible>(value.invoke_id)
            .is_err()
    {
        s.terminal = FAILED;
        return FAILED;
    }
    if let Some(discovery) = &mut s.control_discovery {
        discovery.negative(value.invoke_id);
    }
    if let Some(control) = &mut s.control
        && control.lifecycle.recovery().pending == Some(value.invoke_id)
        && control
            .lifecycle
            .negative::<Infallible>(value.invoke_id)
            .is_err()
    {
        s.terminal = FAILED;
        return FAILED;
    }
    s.awaiting_data = false;
    unsafe {
        out.write(value);
    }
    0
}
/// End Rust borrows; never close/free the application backend or arena and never perform I/O.
/// All pending work becomes abandoned; do not replay its bytes on a replacement connection.
/// # Safety
/// Initialized exclusive stable arena; every callback and operation has returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.managed_reports != 0 || s.rcb_pool.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    s.upload = None;
    s.settings = None;
    s.control = None;
    s.control_discovery = None;
    s.journal = None;
    s.rcb = None;
    s.lcb = None;
    s.control_numbers = None;
    s.download = None;
    s.directory = None;
    s.models = None;
    s.names = None;
    s.magic = 0;
    unsafe {
        ptr::drop_in_place(ptr::addr_of_mut!(s.runner));
    }
    0
}

// Group metadata borrows the original owner only after all complete regions were preflighted.
pub(crate) fn group_minimum() -> usize {
    mem::size_of::<ArenaState>()
}
pub(crate) unsafe fn group_metadata(
    arena: *mut c_void,
    length: usize,
) -> Option<crate::arena_poll_group::Metadata> {
    let s = unsafe { state(arena, length) }?;
    Some(crate::arena_poll_group::Metadata {
        phase: s.runner.phase(),
        stopped: s.terminal != 0
            || matches!(
                s.runner.phase(),
                MmsPhase::Closed | MmsPhase::Aborted | MmsPhase::Rejected
            ),
    })
}
