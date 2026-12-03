//! Caller-region adapter to the original GOOSE publisher; no allocator or driver ownership.
use crate::{
    OPENIEC61850_ABI_VERSION_1, OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_OK as OK, OPENIEC61850_STATUS_OPERATION_FAILED as FAILED,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850Bytes, ranges_overlap,
    valid_byte_range,
};
use core::{ffi::c_void, mem};
use openiec61850_ethernet::goose::{
    GooseError, GoosePublisher, GoosePublisherConfig, GooseTransmission, ManualGoosePublisher,
};

mod driver;
mod frame;
mod frame_binding;
mod frame_plan;
pub(crate) mod retained;
pub use driver::*;
pub use frame::*;
pub use frame_binding::*;
pub use frame_plan::*;
pub use retained::*;

const MAGIC: u64 = 0x6185_0a00_6005_0001;
const CURVE_CAPACITY: usize = 32;

/// Build-specific opaque storage requirements; never persist or copy initialized storage.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850GooseArenaLayout {
    /// Writable region bytes.
    pub bytes: usize,
    /// Required stable region alignment.
    pub alignment: usize,
}

/// Caller-engineered timing and identity policy. All times are milliseconds.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OpenIec61850GooseArenaConfig {
    /// Must be OPENIEC61850_ABI_VERSION_1.
    pub abi_version: u32,
    /// 0=bounded exponential, 1=explicit curve, 2=manual.
    pub mode: u32,
    /// Advertised confRev.
    pub configuration_revision: u32,
    /// Nonzero lower interval bound; also validated for manual mode.
    pub minimum_interval_ms: u64,
    /// Upper interval bound; max*multiplier must fit uint32_t, including manual mode.
    pub maximum_interval_ms: u64,
    /// Nonzero scheduled TTL multiplier; manual mode supplies TTL per preparation.
    pub time_allowed_to_live_multiplier: u32,
    /// Exactly 0 or 1.
    pub simulation: u8,
    /// Exactly 0 or 1.
    pub needs_commissioning: u8,
    /// 1..32 for curve mode, otherwise zero. Unused entries must be zero.
    pub interval_count: usize,
    /// Delays after accepted transmissions. Final delay repeats; state changes restart.
    /// Decreasing/repeated entries are allowed within the configured bounds.
    pub intervals_ms: [u64; 32],
}

/// One retained preparation. Copying this record does not commit protocol state.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850GooseArenaResult {
    /// Owner-local nonzero ticket; changes after commit/discard, never reused before deinit.
    pub ticket: u64,
    /// 1=transmission offered; 0=scheduled publisher is not due.
    pub due: u32,
    /// 1=next_due_ms is meaningful; 0=manual mode.
    pub scheduled: u32,
    /// Candidate's next deadline after commit, not an injection timestamp.
    pub next_due_ms: u64,
    /// Metadata fields are zero when due=0.
    pub state_number: u32,
    /// Sequence within the state.
    pub sequence_number: u32,
    /// Configuration revision.
    pub configuration_revision: u32,
    /// Receiver validity interval.
    pub time_allowed_to_live_ms: u32,
    /// 0 or 1.
    pub simulation: u8,
    /// 0 or 1.
    pub needs_commissioning: u8,
}

#[derive(Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "caller arena stores the bounded curve inline without allocation"
)]
enum Engine {
    Exponential(GoosePublisher),
    Curve(GoosePublisher<CURVE_CAPACITY>),
    Manual(ManualGoosePublisher),
}
impl Engine {
    fn advance(&mut self, now: u64, ttl: u32) -> Result<Option<GooseTransmission>, i32> {
        match self {
            Self::Manual(engine) => engine
                .prepare(now, ttl)
                .map(openiec61850_ethernet::PreparedPublisherPoll::commit)
                .map_err(error),
            Self::Exponential(engine) if ttl == 0 => engine.poll(now).map_err(error),
            Self::Curve(engine) if ttl == 0 => engine.poll(now).map_err(error),
            _ => Err(ARGUMENT),
        }
    }
    fn state_changed(&mut self, now: u64) -> Result<(), i32> {
        match self {
            Self::Exponential(engine) => engine.state_changed(now),
            Self::Curve(engine) => engine.state_changed(now),
            Self::Manual(engine) => engine.state_changed(now),
        }
        .map_err(error)
    }
    fn deadline(&self) -> Option<u64> {
        match self {
            Self::Exponential(engine) => Some(engine.next_due_ms()),
            Self::Curve(engine) => Some(engine.next_due_ms()),
            Self::Manual(_) => None,
        }
    }
}
fn error(value: GooseError) -> i32 {
    match value {
        GooseError::InvalidConfiguration => ARGUMENT,
        GooseError::TimeRegression | GooseError::TimeOverflow => FAILED,
    }
}
#[repr(C)]
struct Arena {
    magic: u64,
    bytes: usize,
    next_ticket: u64,
    engine: Engine,
    pending: Option<Engine>,
    result: OpenIec61850GooseArenaResult,
}
fn extent(arena: *const c_void, length: usize) -> bool {
    arena.addr().is_multiple_of(mem::align_of::<Arena>())
        && valid_byte_range(arena.cast(), length)
        && length >= mem::size_of::<Arena>()
}
unsafe fn view<'a>(arena: *mut c_void, length: usize) -> Result<&'a mut Arena, i32> {
    if !extent(arena, length) {
        return Err(ARGUMENT);
    }
    // SAFETY: operations require initialized, stable caller storage. Deinit leaves the
    // first u64 initialized to zero; inspect it before borrowing the complete state.
    if !matches!(
        unsafe { arena.cast::<u64>().read() },
        MAGIC | retained::MAGIC
    ) {
        return Err(STATE);
    }
    let state = unsafe { &mut *arena.cast::<Arena>() };
    let layout = retained::layout(state.magic == retained::MAGIC);
    if state.bytes != length
        || length < layout.bytes
        || !arena.addr().is_multiple_of(layout.alignment)
    {
        return Err(ARGUMENT);
    }
    Ok(state)
}
fn engine(config: &OpenIec61850GooseArenaConfig, now: u64) -> Result<Engine, i32> {
    if config.abi_version != OPENIEC61850_ABI_VERSION_1
        || config.simulation > 1
        || config.needs_commissioning > 1
        || config.interval_count > CURVE_CAPACITY
        || config.intervals_ms[config.interval_count..]
            .iter()
            .any(|&n| n != 0)
    {
        return Err(ARGUMENT);
    }
    let policy = GoosePublisherConfig {
        configuration_revision: config.configuration_revision,
        minimum_interval_ms: config.minimum_interval_ms,
        maximum_interval_ms: config.maximum_interval_ms,
        time_allowed_to_live_multiplier: config.time_allowed_to_live_multiplier,
        simulation: config.simulation == 1,
        needs_commissioning: config.needs_commissioning == 1,
    };
    match (config.mode, config.interval_count) {
        (0, 0) => GoosePublisher::new(policy, now)
            .map(Engine::Exponential)
            .map_err(error),
        (2, 0) => ManualGoosePublisher::new(policy, now)
            .map(Engine::Manual)
            .map_err(error),
        (1, count) if count != 0 => {
            let mut curve = config.intervals_ms;
            curve[count..].fill(config.intervals_ms[count - 1]);
            GoosePublisher::with_curve(policy, now, curve)
                .map(Engine::Curve)
                .map_err(error)
        }
        _ => Err(ARGUMENT),
    }
}

/// Query fixed opaque storage, without allocation, callbacks or clock reads.
/// # Safety
/// Live aligned writable output; argument rejection preserves it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_layout(
    out: *mut OpenIec61850GooseArenaLayout,
) -> i32 {
    if !out.is_aligned()
        || !valid_byte_range(out.cast(), mem::size_of::<OpenIec61850GooseArenaLayout>())
    {
        return ARGUMENT;
    }
    unsafe {
        out.write(OpenIec61850GooseArenaLayout {
            bytes: mem::size_of::<Arena>(),
            alignment: mem::align_of::<Arena>(),
        });
    }
    OK
}

/// Initialize fixed caller storage. Failure leaves all storage bytes unchanged.
/// No allocator, callbacks, time source or network I/O is used.
/// # Safety
/// Live writable stable aligned region, uninitialized or deinitialized, never active.
/// Keep the same address/length through deinit; do not copy, persist, concurrently access
/// or reenter an initialized arena. This is a build-specific Rust layout behind a C ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850GooseArenaConfig,
    now_ms: u64,
) -> i32 {
    unsafe { init(arena, length, &config, now_ms, false) }
}

unsafe fn init(
    arena: *mut c_void,
    length: usize,
    config: &OpenIec61850GooseArenaConfig,
    now_ms: u64,
    retain: bool,
) -> i32 {
    let layout = retained::layout(retain);
    if arena.is_null()
        || !arena.addr().is_multiple_of(layout.alignment)
        || !valid_byte_range(arena.cast(), length)
    {
        return ARGUMENT;
    }
    if length < layout.bytes {
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let engine = match engine(config, now_ms) {
        Ok(engine) => engine,
        Err(status) => return status,
    };
    unsafe {
        arena.cast::<Arena>().write(Arena {
            magic: if retain { retained::MAGIC } else { MAGIC },
            bytes: length,
            next_ticket: 1,
            engine,
            pending: None,
            result: OpenIec61850GooseArenaResult::default(),
        });
    }
    if retain {
        unsafe { retained::initialize(arena, config.configuration_revision) };
    }
    OK
}

/// Prepare one metadata transaction. Scheduled modes require manual_ttl_ms=0; manual
/// mode requires a nonzero TTL. Pending preparation is returned unchanged, ignoring new
/// time/TTL. Commit/discard even a not-due result to retain/discard its observed clock.
/// Failed calls preserve the output and publisher. Tickets belong to this arena only.
/// Encode/send separately and keep bytes/data/timestamp consistent across retries.
/// # Safety
/// Initialized exclusive arena, same stable extent as init. Output is aligned, writable
/// and disjoint from the complete arena. No concurrent calls, copies or reentrancy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_prepare(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    manual_ttl_ms: u32,
    out: *mut OpenIec61850GooseArenaResult,
) -> i32 {
    unsafe { prepare(arena, length, now_ms, manual_ttl_ms, None, out) }
}

/// Prepare metadata against the last accepted DataSet payload, comparing complete bytes.
/// Set has_accepted to zero for the first publication and supply an empty accepted span.
/// A changed payload resets state and sequence on the candidate only. Discard leaves the
/// accepted scheduler unchanged. Replace the caller's accepted payload only after sent=1.
/// Keep one sampled payload and its UTC through encoding and driver retries. When a ticket
/// is pending, this returns it unchanged. Frame encoding validates the MMS Data separately.
/// # Safety
/// Same storage contract as prepare. Both spans must be readable and stable during the call.
/// They may overlap each other. Both must be disjoint from the full arena and result.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_prepare_payload(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    manual_ttl_ms: u32,
    current: OpenIec61850Bytes,
    accepted: OpenIec61850Bytes,
    has_accepted: u8,
    out: *mut OpenIec61850GooseArenaResult,
) -> i32 {
    if has_accepted > 1 || (has_accepted == 0 && accepted.length != 0) {
        return ARGUMENT;
    }
    let result_bytes = mem::size_of::<OpenIec61850GooseArenaResult>();
    for span in [current, accepted] {
        if !valid_byte_range(span.data, span.length)
            || ranges_overlap(span.data, span.length, arena.cast(), length)
            || ranges_overlap(span.data, span.length, out.cast(), result_bytes)
        {
            return ARGUMENT;
        }
        if span.length > openiec61850_ethernet::apdu::ApduLimits::default().max_data_octets {
            return RESOURCE;
        }
    }
    let payloads = (has_accepted == 1).then_some([current, accepted]);
    unsafe { prepare(arena, length, now_ms, manual_ttl_ms, payloads, out) }
}

unsafe fn prepare(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    manual_ttl_ms: u32,
    payloads: Option<[OpenIec61850Bytes; 2]>,
    out: *mut OpenIec61850GooseArenaResult,
) -> i32 {
    if !result_valid(arena, length, out) {
        return ARGUMENT;
    }
    let state = match unsafe { view(arena, length) } {
        Ok(state) => state,
        Err(status) => return status,
    };
    if state.magic == retained::MAGIC {
        return STATE;
    }
    if state.pending.is_none() {
        // SAFETY: prepare_payload checked both spans before borrowing the state.
        let changed = payloads.is_some_and(|[current, accepted]| unsafe {
            frame::bytes(current) != frame::bytes(accepted)
        });
        if let Err(status) = state.stage(now_ms, manual_ttl_ms, changed) {
            return status;
        }
    }
    unsafe { out.write(state.result) };
    OK
}

fn result_valid(arena: *mut c_void, length: usize, out: *mut OpenIec61850GooseArenaResult) -> bool {
    let bytes = mem::size_of::<OpenIec61850GooseArenaResult>();
    out.is_aligned()
        && valid_byte_range(out.cast(), bytes)
        && !ranges_overlap(arena.cast(), length, out.cast(), bytes)
}

impl Arena {
    fn stage(&mut self, now_ms: u64, manual_ttl_ms: u32, changed: bool) -> Result<(), i32> {
        let next_ticket = self.next_ticket.checked_add(1).ok_or(RESOURCE)?;
        let mut candidate = self.engine.clone();
        if changed {
            candidate.state_changed(now_ms)?;
        }
        let transmission = candidate.advance(now_ms, manual_ttl_ms)?;
        let deadline = candidate.deadline();
        let mut result = OpenIec61850GooseArenaResult {
            ticket: self.next_ticket,
            scheduled: u32::from(deadline.is_some()),
            next_due_ms: deadline.unwrap_or(0),
            ..OpenIec61850GooseArenaResult::default()
        };
        if let Some(value) = transmission {
            result.due = 1;
            result.state_number = value.state_number;
            result.sequence_number = value.sequence_number;
            result.configuration_revision = value.configuration_revision;
            result.time_allowed_to_live_ms = value.time_allowed_to_live_ms;
            result.simulation = u8::from(value.simulation);
            result.needs_commissioning = u8::from(value.needs_commissioning);
        }
        self.next_ticket = next_ticket;
        self.pending = Some(candidate);
        self.result = result;
        Ok(())
    }
}

/// sent=1 commits the matching preparation; sent=0 discards it. On WouldBlock retain
/// the pending preparation and call neither action. Wrong/stale tickets change nothing.
/// A not-due transaction may be committed with sent=1 without network I/O.
/// # Safety
/// Initialized exclusive arena under the init storage/serialization contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_commit(
    arena: *mut c_void,
    length: usize,
    ticket: u64,
    sent: u8,
) -> i32 {
    if sent > 1 {
        return ARGUMENT;
    }
    let state = match unsafe { view(arena, length) } {
        Ok(state) => state,
        Err(status) => return status,
    };
    if state.pending.is_none() || state.result.ticket != ticket {
        return STATE;
    }
    unsafe { state.finish(arena, sent == 1) };
    OK
}

impl Arena {
    // The original arena pointer covers the separately stored retained payloads.
    unsafe fn finish(&mut self, arena: *mut c_void, accepted: bool) {
        if let Some(candidate) = self.pending.take()
            && accepted
        {
            self.engine = candidate;
            if self.magic == retained::MAGIC && self.result.due == 1 {
                unsafe { retained::payloads(arena).accept() };
            }
        }
    }
}

/// Announce changed application data. Pending preparation refuses with INVALID_STATE;
/// caller must finish/discard it first. Regressing time changes nothing.
/// # Safety
/// Initialized exclusive arena under the init storage/serialization contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_state_changed(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
) -> i32 {
    let state = match unsafe { view(arena, length) } {
        Ok(state) => state,
        Err(status) => return status,
    };
    if state.pending.is_some() || state.magic == retained::MAGIC {
        return STATE;
    }
    state.engine.state_changed(now_ms).err().unwrap_or(OK)
}

/// Discard pending state and release the caller region. No resources/contexts are owned.
/// Subsequent operations return INVALID_STATE; storage may be reinitialized.
/// # Safety
/// Initialized exclusive arena under the init storage/serialization contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_deinit(arena: *mut c_void, length: usize) -> i32 {
    let state = match unsafe { view(arena, length) } {
        Ok(state) => state,
        Err(status) => return status,
    };
    state.pending = None;
    state.magic = 0;
    OK
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ticket_exhaustion_refuses_without_advancing_the_engine() {
        let engine =
            Engine::Exponential(GoosePublisher::new(GoosePublisherConfig::default(), 0).unwrap());
        let mut arena = Arena {
            magic: MAGIC,
            bytes: mem::size_of::<Arena>(),
            next_ticket: u64::MAX,
            engine,
            pending: None,
            result: OpenIec61850GooseArenaResult::default(),
        };
        let sentinel = OpenIec61850GooseArenaResult {
            ticket: 99,
            ..Default::default()
        };
        let mut out = sentinel;
        assert_eq!(
            unsafe {
                openiec61850_goose_arena_prepare(
                    (&raw mut arena).cast(),
                    mem::size_of::<Arena>(),
                    0,
                    0,
                    &raw mut out,
                )
            },
            RESOURCE
        );
        assert_eq!(out, sentinel);
        assert!(arena.pending.is_none());
        let publication = arena.engine.advance(0, 0).unwrap().unwrap();
        assert_eq!(publication.sequence_number, 0);
    }
}
