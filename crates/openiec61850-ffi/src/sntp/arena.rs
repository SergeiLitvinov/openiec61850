//! Caller-region adapter to the original SourcePool. No allocator or owned driver contexts.
use super::{
    Client, ClientLimits, DriverClock, NtpVersion, OpenIec61850SntpDriver,
    OpenIec61850SntpPoolConfig, OpenIec61850SntpPoolResult, OpenIec61850SntpPoolSource, error,
    pool::{pool_outcome, pool_state, source_query_valid},
    ranges_overlap, valid, valid_byte_range,
};
use crate::{
    OPENIEC61850_ABI_VERSION_1, OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_OK, OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use core::{alloc::Layout, error::Error, ffi::c_void, fmt, mem, ptr, slice};
use openiec61850_platform::{DatagramPort, DatagramReceive, DatagramTransmit, OperationContext};
use openiec61850_sntp::{Observation, SelectionPolicy, SourcePool};

const MAGIC: u64 = 0x6185_0a00_5a7f_0001;
/// Build-specific caller-region requirements, not a persistent/cross-version binary layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850SntpArenaLayout {
    /// Complete writable region bytes for exactly source_count slots.
    pub bytes: usize,
    /// Required stable base alignment.
    pub alignment: usize,
}
#[derive(Debug)]
enum DriverError {
    Send,
    Receive,
}
impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SNTP arena driver failure")
    }
}
impl Error for DriverError {}
struct Port(OpenIec61850SntpDriver);
impl DatagramPort for Port {
    type Error = DriverError;
    fn transmit(&mut self, bytes: &[u8]) -> Result<DatagramTransmit, Self::Error> {
        let callback = self.0.transmit.ok_or(DriverError::Send)?;
        // SAFETY: init validates callback; borrowed context/buffer contract spans this call.
        match unsafe { callback(self.0.context, bytes.as_ptr(), bytes.len()) } {
            -1 => Ok(DatagramTransmit::WouldBlock),
            n if usize::try_from(n).is_ok_and(|n| n == bytes.len()) => Ok(DatagramTransmit::Sent),
            _ => Err(DriverError::Send),
        }
    }
    fn receive(&mut self, bytes: &mut [u8]) -> Result<DatagramReceive, Self::Error> {
        let callback = self.0.receive.ok_or(DriverError::Receive)?;
        // SAFETY: prompt callback may write only the supplied extent and retain no pointer.
        match unsafe { callback(self.0.context, bytes.as_mut_ptr(), bytes.len()) } {
            -1 => Ok(DatagramReceive::WouldBlock),
            -2 => Ok(DatagramReceive::Data {
                length: 0,
                truncated: true,
            }),
            n if n >= 0 => Ok(DatagramReceive::Data {
                length: usize::try_from(n).map_err(|_| DriverError::Receive)?,
                truncated: false,
            }),
            _ => Err(DriverError::Receive),
        }
    }
}
type Engine = SourcePool<Port, &'static mut [Client<Port>], &'static mut [Option<Observation>]>;
#[repr(C)]
struct State {
    magic: u64,
    region_bytes: usize,
    count: usize,
    clock: DriverClock,
    engine: Engine,
}
struct Storage {
    layout: Layout,
    clients: usize,
    observations: usize,
}
fn storage(count: usize) -> Option<Storage> {
    if count == 0 {
        return None;
    }
    let (layout, clients) = Layout::new::<State>()
        .extend(Layout::array::<Client<Port>>(count).ok()?)
        .ok()?;
    let (layout, observations) = layout
        .extend(Layout::array::<Option<Observation>>(count).ok()?)
        .ok()?;
    Some(Storage {
        layout: layout.pad_to_align(),
        clients,
        observations,
    })
}
fn policy(config: OpenIec61850SntpPoolConfig, count: usize) -> Option<SelectionPolicy> {
    let policy = SelectionPolicy {
        min_agree: config.min_agree,
        max_age_ms: config.max_age_ms,
        max_distance_q32: config.max_distance_q32,
        oscillator_ppm: config.oscillator_ppm,
    };
    (config.abi_version == OPENIEC61850_ABI_VERSION_1
        && config.timeout_ms != 0
        && policy.is_valid(count))
    .then_some(policy)
}
/// Query storage for a nonzero runtime source count without allocation or callbacks.
/// # Safety
/// Output must be a live aligned writable layout, disjoint from all concurrently used storage.
/// Invalid count/overflow leaves output unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sntp_arena_layout(
    count: usize,
    out: *mut OpenIec61850SntpArenaLayout,
) -> i32 {
    if !valid(out) || count == 0 {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(storage) = storage(count) else {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    };
    // SAFETY: validated writable output; no borrowed input or callbacks.
    unsafe {
        out.write(OpenIec61850SntpArenaLayout {
            bytes: storage.layout.size(),
            alignment: storage.layout.align(),
        });
    }
    OPENIEC61850_STATUS_OK
}
/// Initialize one caller-region multi-source pool, borrowing all drivers. No callbacks,
/// allocator or context ownership transfer. Driver destroy callbacks are optional and ignored,
/// including deinit. Slot zero supplies the whole pool's clocks/cancellation. Versions may differ.
/// # Safety
/// Region must be live writable stable aligned storage of at least queried bytes, uninitialized
/// or fully deinitialized, never an active arena. Source records are borrowed only for this
/// call; their distinct contexts/callbacks stay valid through deinit and obey existing driver
/// contracts. Region, records and contexts must be disjoint, serialized and non-reentrant.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sntp_arena_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850SntpPoolConfig,
    sources: *const OpenIec61850SntpPoolSource,
    count: usize,
) -> i32 {
    let Some(policy) = policy(config, count) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(storage) = storage(count) else {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    };
    let Some(source_bytes) = count.checked_mul(mem::size_of::<OpenIec61850SntpPoolSource>()) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !valid(sources)
        || !valid_byte_range(sources.cast(), source_bytes)
        || arena.is_null()
        || !arena.addr().is_multiple_of(storage.layout.align())
        || !valid_byte_range(arena.cast(), length)
        || ranges_overlap(arena.cast(), length, sources.cast(), source_bytes)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if length < storage.layout.size() {
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: checked readable nonempty source extent; no mutable overlapping region borrow.
    let sources = unsafe { slice::from_raw_parts(sources, count) };
    for (i, s) in sources.iter().enumerate() {
        let context = s.driver.context;
        if !source_query_valid(s, i == 0)
            || (!context.is_null()
                && (sources[..i].iter().any(|s| s.driver.context == context)
                    || ranges_overlap(context.cast(), 1, arena.cast(), length)
                    || ranges_overlap(context.cast(), 1, sources.as_ptr().cast(), source_bytes)))
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
    }
    // SAFETY: Layout::extend computed disjoint aligned client and observation array extents.
    let clients = unsafe { arena.byte_add(storage.clients).cast::<Client<Port>>() };
    let observations = unsafe {
        arena
            .byte_add(storage.observations)
            .cast::<Option<Observation>>()
    };
    for (i, source) in sources.iter().enumerate() {
        let c = source.config;
        let limits = ClientLimits {
            min_interval_ms: c.min_interval_ms,
            max_rejected_packets: c.max_rejected_packets,
            max_delay_ms: c.max_delay_ms,
            max_offset_seconds: c.max_offset_seconds,
        };
        let version = if source.version == 3 {
            NtpVersion::V3
        } else {
            NtpVersion::V4
        };
        let Ok(client) = Client::new_with_version(Port(source.driver), limits, version) else {
            // Port has no destructor/ownership; even an internal admission refusal cannot
            // release contexts or allocate. Identical limits were validated above.
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        // SAFETY: each slot is aligned, disjoint and initialized exactly once before borrowing.
        unsafe {
            clients.add(i).write(client);
            observations.add(i).write(None);
        }
    }
    // SAFETY: initialized disjoint arrays stay borrowed inside the stable caller region until
    // deinit. API calls validate entire-region output disjointness before borrowing State.
    let engine = unsafe {
        SourcePool::with_storage(
            slice::from_raw_parts_mut(clients, count),
            slice::from_raw_parts_mut(observations, count),
            policy,
            config.timeout_ms,
        )
    };
    let Ok(engine) = engine else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let state = State {
        magic: MAGIC,
        region_bytes: length,
        count,
        clock: DriverClock(sources[0].driver),
        engine,
    };
    // SAFETY: header extent is aligned and disjoint from both borrowed arrays.
    unsafe {
        arena.cast::<State>().write(state);
    }
    OPENIEC61850_STATUS_OK
}
unsafe fn state(arena: *mut c_void, length: usize) -> Option<*mut State> {
    let pointer = arena.cast::<State>();
    if length < mem::size_of::<State>()
        || !valid(pointer)
        || !valid_byte_range(arena.cast(), length)
    {
        return None;
    }
    // SAFETY: caller provides an initialized or deinitialized live region; read only the
    // initialized magic before ever constructing a reference to a potentially dead State.
    if unsafe { ptr::addr_of!((*pointer).magic).read() } != MAGIC {
        return None;
    }
    // SAFETY: matching magic belongs to the caller's current exclusive live State.
    let bytes = unsafe { ptr::addr_of!((*pointer).region_bytes).read() };
    (bytes == length).then_some(pointer)
}
unsafe fn arguments(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850SntpPoolResult,
) -> Result<*mut State, i32> {
    if !valid(out)
        || ranges_overlap(
            arena.cast(),
            length,
            out.cast(),
            mem::size_of::<OpenIec61850SntpPoolResult>(),
        )
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    // SAFETY: all operations share the live/deinitialized region lifetime contract.
    unsafe { state(arena, length) }.ok_or(OPENIEC61850_STATUS_INVALID_STATE)
}
/// Start one explicit round, preserving each peer's cooldown/denial/origin history.
/// # Safety
/// Live exclusive stable arena with its original length and full writable output disjoint
/// from the whole region and every driver context. No concurrent call/callback reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sntp_arena_start(
    arena: *mut c_void,
    length: usize,
    deadline_ms: u64,
    out: *mut OpenIec61850SntpPoolResult,
) -> i32 {
    // SAFETY: same validated lifetime and complete-output contract as arguments.
    let pointer = match unsafe { arguments(arena, length, out) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    // SAFETY: validated exclusive header; its referenced arrays are disjoint from output.
    let s = unsafe { &mut *pointer };
    let operation = s
        .engine
        .start(OperationContext::new(deadline_ms, &s.clock, &s.clock));
    let mut result = pool_state(&s.engine);
    let status = operation.map_or_else(
        |e| error(&mut result.query, &e),
        |()| OPENIEC61850_STATUS_OK,
    );
    // SAFETY: full writable output passed whole-region disjointness checks.
    unsafe {
        out.write(result);
    }
    status
}
/// One original pool action, at most one send/receive. Success and every failure path
/// perform no library allocation; callbacks control their own allocation/blocking policy.
/// # Safety
/// Same arena, original-length, driver and whole-region output contract as arena_start.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sntp_arena_poll(
    arena: *mut c_void,
    length: usize,
    deadline_ms: u64,
    out: *mut OpenIec61850SntpPoolResult,
) -> i32 {
    // SAFETY: shared argument/lifetime contract.
    let pointer = match unsafe { arguments(arena, length, out) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    // SAFETY: complete exclusive validated header and separately borrowed arrays.
    let s = unsafe { &mut *pointer };
    let operation = s.engine.poll(
        &s.clock,
        OperationContext::new(deadline_ms, &s.clock, &s.clock),
    );
    let (status, result) = pool_outcome(&s.engine, operation);
    // SAFETY: validated writable output is outside the complete region.
    unsafe {
        out.write(result);
    }
    status
}
/// Stop/invalidate the round without callbacks, retaining original remote admission history.
/// # Safety
/// Same stable exclusive arena and full-output disjointness contract as arena_start.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sntp_arena_stop(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850SntpPoolResult,
) -> i32 {
    // SAFETY: shared argument/lifetime contract.
    let pointer = match unsafe { arguments(arena, length, out) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    // SAFETY: validated exclusive header, arrays and complete output.
    let s = unsafe { &mut *pointer };
    s.engine.stop();
    unsafe {
        out.write(pool_state(&s.engine));
    }
    OPENIEC61850_STATUS_OK
}
/// Stop and release the region's Rust borrows without allocator, callbacks or context release.
/// Region may then be reinitialized/freed by its owner. Reinitialization must not circumvent
/// a server's RATE/DENY policy. A second deinit on the same retained region returns invalid state.
/// # Safety
/// Live initialized or previously deinitialized stable region with original length; never
/// a freed/reused/relocated buffer. No outstanding operation, callback or derived borrow.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sntp_arena_deinit(arena: *mut c_void, length: usize) -> i32 {
    // SAFETY: documented stable live/deinitialized region.
    let Some(pointer) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    // SAFETY: move the header out, ending its old initialized lifetime before reuse.
    let count = {
        let mut s = unsafe { pointer.read() };
        s.engine.stop();
        // SAFETY: magic remains initialized even after the rest of State is moved/dropped.
        unsafe {
            ptr::addr_of_mut!((*pointer).magic).write(0);
        }
        s.count
    };
    let Some(layout) = storage(count) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    // SAFETY: header borrows ended; original arena pointer addresses both initialized arrays.
    // Port owns no contexts, so dropping clients cannot invoke any application callback.
    unsafe {
        ptr::drop_in_place(ptr::slice_from_raw_parts_mut(
            arena.byte_add(layout.clients).cast::<Client<Port>>(),
            count,
        ));
        ptr::drop_in_place(ptr::slice_from_raw_parts_mut(
            arena
                .byte_add(layout.observations)
                .cast::<Option<Observation>>(),
            count,
        ));
    }
    OPENIEC61850_STATUS_OK
}
