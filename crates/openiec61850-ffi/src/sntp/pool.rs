//! Shared SNTP C records/result mapping and the optional hosted collection owner.
use super::{
    Client, ClientLimits, OPENIEC61850_ABI_VERSION_1, OPENIEC61850_STATUS_OK,
    OpenIec61850SntpConfig, OpenIec61850SntpDriver, OpenIec61850SntpResult, PollEvent,
    client_state, error, event,
};
#[cfg(feature = "hosted")]
use super::{
    DriverClock, DriverPort, NtpVersion, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, OperationContext, mem, ranges_overlap, valid,
    valid_byte_range,
};
#[cfg(feature = "hosted")]
use openiec61850_sntp::SelectionPolicy;
use openiec61850_sntp::{Observation, PoolEvent, SelectionError, SourcePool};

/// One independently connected source; each version is explicitly 3 or 4.
/// All records/contexts remain disjoint. Non-NULL context pointers must be distinct.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SntpPoolSource {
    /// Existing per-peer query/admission limits.
    pub config: OpenIec61850SntpConfig,
    /// Fixed-peer driver; slot zero supplies clocks/cancellation for the whole pool.
    /// Other slots may omit all clock/cancellation callbacks.
    pub driver: OpenIec61850SntpDriver,
    /// Immutable basic unicast version, 3 or 4.
    pub version: u32,
    /// Must be zero.
    pub reserved: u32,
}
/// Explicit multi-source collection/selection policy. No trust or clock accuracy is inferred.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SntpPoolConfig {
    /// OPENIEC61850_ABI_VERSION_1.
    pub abi_version: u32,
    /// Local oscillator uncertainty growth, 0..1000000 ppm.
    pub oscillator_ppm: u32,
    /// Required overlap quorum, 1..source_count; never reduced on failures.
    pub min_agree: usize,
    /// Maximum measurement age in monotonic milliseconds, nonzero.
    pub max_age_ms: u64,
    /// Maximum radius, unsigned 32.32 seconds, nonzero.
    pub max_distance_q32: u64,
    /// Per-peer timeout capped by the round deadline, nonzero milliseconds.
    pub timeout_ms: u64,
}
/// Fully copied pool outcome; argument rejection changes neither handle nor output.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850SntpPoolResult {
    /// Native per-peer event/error; selected measurement also uses event=6.
    /// Peer failures have outer status OK and their original diagnostic here.
    pub query: OpenIec61850SntpResult,
    /// Stable source index, or SIZE_MAX when no source applies.
    pub source: usize,
    /// Overlap support count, meaningful only for successful Complete selection.
    pub agreeing: usize,
    /// Selected measurement's monotonic receipt time; zero otherwise.
    pub received_ms: u64,
    /// Selected age-adjusted radius in unsigned 32.32 seconds; zero otherwise.
    pub distance_q32: u64,
    /// Admitted peer deadline, meaningful only for action=1.
    pub peer_deadline_ms: u64,
    /// 0=none,1=peer admitted,2=query,3=peer failed,4=round complete.
    pub action: u32,
    /// Completion refusal: 0=none,1=policy,2=insufficient,3=disagreement,4=ambiguous,5=clock.
    pub selection_error: u32,
    /// Whether a round remains active, 0 or 1.
    pub running: u8,
    /// Always zero.
    pub reserved: [u8; 7],
}
#[cfg(feature = "hosted")]
type Engine = SourcePool<DriverPort, Vec<Client<DriverPort>>, Vec<Option<Observation>>>;
/// Hosted owned multi-source handle. Storage allocated at creation; success-path polling
/// does not allocate. Not a freestanding C arena API. No thread-safe/concurrent/reentrant use.
#[cfg(feature = "hosted")]
pub struct OpenIec61850SntpPool {
    engine: Engine,
    drivers: Vec<OpenIec61850SntpDriver>,
    clock: DriverClock,
}
#[cfg(feature = "hosted")]
impl Drop for OpenIec61850SntpPool {
    fn drop(&mut self) {
        self.engine.stop();
        for driver in &self.drivers {
            // SAFETY: successful create adopted each distinct live context exactly once.
            if let Some(drop) = driver.destroy {
                unsafe {
                    drop(driver.context);
                }
            }
        }
    }
}
pub(super) fn source_query_valid(s: &OpenIec61850SntpPoolSource, supplies_clock: bool) -> bool {
    let c = s.config;
    c.abi_version == OPENIEC61850_ABI_VERSION_1
        && c.reserved == 0
        && s.reserved == 0
        && matches!(s.version, 3 | 4)
        && ClientLimits {
            min_interval_ms: c.min_interval_ms,
            max_rejected_packets: c.max_rejected_packets,
            max_delay_ms: c.max_delay_ms,
            max_offset_seconds: c.max_offset_seconds,
        }
        .is_valid()
        && s.driver.receive.is_some()
        && s.driver.transmit.is_some()
        && (!supplies_clock
            || (s.driver.monotonic_ms.is_some() && s.driver.ntp_timestamp.is_some()))
}
/// Create without I/O/callbacks. On success owns every driver until destroy; on failure owns none.
/// Slot zero's clock/cancellation callbacks serve every peer in one stable clock domain.
/// Sources must be independently connected; duplicate non-NULL contexts are rejected.
/// # Safety
/// Source_count live aligned readable records and writable output must be disjoint. All contexts
/// and callbacks must obey existing driver contracts, stay disjoint from API storage and remain
/// valid until destroy. External synchronization and no callback reentry/unwinding are required.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_pool_create(
    config: OpenIec61850SntpPoolConfig,
    sources: *const OpenIec61850SntpPoolSource,
    source_count: usize,
    out: *mut *mut OpenIec61850SntpPool,
) -> i32 {
    let policy = SelectionPolicy {
        min_agree: config.min_agree,
        max_age_ms: config.max_age_ms,
        max_distance_q32: config.max_distance_q32,
        oscillator_ppm: config.oscillator_ppm,
    };
    let Some(bytes) = source_count.checked_mul(mem::size_of::<OpenIec61850SntpPoolSource>()) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !valid(out)
        || config.abi_version != OPENIEC61850_ABI_VERSION_1
        || !policy.is_valid(source_count)
        || config.timeout_ms == 0
        || !valid(sources)
        || !valid_byte_range(sources.cast(), bytes)
        || ranges_overlap(sources.cast(), bytes, out.cast(), mem::size_of_val(&out))
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: checked nonempty extent; caller provides initialized readable disjoint records.
    let sources = unsafe { core::slice::from_raw_parts(sources, source_count) };
    for (i, source) in sources.iter().enumerate() {
        let context = source.driver.context;
        if !source_query_valid(source, i == 0)
            || source.driver.destroy.is_none()
            || (!context.is_null() && sources[..i].iter().any(|s| s.driver.context == context))
            || (!context.is_null()
                && (ranges_overlap(context.cast(), 1, sources.as_ptr().cast(), bytes)
                    || ranges_overlap(context.cast(), 1, out.cast(), mem::size_of_val(&out))))
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
    }
    let mut clients = Vec::new();
    let mut observations = Vec::new();
    let mut drivers = Vec::new();
    if clients.try_reserve_exact(source_count).is_err()
        || observations.try_reserve_exact(source_count).is_err()
        || drivers.try_reserve_exact(source_count).is_err()
    {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    for source in sources {
        let c = source.config;
        // The handle, not the individual copied port, owns context destruction. Failure
        // anywhere before publishing the handle therefore invokes no destroy callbacks.
        let mut port_driver = source.driver;
        port_driver.destroy = None;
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
        let Ok(client) = Client::new_with_version(DriverPort(port_driver), limits, version) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        clients.push(client);
        observations.push(None);
        drivers.push(source.driver);
    }
    let clock = DriverClock(drivers[0]);
    let Ok(engine) = SourcePool::with_storage(clients, observations, policy, config.timeout_ms)
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    // SAFETY: only here does ownership transfer and output publication occur.
    unsafe {
        out.write(Box::into_raw(Box::new(OpenIec61850SntpPool {
            engine,
            drivers,
            clock,
        })));
    }
    OPENIEC61850_STATUS_OK
}
#[cfg(feature = "hosted")]
fn arguments(handle: *mut OpenIec61850SntpPool, out: *mut OpenIec61850SntpPoolResult) -> bool {
    valid(handle)
        && valid(out)
        && !ranges_overlap(
            handle.cast(),
            mem::size_of::<OpenIec61850SntpPool>(),
            out.cast(),
            mem::size_of::<OpenIec61850SntpPoolResult>(),
        )
}
#[cfg(feature = "hosted")]
fn result(handle: &OpenIec61850SntpPool) -> OpenIec61850SntpPoolResult {
    pool_state(&handle.engine)
}
pub(super) fn pool_state<P, S, O>(engine: &SourcePool<P, S, O>) -> OpenIec61850SntpPoolResult
where
    P: openiec61850_platform::DatagramPort,
    S: AsRef<[Client<P>]> + AsMut<[Client<P>]>,
    O: AsRef<[Option<Observation>]> + AsMut<[Option<Observation>]>,
{
    OpenIec61850SntpPoolResult {
        source: usize::MAX,
        running: u8::from(engine.is_running()),
        ..OpenIec61850SntpPoolResult::default()
    }
}
/// Start one fresh round with a fixed absolute deadline in slot zero's monotonic clock.
/// # Safety
/// Unique live handle and full writable output must be aligned/disjoint, with no concurrent
/// call or callback access to either. All driver lifetime and no-reentry contracts apply.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_pool_start(
    handle: *mut OpenIec61850SntpPool,
    deadline_ms: u64,
    out: *mut OpenIec61850SntpPoolResult,
) -> i32 {
    if !arguments(handle, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: validated range and exclusive ownership contract.
    let h = unsafe { &mut *handle };
    let operation = h
        .engine
        .start(OperationContext::new(deadline_ms, &h.clock, &h.clock));
    let mut r = result(h);
    let status = operation.map_or_else(|e| error(&mut r.query, &e), |()| OPENIEC61850_STATUS_OK);
    // SAFETY: validated disjoint writable output.
    unsafe {
        out.write(r);
    }
    status
}
/// Perform one collection action or at most one send/receive; never adjust the host clock.
/// # Safety
/// Same full output, driver lifetime, exclusivity and no-reentry contract as pool_start.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_pool_poll(
    handle: *mut OpenIec61850SntpPool,
    deadline_ms: u64,
    out: *mut OpenIec61850SntpPoolResult,
) -> i32 {
    if !arguments(handle, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: validated exclusive handle.
    let h = unsafe { &mut *handle };
    let operation = h.engine.poll(
        &h.clock,
        OperationContext::new(deadline_ms, &h.clock, &h.clock),
    );
    let (status, r) = pool_outcome(&h.engine, operation);
    // SAFETY: validated complete disjoint output.
    unsafe {
        out.write(r);
    }
    status
}
pub(super) fn pool_outcome<P, S, O>(
    engine: &SourcePool<P, S, O>,
    operation: Result<PoolEvent<P::Error>, super::ClientError<P::Error>>,
) -> (i32, OpenIec61850SntpPoolResult)
where
    P: openiec61850_platform::DatagramPort,
    S: AsRef<[Client<P>]> + AsMut<[Client<P>]>,
    O: AsRef<[Option<Observation>]> + AsMut<[Option<Observation>]>,
{
    let mut r = pool_state(engine);
    let status = match operation {
        Ok(PoolEvent::Started {
            source,
            deadline_ms,
        }) => {
            r.action = 1;
            r.source = source;
            r.peer_deadline_ms = deadline_ms;
            r.query = client_state(&engine.clients().as_ref()[source]);
            OPENIEC61850_STATUS_OK
        }
        Ok(PoolEvent::Query { source, event: e }) => {
            r.action = 2;
            r.source = source;
            r.query = client_state(&engine.clients().as_ref()[source]);
            event(&mut r.query, e);
            OPENIEC61850_STATUS_OK
        }
        Ok(PoolEvent::PeerFailed { source, error: e }) => {
            r.action = 3;
            r.source = source;
            r.query = client_state(&engine.clients().as_ref()[source]);
            error(&mut r.query, &e);
            OPENIEC61850_STATUS_OK
        }
        Ok(PoolEvent::Complete(selection)) => {
            r.action = 4;
            match selection {
                Ok(s) => {
                    r.query = client_state(&engine.clients().as_ref()[s.source]);
                    r.source = s.source;
                    r.agreeing = s.agreeing;
                    r.received_ms = s.observation.received_ms;
                    r.distance_q32 = s.distance_q32;
                    event(&mut r.query, PollEvent::Sample(s.observation.sample));
                }
                Err(e) => {
                    r.selection_error = match e {
                        SelectionError::Policy => 1,
                        SelectionError::Insufficient => 2,
                        SelectionError::Disagreement => 3,
                        SelectionError::Ambiguous => 4,
                        SelectionError::ClockRegression => 5,
                    }
                }
            }
            OPENIEC61850_STATUS_OK
        }
        Err(e) => error(&mut r.query, &e),
    };
    (status, r)
}
/// Stop and invalidate collected measurements without callbacks, preserving all peer policy.
/// # Safety
/// Same handle/full-output/exclusivity contract as pool_start.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_pool_stop(
    handle: *mut OpenIec61850SntpPool,
    out: *mut OpenIec61850SntpPoolResult,
) -> i32 {
    if !arguments(handle, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: validated exclusive handle and disjoint writable output.
    let h = unsafe { &mut *handle };
    h.engine.stop();
    unsafe {
        out.write(result(h));
    }
    OPENIEC61850_STATUS_OK
}
/// Release every adopted source context exactly once. NULL is a no-op.
/// # Safety
/// Unique live create result or NULL, no concurrent call/callback. Never destroy twice.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_pool_destroy(handle: *mut OpenIec61850SntpPool) {
    if !handle.is_null() {
        // SAFETY: caller transfers the unique live allocation exactly once.
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}
