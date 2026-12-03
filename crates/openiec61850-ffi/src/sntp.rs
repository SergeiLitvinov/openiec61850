//! Original SNTP driver ABI. RFC 5905 unicast profile; verification PROVISIONAL.
use crate::{
    OPENIEC61850_ABI_VERSION_1, OPENIEC61850_STATUS_CANCELLED,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_OK, OPENIEC61850_STATUS_OPERATION_FAILED,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, ranges_overlap, valid_byte_range,
};
use core::{ffi::c_void, mem};
use openiec61850_platform::{Cancellation, DatagramPort, MonotonicClock, OperationStop};
#[cfg(feature = "hosted")]
use openiec61850_platform::{DatagramReceive, DatagramTransmit, OperationContext};
use openiec61850_sntp::{
    Client, ClientError, ClientLimits, ClientState, NtpTimestamp, NtpVersion, PollEvent,
    ProtocolError, TimestampClock,
};
#[cfg(feature = "hosted")]
use openiec61850_sntp::{RecurringClient, ScheduleEvent, ScheduleLimits};
mod pool;
pub use pool::*;
mod arena;
pub use arena::*;

/// Receive one whole connected-peer datagram: >=0 copied bytes (0 is an empty packet),
/// -1=would block, -2=consumed truncated packet, any other negative=fatal.
/// Reject other source addresses/ports. Never retain buffers, block, re-enter or unwind.
pub type OpenIec61850SntpReceiveCallback =
    Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> isize>;
/// Send the complete packet: exact byte count=sent, -1=would block, anything else=fatal.
/// No partial send, retained buffer, blocking, re-entry or unwinding is permitted.
pub type OpenIec61850SntpTransmitCallback =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> isize>;
/// Samples monotonic milliseconds OR nonzero NTP 32.32 wall time, according to field.
pub type OpenIec61850SntpClockCallback = Option<unsafe extern "C" fn(*mut c_void) -> u64>;
/// Optional cancellation observation: zero=continue, nonzero=cancel.
pub type OpenIec61850SntpCancelCallback = Option<unsafe extern "C" fn(*mut c_void) -> u8>;
/// Releases context exactly once after successful handle creation.
pub type OpenIec61850SntpDropCallback = Option<unsafe extern "C" fn(*mut c_void)>;
/// Fixed-peer application driver. Mandatory callbacks except cancellation.
/// Context ownership transfers only when create succeeds; keep the same clocks/peer
/// throughout handle lifetime. Callbacks/context must not alias any handle or API output.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SntpDriver {
    /// Application context retained until destroy; NULL allowed for stateless callbacks.
    pub context: *mut c_void,
    /// Complete-packet receive with truncation indication.
    pub receive: OpenIec61850SntpReceiveCallback,
    /// Atomic packet transmission.
    pub transmit: OpenIec61850SntpTransmitCallback,
    /// Monotonic clock for cooldown and deadlines.
    pub monotonic_ms: OpenIec61850SntpClockCallback,
    /// Wall clock returning era-wrapped NTP timestamp.
    pub ntp_timestamp: OpenIec61850SntpClockCallback,
    /// Optional cancellation source.
    pub is_cancelled: OpenIec61850SntpCancelCallback,
    /// Release context after the client has stopped invoking callbacks.
    pub destroy: OpenIec61850SntpDropCallback,
}
/// Basic unicast limits; version 4 by default or explicitly version 3. Initialize every field.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SntpConfig {
    /// Must equal OPENIEC61850_ABI_VERSION_1.
    pub abi_version: u32,
    /// Reserved; zero.
    pub reserved: u32,
    /// Minimum query interval, >=15000 milliseconds.
    pub min_interval_ms: u64,
    /// Rejected packet budget, >0.
    pub max_rejected_packets: usize,
    /// Maximum magnitude of measured network delay in milliseconds, >0.
    pub max_delay_ms: u32,
    /// Maximum magnitude of offset in seconds, 1..1073741823.
    pub max_offset_seconds: u32,
}
/// Copied unauthenticated time measurement; meaningful only for event=6.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850SntpSample {
    /// Server receive NTP timestamp.
    pub receive_timestamp: u64,
    /// Server transmit NTP timestamp.
    pub transmit_timestamp: u64,
    /// Local destination NTP timestamp.
    pub destination_timestamp: u64,
    /// Signed offset in units of 2^-32 seconds.
    pub offset_q32: i64,
    /// Signed delay in units of 2^-32 seconds; negative estimates remain explicit.
    pub delay_q32: i64,
    /// Signed 16.16 root delay.
    pub root_delay_q16: i32,
    /// Unsigned 16.16 root dispersion.
    pub root_dispersion_q16: u32,
    /// Opaque server reference identifier.
    pub reference_id: [u8; 4],
    /// Leap indicator 0..2.
    pub leap: u8,
    /// Server stratum 1..15.
    pub stratum: u8,
    /// Reserved; always zero.
    pub reserved: [u8; 2],
}
/// Copy-only status. Valid outputs are published on operational success AND failure.
/// Argument rejection leaves both output and client unchanged, without callbacks.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850SntpResult {
    /// 0=idle,1=ready,2=waiting,3=permanently disabled.
    pub state: u32,
    /// 0=none,1=pending,2=sent,3=discarded,4=ignored KoD,5=KoD,6=sample.
    pub event: u32,
    /// 0=none,1=limits,2=busy,3=idle,4=disabled,5=cooldown,6=cancelled,
    /// 7=deadline,8=clock regression,9=wall timestamp,10=reply budget,
    /// 11=driver contract,12=transport.
    pub error: u32,
    /// Discard reason: 0=none,1=length,2=header,3=origin,4=unsynchronized,5=timestamp,6=time limit.
    pub protocol_error: u32,
    /// Retained earliest next allowed monotonic query time.
    pub next_allowed_ms: u64,
    /// Raw KoD code for events 4/5; zero otherwise.
    pub kiss_code: [u8; 4],
    /// Reserved; zero.
    pub reserved: [u8; 4],
    /// Measurement for event 6; zero otherwise.
    pub sample: OpenIec61850SntpSample,
}
#[cfg(feature = "hosted")]
struct DriverPort(OpenIec61850SntpDriver);
#[cfg(feature = "hosted")]
impl Drop for DriverPort {
    fn drop(&mut self) {
        // SAFETY: required callback/context remain alive and non-reentrant until ownership release.
        if let Some(callback) = self.0.destroy {
            unsafe {
                callback(self.0.context);
            }
        }
    }
}
#[cfg(feature = "hosted")]
impl DatagramPort for DriverPort {
    type Error = std::io::Error;
    fn transmit(&mut self, bytes: &[u8]) -> Result<DatagramTransmit, Self::Error> {
        let callback = self
            .0
            .transmit
            .ok_or_else(|| std::io::Error::other("missing SNTP driver"))?;
        // SAFETY: validated mandatory callback; buffer is borrowed only for this synchronous call.
        match unsafe { callback(self.0.context, bytes.as_ptr(), bytes.len()) } {
            -1 => Ok(DatagramTransmit::WouldBlock),
            count if usize::try_from(count).is_ok_and(|count| count == bytes.len()) => {
                Ok(DatagramTransmit::Sent)
            }
            _ => Err(std::io::Error::other("SNTP driver send failure")),
        }
    }
    fn receive(&mut self, buffer: &mut [u8]) -> Result<DatagramReceive, Self::Error> {
        let callback = self
            .0
            .receive
            .ok_or_else(|| std::io::Error::other("missing SNTP driver"))?;
        // SAFETY: required callback may write only the provided buffer extent and retain no pointer.
        let count = unsafe { callback(self.0.context, buffer.as_mut_ptr(), buffer.len()) };
        match count {
            -1 => Ok(DatagramReceive::WouldBlock),
            -2 => Ok(DatagramReceive::Data {
                length: 0,
                truncated: true,
            }),
            n if n >= 0 => Ok(DatagramReceive::Data {
                length: usize::try_from(n).map_err(std::io::Error::other)?,
                truncated: false,
            }),
            _ => Err(std::io::Error::other("SNTP driver receive failure")),
        }
    }
}
#[derive(Clone, Copy)]
struct DriverClock(OpenIec61850SntpDriver);
impl MonotonicClock for DriverClock {
    fn now_ms(&self) -> u64 {
        // SAFETY: create requires this callback and context to remain valid through destroy.
        self.0
            .monotonic_ms
            .map_or(0, |callback| unsafe { callback(self.0.context) })
    }
}
impl TimestampClock for DriverClock {
    fn timestamp(&self) -> NtpTimestamp {
        // SAFETY: callback is synchronous, required, non-reentrant and may not unwind.
        NtpTimestamp(
            self.0
                .ntp_timestamp
                .map_or(0, |callback| unsafe { callback(self.0.context) }),
        )
    }
}
impl Cancellation for DriverClock {
    fn is_cancelled(&self) -> bool {
        // SAFETY: optional callback uses the same owned context for this synchronous observation.
        self.0
            .is_cancelled
            .is_some_and(|callback| unsafe { callback(self.0.context) } != 0)
    }
}
/// Opaque owned SNTP client. One allocation on create; no per-query allocations on success.
/// External synchronization and non-reentrant callbacks are required. Hosted FFI still
/// requires std/alloc; this is not the pending freestanding C-arena profile.
#[cfg(feature = "hosted")]
pub struct OpenIec61850SntpClient {
    client: RecurringClient<DriverPort>,
    clock: DriverClock,
}
fn valid<T>(pointer: *const T) -> bool {
    !pointer.is_null()
        && pointer.is_aligned()
        && valid_byte_range(pointer.cast(), mem::size_of::<T>())
}
#[cfg(feature = "hosted")]
fn state(client: &OpenIec61850SntpClient) -> OpenIec61850SntpResult {
    client_state(client.client.client())
}
fn client_state<P: DatagramPort>(client: &Client<P>) -> OpenIec61850SntpResult {
    OpenIec61850SntpResult {
        state: match client.state() {
            ClientState::Idle => 0,
            ClientState::Ready => 1,
            ClientState::Waiting => 2,
            ClientState::Disabled => 3,
        },
        next_allowed_ms: client.next_allowed_ms(),
        ..OpenIec61850SntpResult::default()
    }
}
fn event(result: &mut OpenIec61850SntpResult, event: PollEvent) {
    match event {
        PollEvent::Pending => result.event = 1,
        PollEvent::Sent => result.event = 2,
        PollEvent::Discarded(error) => {
            result.event = 3;
            result.protocol_error = match error {
                ProtocolError::Length => 1,
                ProtocolError::Header => 2,
                ProtocolError::Origin => 3,
                ProtocolError::Unsynchronized => 4,
                ProtocolError::Timestamp => 5,
                ProtocolError::TimeLimit => 6,
            };
        }
        PollEvent::IgnoredKiss(code) => {
            result.event = 4;
            result.kiss_code = code;
        }
        PollEvent::Kiss(code) => {
            result.event = 5;
            result.kiss_code = code;
        }
        PollEvent::Sample(sample) => {
            result.event = 6;
            result.sample = OpenIec61850SntpSample {
                receive_timestamp: sample.receive.0,
                transmit_timestamp: sample.transmit.0,
                destination_timestamp: sample.destination.0,
                offset_q32: sample.offset_q32,
                delay_q32: sample.delay_q32,
                root_delay_q16: sample.root_delay_q16,
                root_dispersion_q16: sample.root_dispersion_q16,
                reference_id: sample.reference_id,
                leap: sample.leap,
                stratum: sample.stratum,
                reserved: [0; 2],
            };
        }
    }
}
fn error<E>(result: &mut OpenIec61850SntpResult, error: &ClientError<E>) -> i32 {
    let (code, status) = match error {
        ClientError::Limits => (1, OPENIEC61850_STATUS_INVALID_ARGUMENT),
        ClientError::Busy => (2, OPENIEC61850_STATUS_INVALID_STATE),
        ClientError::Idle => (3, OPENIEC61850_STATUS_INVALID_STATE),
        ClientError::Disabled => (4, OPENIEC61850_STATUS_INVALID_STATE),
        ClientError::RateLimited(_) => (5, OPENIEC61850_STATUS_INVALID_STATE),
        ClientError::Stopped(OperationStop::Cancelled) => (6, OPENIEC61850_STATUS_CANCELLED),
        ClientError::Stopped(OperationStop::DeadlineElapsed) => {
            (7, OPENIEC61850_STATUS_OPERATION_FAILED)
        }
        ClientError::ClockRegression => (8, OPENIEC61850_STATUS_OPERATION_FAILED),
        ClientError::Timestamp => (9, OPENIEC61850_STATUS_OPERATION_FAILED),
        ClientError::ReplyBudget => (10, OPENIEC61850_STATUS_RESOURCE_LIMIT),
        ClientError::TransportContract => (11, OPENIEC61850_STATUS_OPERATION_FAILED),
        ClientError::Transport(_) => (12, OPENIEC61850_STATUS_OPERATION_FAILED),
    };
    result.error = code;
    status
}
/// Creates an owned SNTP client without I/O or clock callbacks.
/// # Safety
/// Output must be live aligned writable pointer storage, disjoint from driver context.
/// Callbacks must meet their contracts and remain alive until destroy. Invalid arguments
/// leave output unchanged and do not consume/release driver context. Success transfers ownership.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_client_create(
    config: OpenIec61850SntpConfig,
    driver: OpenIec61850SntpDriver,
    out: *mut *mut OpenIec61850SntpClient,
) -> i32 {
    // SAFETY: identical driver/output contracts; the legacy entrypoint remains version 4.
    unsafe { openiec61850_sntp_client_create_with_version(config, driver, 4, out) }
}
/// Create a client with immutable basic unicast version 3 or 4. No negotiation or policy downgrade.
/// Invalid version leaves output/driver ownership unchanged and invokes no callbacks.
/// # Safety
/// Same live/disjoint output, driver lifetime, synchronization and callback contracts as create.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_client_create_with_version(
    config: OpenIec61850SntpConfig,
    driver: OpenIec61850SntpDriver,
    version: u32,
    out: *mut *mut OpenIec61850SntpClient,
) -> i32 {
    let version = match version {
        3 => NtpVersion::V3,
        4 => NtpVersion::V4,
        _ => return OPENIEC61850_STATUS_INVALID_ARGUMENT,
    };
    let limits = ClientLimits {
        min_interval_ms: config.min_interval_ms,
        max_rejected_packets: config.max_rejected_packets,
        max_delay_ms: config.max_delay_ms,
        max_offset_seconds: config.max_offset_seconds,
    };
    if !valid(out)
        || config.abi_version != OPENIEC61850_ABI_VERSION_1
        || config.reserved != 0
        || !limits.is_valid()
        || driver.receive.is_none()
        || driver.transmit.is_none()
        || driver.monotonic_ms.is_none()
        || driver.ntp_timestamp.is_none()
        || driver.destroy.is_none()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Ok(client) = Client::new_with_version(DriverPort(driver), limits, version) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(client) = RecurringClient::new(
        client,
        ScheduleLimits {
            period_ms: limits.min_interval_ms,
            timeout_ms: 1,
        },
    ) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    // SAFETY: validated output range is writable/disjoint; only the new owned pointer is published.
    unsafe {
        out.write(Box::into_raw(Box::new(OpenIec61850SntpClient {
            client,
            clock: DriverClock(driver),
        })));
    }
    OPENIEC61850_STATUS_OK
}
#[cfg(feature = "hosted")]
fn arguments<T>(handle: *mut OpenIec61850SntpClient, out: *mut T) -> bool {
    valid(handle)
        && valid(out)
        && !ranges_overlap(
            handle.cast(),
            mem::size_of::<OpenIec61850SntpClient>(),
            out.cast(),
            mem::size_of::<T>(),
        )
}
/// Admits one query using an absolute driver-clock deadline, without sending a packet.
/// # Safety
/// Live uniquely owned handle and writable aligned output must be disjoint and externally
/// synchronized; no callback/context may access the handle or output during this call.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_client_begin(
    handle: *mut OpenIec61850SntpClient,
    deadline_ms: u64,
    out: *mut OpenIec61850SntpResult,
) -> i32 {
    if !arguments(handle, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: argument checks and caller ownership contract permit exclusive handle access.
    let handle = unsafe { &mut *handle };
    let context = OperationContext::new(deadline_ms, &handle.clock, &handle.clock);
    let operation = handle
        .client
        .manual_client()
        .and_then(|client| client.begin(context));
    let mut result = state(handle);
    let status = operation.map_or_else(
        |failure| error(&mut result, &failure),
        |()| OPENIEC61850_STATUS_OK,
    );
    // SAFETY: checked live output is disjoint from the exclusively borrowed handle/context.
    unsafe {
        out.write(result);
    }
    status
}
/// Performs one non-blocking send OR receive with live clock/cancellation callbacks.
/// Operational failure clears the query, preserving cooldown/denial; no automatic retry.
/// # Safety
/// Same lifetime, disjointness, synchronization and callback obligations as begin.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_client_poll(
    handle: *mut OpenIec61850SntpClient,
    deadline_ms: u64,
    out: *mut OpenIec61850SntpResult,
) -> i32 {
    if !arguments(handle, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: validated extents and unique caller ownership permit the exclusive handle borrow.
    let handle = unsafe { &mut *handle };
    let context = OperationContext::new(deadline_ms, &handle.clock, &handle.clock);
    let operation = handle
        .client
        .manual_client()
        .and_then(|client| client.poll(&handle.clock, context));
    let mut result = state(handle);
    let status = match operation {
        Ok(value) => {
            event(&mut result, value);
            OPENIEC61850_STATUS_OK
        }
        Err(failure) => error(&mut result, &failure),
    };
    // SAFETY: validated output is writable and disjoint from the live handle/context.
    unsafe {
        out.write(result);
    }
    status
}
/// Cancels only the active query; preserves remote cooldown and permanent denial.
/// # Safety
/// Same handle/output ownership contract as begin; no callbacks are invoked.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_client_cancel(
    handle: *mut OpenIec61850SntpClient,
    out: *mut OpenIec61850SntpResult,
) -> i32 {
    if !arguments(handle, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: unique live handle and disjoint writable output were validated.
    unsafe {
        let handle = &mut *handle;
        handle.client.stop();
        out.write(state(handle));
    }
    OPENIEC61850_STATUS_OK
}
/// Copied recurring-schedule status, extending the unchanged manual result layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
#[cfg(feature = "hosted")]
pub struct OpenIec61850SntpScheduleResult {
    /// Existing protocol diagnostics/event/sample, meaningful with the same rules.
    pub query: OpenIec61850SntpResult,
    /// 0=stopped,1=waiting until due,2=query admitted,3=protocol poll event.
    pub action: u32,
    /// 0=stopped,1=running; fatal failures/permanent denial stop without automatic retry.
    pub running: u8,
    /// Reserved, zero.
    pub reserved: [u8; 3],
    /// Earliest scheduled query admission; zero while stopped or a query is active.
    pub next_due_ms: u64,
    /// Immutable active query deadline; zero while no recurring query is active.
    pub deadline_ms: u64,
}
#[cfg(feature = "hosted")]
fn schedule_state(handle: &OpenIec61850SntpClient) -> OpenIec61850SntpScheduleResult {
    OpenIec61850SntpScheduleResult {
        query: state(handle),
        action: 0,
        running: u8::from(handle.client.is_running()),
        reserved: [0; 3],
        next_due_ms: handle.client.next_due_ms().unwrap_or(0),
        deadline_ms: handle.client.deadline_ms().unwrap_or(0),
    }
}
/// Configure and start recurring queries on the same retained client, without callbacks/I/O.
/// Invalid limits leave handle/output unchanged. Busy/denied admission returns copied diagnostics.
/// No recurring query changes the host clock; manual begin/poll is rejected while running.
/// # Safety
/// Live exclusive handle and aligned writable full schedule output must be disjoint.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_client_start_schedule(
    handle: *mut OpenIec61850SntpClient,
    period_ms: u64,
    timeout_ms: u64,
    first_due_ms: u64,
    out: *mut OpenIec61850SntpScheduleResult,
) -> i32 {
    let limits = ScheduleLimits {
        period_ms,
        timeout_ms,
    };
    if !arguments(handle, out) || !limits.is_valid() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: checked disjoint output and caller-synchronized live handle.
    let handle = unsafe { &mut *handle };
    let operation = handle
        .client
        .configure(limits)
        .and_then(|()| handle.client.start(first_due_ms));
    let mut result = schedule_state(handle);
    if operation.is_ok() {
        result.action = 1;
    }
    let status = operation.map_or_else(
        |failure| error(&mut result.query, &failure),
        |()| OPENIEC61850_STATUS_OK,
    );
    unsafe {
        out.write(result);
    }
    status
}
/// Poll one recurring action; query admission has no I/O, otherwise at most one datagram.
/// Uses the fixed deadline owned by the schedule; failure stops without retrying.
/// # Safety
/// Same full schedule-output ownership/callback contract as start_schedule.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_client_poll_schedule(
    handle: *mut OpenIec61850SntpClient,
    out: *mut OpenIec61850SntpScheduleResult,
) -> i32 {
    if !arguments(handle, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: validated exclusive live handle and disjoint output.
    let handle = unsafe { &mut *handle };
    let operation = handle
        .client
        .poll(&handle.clock, &handle.clock, &handle.clock);
    let mut result = schedule_state(handle);
    let status = match operation {
        Ok(action) => {
            result.action = match action {
                ScheduleEvent::Stopped => 0,
                ScheduleEvent::WaitingUntil(_) => 1,
                ScheduleEvent::Started { .. } => 2,
                ScheduleEvent::Query(value) => {
                    event(&mut result.query, value);
                    3
                }
            };
            OPENIEC61850_STATUS_OK
        }
        Err(failure) => error(&mut result.query, &failure),
    };
    unsafe {
        out.write(result);
    }
    status
}
/// Stop scheduling/cancel only the active query, preserving cooldown, origin and peer denial.
/// # Safety
/// Same full schedule-output lifetime/disjointness contract; invokes no callbacks.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_client_stop_schedule(
    handle: *mut OpenIec61850SntpClient,
    out: *mut OpenIec61850SntpScheduleResult,
) -> i32 {
    if !arguments(handle, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: validated exclusive live handle and full writable output.
    let handle = unsafe { &mut *handle };
    handle.client.stop();
    unsafe {
        out.write(schedule_state(handle));
    }
    OPENIEC61850_STATUS_OK
}
/// Releases the handle and its driver context once; NULL is a no-op.
/// # Safety
/// Pointer must be NULL or the unique live pointer returned by create. No concurrent
/// operation/callback may be active. Repeated destruction of a non-NULL pointer is invalid.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_sntp_client_destroy(handle: *mut OpenIec61850SntpClient) {
    if !handle.is_null() {
        // SAFETY: caller transfers the uniquely owned live allocation back exactly once.
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

#[cfg(all(test, feature = "hosted"))]
mod tests;
