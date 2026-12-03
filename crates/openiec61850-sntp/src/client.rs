//! One-peer, one-outstanding-query polling state machine.
use crate::wire::{ParsedReply, local_elapsed, measure_reply, parse_reply};
use crate::{NtpTimestamp, NtpVersion, ProtocolError, Sample, encode_request_with_version};
use core::{error::Error, fmt};
use openiec61850_platform::{
    DatagramPort, DatagramReceive, DatagramTransmit, OperationContext, OperationStop,
};

/// Application wall clock, separate from the monotonic deadline clock.
/// Returned timestamps must advance and be approximately in the server's era.
pub trait TimestampClock {
    /// Samples a nonzero NTP timestamp near the actual send/receive operation.
    fn timestamp(&self) -> NtpTimestamp;
}
/// Explicit finite query/admission policy. No network retry is performed automatically.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientLimits {
    /// Minimum interval between successfully transmitted queries, at least 15 seconds.
    pub min_interval_ms: u64,
    /// Maximum rejected packets in one query, nonzero.
    pub max_rejected_packets: usize,
    /// Maximum magnitude of measured round-trip delay in milliseconds, nonzero.
    pub max_delay_ms: u32,
    /// Maximum magnitude of clock offset in seconds, nonzero and below 34 years.
    pub max_offset_seconds: u32,
}
impl Default for ClientLimits {
    fn default() -> Self {
        Self {
            min_interval_ms: 15_000,
            max_rejected_packets: 16,
            max_delay_ms: 60_000,
            max_offset_seconds: 86_400,
        }
    }
}
impl ClientLimits {
    /// Whether every limit is finite and within this client's supported policy.
    pub const fn is_valid(self) -> bool {
        self.min_interval_ms >= 15_000
            && self.max_rejected_packets != 0
            && self.max_delay_ms != 0
            && self.max_offset_seconds != 0
            && self.max_offset_seconds < (1 << 30)
    }
}
/// Observable query state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientState {
    /// No query is active (rate admission may still prevent starting).
    Idle,
    /// A query is admitted but has not yet been transmitted.
    Ready,
    /// One transmitted query is awaiting a matching response.
    Waiting,
    /// This peer sent DENY/RSTR; this client cannot be re-enabled.
    Disabled,
}
/// One bounded poll result; no events contain borrowed receive pointers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PollEvent {
    /// Adapter would block; application chooses when to poll again.
    Pending,
    /// The request was sent once; next poll attempts one receive.
    Sent,
    /// One invalid packet was discarded while the original deadline remains active.
    Discarded(ProtocolError),
    /// An unknown KoD was inspected and ignored; the original query remains active.
    IgnoredKiss([u8; 4]),
    /// RATE backed off, or DENY/RSTR permanently disabled this client; query ended.
    Kiss([u8; 4]),
    /// Query completed with an unauthenticated measurement.
    Sample(Sample),
}
/// Client failure. Poll failures end the current query, preserving peer rate/deny state.
pub enum ClientError<E> {
    /// Invalid finite limits.
    Limits,
    /// A query is already active.
    Busy,
    /// No query is active.
    Idle,
    /// DENY/RSTR permanently disabled this peer.
    Disabled,
    /// The earliest next allowed monotonic query time.
    RateLimited(u64),
    /// Cancellation/deadline, checked before and after adapter callbacks.
    Stopped(OperationStop),
    /// Injected monotonic clock moved backwards.
    ClockRegression,
    /// Invalid local wall-clock sample or non-advancing transmit timestamp.
    Timestamp,
    /// Rejected-packet budget exhausted.
    ReplyBudget,
    /// Adapter claimed more bytes than supplied capacity.
    TransportContract,
    /// Underlying transport failure, never silently retried.
    Transport(E),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for ClientError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Limits => f.write_str("Limits"),
            Self::Busy => f.write_str("Busy"),
            Self::Idle => f.write_str("Idle"),
            Self::Disabled => f.write_str("Disabled"),
            Self::RateLimited(value_0) => f.debug_tuple("RateLimited").field(value_0).finish(),
            Self::Stopped(value_0) => f.debug_tuple("Stopped").field(value_0).finish(),
            Self::ClockRegression => f.write_str("ClockRegression"),
            Self::Timestamp => f.write_str("Timestamp"),
            Self::ReplyBudget => f.write_str("ReplyBudget"),
            Self::TransportContract => f.write_str("TransportContract"),
            Self::Transport(_) => f.debug_tuple("Transport").field(&"[REDACTED]").finish(),
        }
    }
}

impl<E: Error + 'static> fmt::Display for ClientError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(_) => f.write_str("SNTP transport failure"),
            Self::Stopped(stop) => write!(f, "SNTP {stop}"),
            Self::RateLimited(_) => f.write_str("SNTP query rate limited"),
            Self::Limits => f.write_str("invalid SNTP limits"),
            Self::Busy => f.write_str("SNTP query already active"),
            Self::Idle => f.write_str("no SNTP query active"),
            Self::Disabled => f.write_str("SNTP peer disabled"),
            Self::ClockRegression => f.write_str("SNTP monotonic clock regressed"),
            Self::Timestamp => f.write_str("SNTP local timestamp invalid"),
            Self::ReplyBudget => f.write_str("SNTP rejected-packet budget exhausted"),
            Self::TransportContract => f.write_str("SNTP adapter violated receive capacity"),
        }
    }
}
impl<E: Error + 'static> Error for ClientError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Stopped(error) => Some(error),
            _ => None,
        }
    }
}
#[derive(Clone, Copy)]
struct Query {
    deadline: u64,
    origin: Option<NtpTimestamp>,
    rejected: usize,
}

/// Allocation-free basic unicast SNTP client owning one fixed-peer datagram adapter.
///
/// Uses fixed 48-byte transmit and 49-byte receive scratch (the extra byte detects
/// unsupported tails). All results are copied scalars. Caller must keep clock domains
/// stable across polls, and implement prompt non-blocking callbacks. Creating a new
/// client must not be used to circumvent a server's RATE/DENY/RSTR policy.
/// No authentication, broadcast/manycast, clock discipline, DNS or automatic retries.
pub struct Client<P: DatagramPort> {
    port: P,
    engine: BorrowedClient,
}

/// Allocation-free query state for a fixed peer whose transport is borrowed each turn.
/// Every poll must use the same logical peer and clock domains. Retain this state across
/// turns to preserve correlation, cooldown and permanent denial.
pub struct BorrowedClient {
    limits: ClientLimits,
    version: NtpVersion,
    query: Option<Query>,
    disabled: bool,
    interval: u64,
    next_allowed: u64,
    last_now: Option<u64>,
    last_origin: Option<NtpTimestamp>,
    tx: [u8; 48],
    rx: [u8; 49],
}
impl<P: DatagramPort> Client<P> {
    pub(crate) const fn last_monotonic_ms(&self) -> Option<u64> {
        self.engine.last_now
    }
    pub(crate) fn query_deadline_ms(&self) -> Option<u64> {
        self.engine.query.as_ref().map(|query| query.deadline)
    }

    pub(crate) fn observe_monotonic(&mut self, now: u64) -> Result<(), ClientError<P::Error>> {
        self.engine.observe_monotonic(now)
    }

    pub(crate) fn checkpoint(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<u64, ClientError<P::Error>> {
        self.engine.checkpoint(context)
    }
    /// Adopts a connected-peer port with explicit finite limits, without I/O.
    /// # Errors
    /// Rejects zero/excessive time limits, empty packet budget and intervals below 15s.
    pub fn new(port: P, limits: ClientLimits) -> Result<Self, ClientError<P::Error>> {
        Self::new_with_version(port, limits, NtpVersion::V4)
    }
    /// Adopt a peer with one immutable explicit basic unicast version, without I/O. Version 3
    /// does not relax correlation, timestamp, peer filtering, KoD, cooldown or resource policy.
    /// # Errors
    /// Same invalid limits as `new`; no automatic version negotiation/fallback is installed.
    pub fn new_with_version(
        port: P,
        limits: ClientLimits,
        version: NtpVersion,
    ) -> Result<Self, ClientError<P::Error>> {
        Ok(Self {
            port,
            engine: BorrowedClient::new(limits, version).map_err(|_| ClientError::Limits)?,
        })
    }
    /// Current logical state.
    pub fn state(&self) -> ClientState {
        self.engine.state()
    }
    /// Earliest monotonic time permitted for another transmitted query.
    pub fn next_allowed_ms(&self) -> u64 {
        self.engine.next_allowed_ms()
    }
    /// Immutable basic unicast version.
    pub const fn version(&self) -> NtpVersion {
        self.engine.version()
    }
    /// Release the owned transport.
    pub fn into_port(self) -> P {
        self.port
    }
    /// End the query while retaining peer admission history.
    pub fn cancel(&mut self) {
        self.engine.cancel();
    }
    /// Admit a query without I/O.
    /// # Errors
    /// Busy, disabled, cooldown, cancellation, deadline or clock failure.
    pub fn begin(&mut self, context: OperationContext<'_>) -> Result<(), ClientError<P::Error>> {
        self.engine.begin_inner(context)
    }
    /// Perform at most one nonblocking datagram operation.
    /// A later context cannot extend the admitted deadline; an earlier one shortens it.
    /// # Errors
    /// Any failure ends the query while preserving peer admission history.
    pub fn poll(
        &mut self,
        clock: &impl TimestampClock,
        context: OperationContext<'_>,
    ) -> Result<PollEvent, ClientError<P::Error>> {
        self.engine.poll(&mut self.port, clock, context)
    }

    pub(crate) fn poll_with_receipt(
        &mut self,
        clock: &impl TimestampClock,
        context: OperationContext<'_>,
        receipt_ms: &mut u64,
    ) -> Result<PollEvent, ClientError<P::Error>> {
        self.engine
            .poll_with_receipt(&mut self.port, clock, context, receipt_ms)
    }
}

impl BorrowedClient {
    /// Create retained query state for one explicitly configured version.
    /// # Errors
    /// Invalid finite time limits, interval or packet budget.
    pub fn new(
        limits: ClientLimits,
        version: NtpVersion,
    ) -> Result<Self, ClientError<core::convert::Infallible>> {
        if !limits.is_valid() {
            return Err(ClientError::Limits);
        }
        Ok(Self {
            limits,
            version,
            query: None,
            disabled: false,
            interval: limits.min_interval_ms,
            next_allowed: 0,
            last_now: None,
            last_origin: None,
            tx: [0; 48],
            rx: [0; 49],
        })
    }
    /// Current logical state.
    pub fn state(&self) -> ClientState {
        if self.disabled {
            ClientState::Disabled
        } else {
            match self.query {
                None => ClientState::Idle,
                Some(Query { origin: None, .. }) => ClientState::Ready,
                Some(_) => ClientState::Waiting,
            }
        }
    }
    /// Earliest monotonic time permitted for another transmitted query.
    pub fn next_allowed_ms(&self) -> u64 {
        self.next_allowed
    }
    /// Immutable version selected at construction, retained through cancellation and scheduling.
    pub const fn version(&self) -> NtpVersion {
        self.version
    }
    /// Ends the outstanding query without altering rate, last-origin or deny state.
    pub fn cancel(&mut self) {
        self.query = None;
    }
    fn checkpoint<E>(&mut self, context: OperationContext<'_>) -> Result<u64, ClientError<E>> {
        let remaining = context.remaining_ms().map_err(ClientError::Stopped)?;
        let now = context.deadline_ms() - remaining;
        self.observe_monotonic(now)?;
        Ok(now)
    }
    fn observe_monotonic<E>(&mut self, now: u64) -> Result<(), ClientError<E>> {
        if self.last_now.is_some_and(|last| now < last) {
            return Err(ClientError::ClockRegression);
        }
        self.last_now = Some(now);
        Ok(())
    }
    /// Admits one query with the context's fixed absolute deadline; performs no I/O.
    /// # Errors
    /// Returns busy, disabled, cooldown, cancellation, deadline or clock errors.
    pub fn begin(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<(), ClientError<core::convert::Infallible>> {
        self.begin_inner(context)
    }

    fn begin_inner<E>(&mut self, context: OperationContext<'_>) -> Result<(), ClientError<E>> {
        if self.disabled {
            return Err(ClientError::Disabled);
        }
        if self.query.is_some() {
            return Err(ClientError::Busy);
        }
        let now = self.checkpoint(context)?;
        if now < self.next_allowed {
            return Err(ClientError::RateLimited(self.next_allowed));
        }
        self.query = Some(Query {
            deadline: context.deadline_ms(),
            origin: None,
            rejected: 0,
        });
        Ok(())
    }
    /// Performs at most one send OR one receive, never waiting or automatically retransmitting.
    /// A later context cannot extend the admitted deadline; an earlier one shortens it.
    /// # Errors
    /// Any failure ends this query; peer cooldown/denial remains in effect.
    pub fn poll<P: DatagramPort>(
        &mut self,
        port: &mut P,
        clock: &impl TimestampClock,
        context: OperationContext<'_>,
    ) -> Result<PollEvent, ClientError<P::Error>> {
        self.poll_with_receipt(port, clock, context, &mut 0)
    }
    fn poll_with_receipt<P: DatagramPort>(
        &mut self,
        port: &mut P,
        clock: &impl TimestampClock,
        context: OperationContext<'_>,
        receipt_ms: &mut u64,
    ) -> Result<PollEvent, ClientError<P::Error>> {
        let result = self.poll_inner(port, clock, context, receipt_ms);
        if result.is_err() {
            self.query = None;
        }
        result
    }
    fn reject<E>(&mut self, event: PollEvent) -> Result<PollEvent, ClientError<E>> {
        let query = self.query.as_mut().ok_or(ClientError::Idle)?;
        query.rejected += 1;
        if query.rejected >= self.limits.max_rejected_packets {
            return Err(ClientError::ReplyBudget);
        }
        Ok(event)
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Keep one bounded datagram turn, checkpoints and original query accounting together"
    )]
    fn poll_inner<P: DatagramPort>(
        &mut self,
        port: &mut P,
        clock: &impl TimestampClock,
        context: OperationContext<'_>,
        receipt_ms: &mut u64,
    ) -> Result<PollEvent, ClientError<P::Error>> {
        let mut query = self.query.ok_or(if self.disabled {
            ClientError::Disabled
        } else {
            ClientError::Idle
        })?;
        query.deadline = query.deadline.min(context.deadline_ms());
        self.query = Some(query);
        let context = context.with_deadline(query.deadline);
        self.checkpoint(context)?;
        let Some(origin) = query.origin else {
            let origin = clock.timestamp();
            self.checkpoint(context)?;
            if origin.0 == 0
                || self.last_origin.is_some_and(|last| {
                    let advance = origin.0.wrapping_sub(last.0);
                    advance == 0 || advance >= (1_u64 << 63)
                })
            {
                return Err(ClientError::Timestamp);
            }
            encode_request_with_version(origin, &mut self.tx, self.version)
                .map_err(|_| ClientError::Timestamp)?;
            let sent = port.transmit(&self.tx);
            // Record a successful send before a post-callback stop: cancellation cannot erase traffic.
            let send_clock = if matches!(sent, Ok(DatagramTransmit::Sent)) {
                let sent_at = context.now_ms();
                self.last_origin = Some(origin);
                self.next_allowed = sent_at
                    .max(self.last_now.unwrap_or(0))
                    .saturating_add(self.interval);
                self.query = Some(Query {
                    origin: Some(origin),
                    ..query
                });
                self.observe_monotonic(sent_at)
            } else {
                Ok(())
            };
            self.checkpoint(context)?;
            send_clock?;
            let sent = sent.map_err(ClientError::Transport)?;
            return Ok(if sent == DatagramTransmit::Sent {
                PollEvent::Sent
            } else {
                PollEvent::Pending
            });
        };
        let received = port.receive(&mut self.rx);
        let now = self.checkpoint(context)?;
        let received = received.map_err(ClientError::Transport)?;
        let DatagramReceive::Data { length, truncated } = received else {
            return Ok(PollEvent::Pending);
        };
        if length > self.rx.len() {
            return Err(ClientError::TransportContract);
        }
        if truncated || length != self.tx.len() {
            return self.reject(PollEvent::Discarded(ProtocolError::Length));
        }
        let reply = match parse_reply(&self.rx[..length], origin, self.version) {
            Ok(reply) => reply,
            Err(error) => return self.reject(PollEvent::Discarded(error)),
        };
        match reply {
            ParsedReply::Measurement(packet) => {
                let destination = clock.timestamp();
                let measurement = local_elapsed(destination, origin)
                    .map(|elapsed| measure_reply(packet, origin, destination, elapsed));
                self.checkpoint(context)?;
                let sample = match measurement.map_err(|_| ClientError::Timestamp)? {
                    Ok(sample) => sample,
                    Err(error) => return self.reject(PollEvent::Discarded(error)),
                };
                let delay_limit = (u64::from(self.limits.max_delay_ms) << 32) / 1000;
                let offset_limit = u64::from(self.limits.max_offset_seconds) << 32;
                if sample.delay_q32.unsigned_abs() > delay_limit
                    || sample.offset_q32.unsigned_abs() > offset_limit
                {
                    return self.reject(PollEvent::Discarded(ProtocolError::TimeLimit));
                }
                self.query = None;
                *receipt_ms = now;
                Ok(PollEvent::Sample(sample))
            }
            ParsedReply::Kiss { code, poll } => {
                if &code == b"RATE" {
                    let server_interval = u32::try_from(poll)
                        .ok()
                        .and_then(|shift| 1_u64.checked_shl(shift))
                        .map_or(0, |seconds| seconds.saturating_mul(1000));
                    // Exponents beyond u64 mean effectively indefinite backoff, never wrap to zero.
                    let server_interval = if poll >= 64 {
                        u64::MAX
                    } else {
                        server_interval
                    };
                    self.interval = self.interval.saturating_mul(2).max(server_interval);
                    self.next_allowed = now.saturating_add(self.interval);
                } else if &code == b"DENY" || &code == b"RSTR" {
                    self.disabled = true;
                } else {
                    return self.reject(PollEvent::IgnoredKiss(code));
                }
                self.query = None;
                Ok(PollEvent::Kiss(code))
            }
        }
    }
}
