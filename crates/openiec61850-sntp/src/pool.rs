//! Fixed peer collection, reusing the native query engine and preserving each peer's policy.
use crate::{
    Client, ClientError, ClientState, NtpTimestamp, Observation, PollEvent, Selection,
    SelectionError, SelectionPolicy, TimestampClock,
};
use core::cell::Cell;
use openiec61850_platform::{DatagramPort, OperationContext, OperationStop};

/// One bounded collection action. Only Query can perform one datagram operation.
#[derive(Debug)]
pub enum PoolEvent<E> {
    /// A peer query was admitted without I/O, with an immutable per-peer deadline.
    Started {
        /// Stable source slot.
        source: usize,
        /// Deadline capped by the collection's overall deadline.
        deadline_ms: u64,
    },
    /// A native query event; accepted samples are retained until this round ends.
    Query {
        /// Stable source slot.
        source: usize,
        /// Unmodified protocol engine result.
        event: PollEvent,
    },
    /// A peer could not be queried or failed; the next poll advances to another peer.
    /// Includes cooldown/permanent denial, per-peer timeout and transport failures.
    PeerFailed {
        /// Stable source slot.
        source: usize,
        /// Original peer diagnostic; remote admission history is retained.
        error: ClientError<E>,
    },
    /// Round ended; selection refuses missing, stale, contradictory or poor-quality sources.
    Complete(Result<Selection, SelectionError>),
}

/// Caller-sized allocation-free collection across independently connected fixed peers.
/// One outstanding query at a time, one visit per peer per explicit round, no workers/retries.
/// All peers must share stable monotonic and wall-clock domains, and represent distinct
/// sources: duplicate adapters do not establish independent agreement or bypass server limits.
/// No DNS, authentication, automatic clock adjustment or NTP clock discipline is provided.
pub struct SourcePool<P: DatagramPort, S, O> {
    clients: S,
    observations: O,
    port_type: core::marker::PhantomData<P>,
    policy: SelectionPolicy,
    timeout_ms: u64,
    deadline: Option<u64>,
    cursor: usize,
    last_now: Option<u64>,
    last_wall: Option<NtpTimestamp>,
}

struct RoundClock<'a, T> {
    clock: &'a T,
    last: Cell<Option<NtpTimestamp>>,
}
impl<T: TimestampClock> TimestampClock for RoundClock<'_, T> {
    fn timestamp(&self) -> NtpTimestamp {
        let current = self.clock.timestamp();
        if current.0 == 0
            || self
                .last
                .get()
                .is_some_and(|last| current.0.wrapping_sub(last.0) >= (1_u64 << 63))
        {
            return NtpTimestamp(0);
        }
        self.last.set(Some(current));
        current
    }
}
/// Fixed-array specialization of the same storage-independent collection engine.
pub type ClientPool<P, const N: usize> = SourcePool<P, [Client<P>; N], [Option<Observation>; N]>;
impl<P: DatagramPort, const N: usize> SourcePool<P, [Client<P>; N], [Option<Observation>; N]> {
    /// Adopt retained idle/disabled clients without I/O. Disabled clients remain disabled.
    /// # Errors
    /// Invalid selection/timeout limits or any already active query.
    pub fn new(
        clients: [Client<P>; N],
        policy: SelectionPolicy,
        timeout_ms: u64,
    ) -> Result<Self, ClientError<P::Error>> {
        Self::with_storage(clients, [None; N], policy, timeout_ms)
    }
}
impl<P, S, O> SourcePool<P, S, O>
where
    P: DatagramPort,
    S: AsRef<[Client<P>]> + AsMut<[Client<P>]>,
    O: AsRef<[Option<Observation>]> + AsMut<[Option<Observation>]>,
{
    /// Adopt equal-length client/measurement storage. Arrays, borrowed slices or hosted
    /// containers use the same engine. No storage is allocated or transport/clock called here.
    /// Initial measurements are cleared; source order/storage length must stay fixed.
    /// # Errors
    /// Invalid limits, unequal storage lengths or any already active query.
    pub fn with_storage(
        clients: S,
        mut observations: O,
        policy: SelectionPolicy,
        timeout_ms: u64,
    ) -> Result<Self, ClientError<P::Error>> {
        if !policy.is_valid(clients.as_ref().len())
            || observations.as_ref().len() != clients.as_ref().len()
            || timeout_ms == 0
        {
            return Err(ClientError::Limits);
        }
        if clients
            .as_ref()
            .iter()
            .any(|c| matches!(c.state(), ClientState::Ready | ClientState::Waiting))
        {
            return Err(ClientError::Busy);
        }
        observations.as_mut().fill(None);
        let last_now = clients
            .as_ref()
            .iter()
            .filter_map(Client::last_monotonic_ms)
            .max();
        Ok(Self {
            clients,
            observations,
            port_type: core::marker::PhantomData,
            policy,
            timeout_ms,
            deadline: None,
            cursor: 0,
            last_now,
            last_wall: None,
        })
    }
    /// Inspect retained peers without mutable access that could interfere with collection.
    pub const fn clients(&self) -> &S {
        &self.clients
    }
    /// Current round's copied measurements; a successful start or stop clears them. Inspect receipt
    /// time before subsequent use; no cached result silently remains synchronized forever.
    pub const fn observations(&self) -> &O {
        &self.observations
    }
    /// Whether a collection round is active.
    pub const fn is_running(&self) -> bool {
        self.deadline.is_some()
    }
    /// Stop and invalidate measurements, retaining cooldown/denial/origin/clock history.
    pub fn stop(&mut self) {
        for client in self.clients.as_mut() {
            client.cancel();
        }
        self.deadline = None;
        self.observations.as_mut().fill(None);
    }
    /// Stop and return the original retained engines, preserving all remote policy.
    pub fn into_clients(mut self) -> S {
        self.stop();
        if let Some(now) = self.last_now {
            for client in self.clients.as_mut() {
                let _ = client.observe_monotonic(now);
            }
        }
        self.clients
    }
    fn checkpoint(&mut self, context: OperationContext<'_>) -> Result<u64, ClientError<P::Error>> {
        Self::observe_context(&mut self.last_now, context)
    }
    fn observe_context(
        last_now: &mut Option<u64>,
        context: OperationContext<'_>,
    ) -> Result<u64, ClientError<P::Error>> {
        let remaining = context.remaining_ms().map_err(ClientError::Stopped)?;
        let now = context.deadline_ms() - remaining;
        if last_now.is_some_and(|last| now < last) {
            return Err(ClientError::ClockRegression);
        }
        *last_now = Some(now);
        Ok(now)
    }
    fn expire_peer(&mut self, source: usize) -> PoolEvent<P::Error> {
        self.clients.as_mut()[source].cancel();
        self.cursor += 1;
        PoolEvent::PeerFailed {
            source,
            error: ClientError::Stopped(OperationStop::DeadlineElapsed),
        }
    }
    /// Begin a fresh round with one immutable absolute deadline, no I/O.
    /// A later poll may shorten, never extend it. No old measurement survives a restart.
    /// # Errors
    /// Busy, cancellation, elapsed deadline or monotonic regression.
    pub fn start(&mut self, context: OperationContext<'_>) -> Result<(), ClientError<P::Error>> {
        if self.is_running() {
            return Err(ClientError::Busy);
        }
        self.checkpoint(context)?;
        self.observations.as_mut().fill(None);
        self.cursor = 0;
        self.deadline = Some(context.deadline_ms());
        Ok(())
    }
    /// Poll one peer action or finalize one round. Peer failure does not reset its policy.
    /// Global cancellation/deadline/clock failure invalidates every collected measurement.
    /// # Errors
    /// An idle poll returns an error and preserves completed observations. Global
    /// stop/regression or invalid wall clock stops an active round. Per-peer errors
    /// are observable events and do not abort other peers.
    pub fn poll(
        &mut self,
        timestamp: &impl TimestampClock,
        context: OperationContext<'_>,
    ) -> Result<PoolEvent<P::Error>, ClientError<P::Error>> {
        if !self.is_running() {
            return Err(ClientError::Idle);
        }
        let result = self.poll_inner(timestamp, context);
        if result.is_err() {
            self.stop();
        }
        result
    }
    fn poll_inner(
        &mut self,
        timestamp: &impl TimestampClock,
        context: OperationContext<'_>,
    ) -> Result<PoolEvent<P::Error>, ClientError<P::Error>> {
        let deadline = self
            .deadline
            .ok_or(ClientError::Idle)?
            .min(context.deadline_ms());
        self.deadline = Some(deadline);
        let context = context.with_deadline(deadline);
        let now = self.checkpoint(context)?;
        if self.cursor == self.clients.as_ref().len() {
            let selection =
                self.policy
                    .select_with_checkpoint(self.observations.as_ref(), now, || {
                        Self::observe_context(&mut self.last_now, context).map(|_| ())
                    })?;
            self.checkpoint(context)?;
            self.deadline = None;
            return Ok(PoolEvent::Complete(selection));
        }
        let source = self.cursor;
        let client = &mut self.clients.as_mut()[source];
        client.observe_monotonic(now)?;
        let Some(peer_deadline) = client.query_deadline_ms() else {
            let peer_deadline = now.saturating_add(self.timeout_ms).min(deadline);
            let result = client.begin(context.with_deadline(peer_deadline));
            self.last_now = self.last_now.max(client.last_monotonic_ms());
            let admitted_ms = self.checkpoint(context)?;
            return match result {
                Ok(()) if admitted_ms >= peer_deadline => Ok(self.expire_peer(source)),
                Ok(()) => Ok(PoolEvent::Started {
                    source,
                    deadline_ms: peer_deadline,
                }),
                Err(
                    error @ (ClientError::ClockRegression
                    | ClientError::Timestamp
                    | ClientError::Stopped(OperationStop::Cancelled)),
                ) => Err(error),
                Err(error) => {
                    self.cursor += 1;
                    Ok(PoolEvent::PeerFailed { source, error })
                }
            };
        };
        let wall = RoundClock {
            clock: timestamp,
            last: Cell::new(self.last_wall),
        };
        let mut received_ms = 0;
        let result = client.poll_with_receipt(&wall, context, &mut received_ms);
        self.last_now = self.last_now.max(client.last_monotonic_ms());
        self.last_wall = wall.last.get();
        // Re-check after arbitrary adapter/clock callbacks before publishing any measurement.
        let completed_ms = self.checkpoint(context)?;
        match result {
            Ok(_) if completed_ms >= peer_deadline => Ok(self.expire_peer(source)),
            Ok(event) => {
                if let PollEvent::Sample(sample) = event {
                    self.observations.as_mut()[source] = Some(Observation {
                        sample,
                        received_ms,
                    });
                }
                if matches!(
                    self.clients.as_ref()[source].state(),
                    ClientState::Idle | ClientState::Disabled
                ) {
                    self.cursor += 1;
                }
                Ok(PoolEvent::Query { source, event })
            }
            Err(
                error @ (ClientError::ClockRegression
                | ClientError::Timestamp
                | ClientError::Stopped(OperationStop::Cancelled)),
            ) => Err(error),
            Err(error) => {
                self.cursor += 1;
                Ok(PoolEvent::PeerFailed { source, error })
            }
        }
    }
}
