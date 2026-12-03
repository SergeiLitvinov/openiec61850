//! Fair caller-memory polling of the original independently owned MMS compositions.
use super::{
    BorrowedMmsClient, BorrowedMmsRunner, CallerMmsIoProgress, CallerMmsPollError,
    CallerMmsPollTurn, MmsPhase,
};
use crate::caller_ied::CallerIedClient;
use openiec61850_osi::{TpktReceiveStatus, TpktTransmitStatus};
use openiec61850_platform::{
    AdmissionError, AdmissionLimits, AdmissionSnapshot, ByteStream, OperationContext, OperationStop,
};

mod endpoint;
pub use endpoint::CallerMmsPollEndpoint;
mod admission;
mod listener;
mod schedule;
use admission::{check_limits, snapshot};
pub use listener::{CallerMmsListenError, CallerMmsListenStatus, CallerMmsListenerGroup};
pub use schedule::CallerMmsGroupSchedule;

/// One original runner/stream pair. No listener, reconnect, retry or service authority is added.
/// Keep each actual transport paired with its original runner; indexes are local routing slots,
/// not authenticated peer or association identities. Outstanding operations remain in the runner.
pub struct CallerMmsEndpointConnection<R, S> {
    endpoint: R,
    stream: S,
    deadline_ms: u64,
    running: bool,
    waiting: bool,
    buffered_octets: Option<usize>,
}
impl<R, S> CallerMmsEndpointConnection<R, S> {
    /// Adopt a caller-created composition and its original transport, with an immutable deadline.
    pub const fn new(endpoint: R, stream: S, deadline_ms: u64) -> Self {
        Self {
            endpoint,
            stream,
            deadline_ms,
            running: true,
            waiting: false,
            buffered_octets: None,
        }
    }
    /// Original typed facade or raw composition, retaining its operations and response contracts.
    pub const fn endpoint_mut(&mut self) -> &mut R {
        &mut self.endpoint
    }
    /// Inspect original facade/operation metadata without bypassing its correlation owner.
    pub const fn endpoint(&self) -> &R {
        &self.endpoint
    }
    /// Record a charge for all retained caller I/O/protocol storage in this row.
    /// This is a caller assertion, not a measured footprint or alias/source proof.
    /// Construction always retains the supplied owners. Budgeted group admission rejects
    /// zero/unknown charges atomically without dropping any endpoint or transport.
    pub const fn with_buffer_budget(
        endpoint: R,
        stream: S,
        deadline_ms: u64,
        buffered_octets: usize,
    ) -> Self {
        Self {
            buffered_octets: Some(buffered_octets),
            endpoint,
            stream,
            deadline_ms,
            running: true,
            waiting: false,
        }
    }
    /// Declared retained-buffer charge; None for a legacy/unbudgeted row.
    pub const fn buffer_budget(&self) -> Option<usize> {
        self.buffered_octets
    }
    /// Original transport. Explicit adapter recovery cannot revive a stopped connection row.
    pub const fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }
    /// Inspect transport state; no received event outlives the group's exclusive borrow.
    pub const fn stream(&self) -> &S {
        &self.stream
    }
    /// Whether the row remains eligible for bounded I/O.
    pub const fn is_running(&self) -> bool {
        self.running
    }
    /// An upper event awaits application handling; only existing TX may drain in this state.
    pub const fn event_pending(&self) -> bool {
        self.waiting
    }
    /// Explicitly acknowledge handling of the previous event. Does not dispatch, accept an
    /// association, authorize an operation or retry a callback. Inspect/handle it first through
    /// the original runner. Returns false when no event was pending or the row has stopped.
    pub fn acknowledge_event(&mut self) -> bool {
        if !self.running || !self.waiting {
            return false;
        }
        self.waiting = false;
        true
    }
    /// Disable polling, retaining all original transport/protocol/pending-operation resources.
    /// Shutdown, uncertain-outcome accounting and application cleanup remain explicit.
    pub fn stop(&mut self) {
        self.running = false;
    }
    /// Recover original owners without an implicit replay, shutdown, discard or reset.
    pub fn into_parts(self) -> (R, S) {
        (self.endpoint, self.stream)
    }
}

/// Legacy raw-runner specialization of the same endpoint connection.
pub type CallerMmsConnection<'policy, 'memory, S> =
    CallerMmsEndpointConnection<BorrowedMmsRunner<'policy, 'memory>, S>;
impl<'policy, 'memory, S> CallerMmsConnection<'policy, 'memory, S> {
    /// Original raw runner; retained legacy accessor.
    pub const fn runner_mut(&mut self) -> &mut BorrowedMmsRunner<'policy, 'memory> {
        &mut self.endpoint
    }
    /// Original raw runner; retained legacy accessor.
    pub const fn runner(&self) -> &BorrowedMmsRunner<'policy, 'memory> {
        &self.endpoint
    }
}

/// Permanent group stop before selecting another participant. Individual backend/protocol
/// failures are returned in an indexed turn and stop only that original connection row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsGroupStop {
    /// The caller or immutable group deadline/cancellation stopped admission.
    Context(OperationStop),
    /// Shared monotonic clock regressed; no further I/O is admitted by this group.
    Clock,
    /// Current membership exceeded its fixed admission policy; no further I/O is admitted.
    Admission(AdmissionError),
}
impl core::fmt::Display for CallerMmsGroupStop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Context(error) => error.fmt(f),
            Self::Admission(error) => error.fmt(f),
            Self::Clock => f.write_str("MMS group clock regressed"),
        }
    }
}
impl core::error::Error for CallerMmsGroupStop {}

/// Exactly one original participant's result. No implicit formatting of received process
/// values, original backend diagnostics or credentials is supplied.
pub struct CallerMmsGroupTurn<'a, E> {
    /// Original fixed slice index, also on a participant's failure.
    pub connection: usize,
    /// Original bounded runner result; no invocation IDs or payloads are remapped.
    pub result: Result<CallerMmsPollTurn<'a>, CallerMmsPollError<E>>,
}

/// Borrowed fixed membership, round-robin admission and immutable group deadline, without heap.
/// Each poll visits at most the slice length to select one running row, then performs at most
/// one original TX and RX attempt. WouldBlock, pending application decisions and per-row errors
/// cannot monopolize another row's turn. Promptly returning adapters remain a requirement.
/// This does not provide a listener, shared service ownership, realtime guarantees or fair
/// physical/kernel queues. Budgeted construction validates declared charges before I/O;
/// listener admission, physical storage qualification and connection recovery stay explicit.
pub struct CallerMmsEndpointGroup<'rows, R, S> {
    connections: &'rows mut [CallerMmsEndpointConnection<R, S>],
    schedule: CallerMmsGroupSchedule,
}
/// Legacy raw-runner specialization of the same fair group.
pub type CallerMmsPollGroup<'rows, 'policy, 'memory, S> =
    CallerMmsEndpointGroup<'rows, BorrowedMmsRunner<'policy, 'memory>, S>;
impl<'rows, R: CallerMmsPollEndpoint, S: ByteStream> CallerMmsEndpointGroup<'rows, R, S> {
    /// Borrow fixed caller storage; an empty slice is supported and produces no turns.
    /// Does not change runner/stream state or make any adapter call.
    pub const fn new(
        connections: &'rows mut [CallerMmsEndpointConnection<R, S>],
        deadline_ms: u64,
    ) -> Self {
        let schedule = CallerMmsGroupSchedule::new(connections.len(), deadline_ms);
        Self {
            connections,
            schedule,
        }
    }
    /// Atomically admit the complete fixed membership against connection/handshake/byte limits.
    /// Every row must have an explicit positive buffer charge; stopped rows still retain owners
    /// and consume capacity. Starting/Requested phases consume handshake capacity.
    /// # Errors
    /// Invalid limits/unknown charge, overflow or any exceeded quota. No owner or I/O is changed.
    pub fn try_with_limits(
        connections: &'rows mut [CallerMmsEndpointConnection<R, S>],
        deadline_ms: u64,
        limits: AdmissionLimits,
    ) -> Result<Self, AdmissionError> {
        check_limits(connections, limits)?;
        let mut group = Self::new(connections, deadline_ms);
        group.schedule = CallerMmsGroupSchedule::with_limits(
            group.connections.len(),
            deadline_ms,
            limits,
            snapshot(group.connections)?,
        )?;
        Ok(group)
    }
    /// Coherent local accounting from current original phases and declared retained charges.
    /// Includes stopped rows until their owners are explicitly returned/removed/replaced.
    /// # Errors
    /// An unbudgeted row or byte-total overflow; unknown storage is never reported as zero.
    pub fn admission_snapshot(&self) -> Result<AdmissionSnapshot, AdmissionError> {
        snapshot(self.connections)
    }
    /// Original row for explicit application handling or owner replacement. Access does not
    /// clear a pending event, reset deadlines, revive a failure or transfer invocation authority.
    pub fn connection_mut(
        &mut self,
        index: usize,
    ) -> Option<&mut CallerMmsEndpointConnection<R, S>> {
        self.connections.get_mut(index)
    }
    /// Immutable original rows; source identities and negotiated limits stay per runner.
    pub fn connections(&self) -> &[CallerMmsEndpointConnection<R, S>] {
        self.connections
    }
    /// Return original owners after a group stop; no outstanding operation is silently retired.
    pub fn into_connections(self) -> &'rows mut [CallerMmsEndpointConnection<R, S>] {
        self.connections
    }
    /// Poll one participant, rotating even on WouldBlock or failure. Every returned upper event
    /// pauses further receive/processing on its row until explicit acknowledge_event. Accepted
    /// TX may still drain. Backend/protocol failure or EOF disables that row without resetting
    /// any invocation, saved response or operation deadline. Replace the original owners explicitly
    /// for recovery; a fresh row does not automatically replay uncertain work.
    /// # Errors
    /// Sticky group deadline/cancellation or shared clock regression, before any new I/O.
    pub fn poll_next(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<Option<CallerMmsGroupTurn<'_, S::Error>>, CallerMmsGroupStop> {
        let context = context.capped_at(self.schedule.deadline_ms());
        let Some(index) = self.schedule.select(
            context,
            || snapshot(self.connections),
            |i| self.connections[i].running,
        )?
        else {
            return Ok(None);
        };
        Ok(Some(poll_row(&mut self.connections[index], index, context)))
    }
}

// Fixed and listener groups retain the same original event, TX and failure handling.
fn poll_row<'a, R: CallerMmsPollEndpoint, S: ByteStream>(
    row: &'a mut CallerMmsEndpointConnection<R, S>,
    index: usize,
    context: OperationContext<'_>,
) -> CallerMmsGroupTurn<'a, S::Error> {
    let context = context.capped_at(row.deadline_ms);
    let result = if row.waiting {
        let saved_reply = row.endpoint.has_saved_reply();
        row.endpoint
            .drain_endpoint(&mut row.stream, context)
            .map(|transmit| CallerMmsPollTurn {
                io: CallerMmsIoProgress {
                    transmit,
                    receive: None,
                    saved_reply,
                },
                event: None,
            })
    } else {
        row.endpoint.poll_endpoint(&mut row.stream, context)
    };
    match &result {
        Ok(turn) => {
            row.waiting |= turn.event.is_some();
            if turn.io.receive == Some(TpktReceiveStatus::EndOfStream) {
                row.running = false;
            }
        }
        Err(_) => row.running = false,
    }
    CallerMmsGroupTurn {
        connection: index,
        result,
    }
}
