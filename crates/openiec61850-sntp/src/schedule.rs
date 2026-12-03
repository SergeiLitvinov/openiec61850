//! Explicit allocation-free recurring scheduling over one retained native SNTP client.
use crate::{Client, ClientError, ClientState, PollEvent, TimestampClock};
use openiec61850_platform::{
    Cancellation, DatagramPort, MonotonicClock, OperationContext, OperationStop,
};

/// Application scheduling policy, independent of remote KoD/cooldown admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduleLimits {
    /// Completion-to-next-query interval, at least 15000 ms; missed periods are not replayed.
    pub period_ms: u64,
    /// Fixed per-query timeout from admission, nonzero.
    pub timeout_ms: u64,
}
impl ScheduleLimits {
    /// Finite local scheduling bounds; native remote admission remains separate.
    pub const fn is_valid(self) -> bool {
        self.period_ms >= 15000 && self.timeout_ms != 0
    }
}
/// One scheduling action; no poll performs more than one datagram operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScheduleEvent {
    /// Scheduling is stopped; no clocks, cancellation or transport were sampled.
    Stopped,
    /// Retained earliest due time, including native cooldown.
    WaitingUntil(u64),
    /// Query admitted with its immutable absolute deadline; no packet sent in this poll.
    Started {
        /// Immutable absolute deadline retained until this query terminates.
        deadline_ms: u64,
    },
    /// One event from the existing SNTP protocol engine.
    Query(PollEvent),
}
/// Owns one client throughout start/stop cycles, preserving origin/cooldown/permanent denial.
/// Errors stop the schedule rather than automatically retrying. Restart is explicit;
/// no workers, clock discipline, allocations or independent packet implementation.
pub struct RecurringClient<P: DatagramPort> {
    client: Client<P>,
    limits: ScheduleLimits,
    running: bool,
    next_due: u64,
    deadline: Option<u64>,
}
impl<P: DatagramPort> RecurringClient<P> {
    /// Adopt an idle retained client, initially stopped, without I/O or clock sampling.
    /// # Errors
    /// Invalid schedule limits, active query or permanently disabled peer.
    pub fn new(client: Client<P>, limits: ScheduleLimits) -> Result<Self, ClientError<P::Error>> {
        if !limits.is_valid() {
            return Err(ClientError::Limits);
        }
        match client.state() {
            ClientState::Disabled => return Err(ClientError::Disabled),
            ClientState::Idle => {}
            _ => return Err(ClientError::Busy),
        }
        Ok(Self {
            client,
            limits,
            running: false,
            next_due: 0,
            deadline: None,
        })
    }
    /// Request recurring queries starting no earlier than an absolute monotonic time.
    /// Never resets native admission state or extends an already active deadline.
    /// # Errors
    /// Already running or permanently denied by the retained peer.
    pub fn start(&mut self, first_due_ms: u64) -> Result<(), ClientError<P::Error>> {
        if self.client.state() == ClientState::Disabled {
            return Err(ClientError::Disabled);
        }
        if self.running || self.client.state() != ClientState::Idle {
            return Err(ClientError::Busy);
        }
        self.next_due = first_due_ms.max(self.client.next_allowed_ms());
        self.running = true;
        Ok(())
    }
    /// Change local scheduling limits while stopped and idle, preserving peer/clock history.
    /// # Errors
    /// Invalid limits, running/active query or permanently denied peer.
    pub fn configure(&mut self, limits: ScheduleLimits) -> Result<(), ClientError<P::Error>> {
        if !limits.is_valid() {
            return Err(ClientError::Limits);
        }
        if self.client.state() == ClientState::Disabled {
            return Err(ClientError::Disabled);
        }
        if self.running || self.client.state() != ClientState::Idle {
            return Err(ClientError::Busy);
        }
        self.limits = limits;
        Ok(())
    }
    /// Borrow the retained manual engine only while recurring scheduling is stopped.
    /// Never replace it to circumvent remote policy. Manual query state is also checked
    /// by start/configure before recurring scheduling can resume.
    /// # Errors
    /// Running scheduling cannot be mixed with manual query admission/polling.
    pub fn manual_client(&mut self) -> Result<&mut Client<P>, ClientError<P::Error>> {
        if self.running {
            return Err(ClientError::Busy);
        }
        Ok(&mut self.client)
    }
    /// Immutable active query deadline; None while no recurring query is active.
    pub const fn deadline_ms(&self) -> Option<u64> {
        self.deadline
    }
    /// Earliest scheduled admission, including native cooldown; None while stopped/active.
    pub fn next_due_ms(&self) -> Option<u64> {
        (self.running && self.deadline.is_none())
            .then(|| self.next_due.max(self.client.next_allowed_ms()))
    }
    /// Stop scheduling and cancel only the outstanding query; remote policy is preserved.
    pub fn stop(&mut self) {
        self.running = false;
        self.deadline = None;
        self.client.cancel();
    }
    /// Whether the caller has enabled scheduling and no fatal error has stopped it.
    pub const fn is_running(&self) -> bool {
        self.running
    }
    /// Inspect retained protocol policy without obtaining mutable query access.
    pub const fn client(&self) -> &Client<P> {
        &self.client
    }
    /// Stop any query and return the same client with its remote policy intact.
    pub fn into_client(mut self) -> Client<P> {
        self.stop();
        self.client
    }
    /// Poll one scheduling/protocol action using the same clock domains and fixed peer.
    /// Query deadlines never renew on would-block/invalid/ignored packets. Successful
    /// completion schedules from completion time, skipping missed periods. DENY/RSTR
    /// stops scheduling. Completion-time overflow stops future scheduling but preserves
    /// the final event/sample. Explicit stop does not reset clock-regression history.
    /// # Errors
    /// Cancellation, clock regression, admission/deadline/transport failure or overflowing
    /// query deadline. Every error stops/cancels the query without clearing remote policy.
    pub fn poll(
        &mut self,
        monotonic: &impl MonotonicClock,
        timestamp: &impl TimestampClock,
        cancellation: &impl Cancellation,
    ) -> Result<ScheduleEvent, ClientError<P::Error>> {
        if !self.running {
            return Ok(ScheduleEvent::Stopped);
        }
        let result = self.poll_inner(monotonic, timestamp, cancellation);
        if result.is_err() {
            self.stop();
        }
        result
    }
    fn poll_inner(
        &mut self,
        monotonic: &impl MonotonicClock,
        timestamp: &impl TimestampClock,
        cancellation: &impl Cancellation,
    ) -> Result<ScheduleEvent, ClientError<P::Error>> {
        if cancellation.is_cancelled() {
            return Err(ClientError::Stopped(OperationStop::Cancelled));
        }
        let now = monotonic.now_ms();
        self.client.observe_monotonic(now)?;
        let Some(deadline) = self.deadline else {
            let due = self.next_due.max(self.client.next_allowed_ms());
            if now < due {
                return Ok(ScheduleEvent::WaitingUntil(due));
            }
            let deadline = now
                .checked_add(self.limits.timeout_ms)
                .ok_or(ClientError::Limits)?;
            self.client
                .begin(OperationContext::new(deadline, monotonic, cancellation))?;
            self.deadline = Some(deadline);
            return Ok(ScheduleEvent::Started {
                deadline_ms: deadline,
            });
        };
        let context = OperationContext::new(deadline, monotonic, cancellation);
        let event = self.client.poll(timestamp, context)?;
        if self.client.state() == ClientState::Idle || self.client.state() == ClientState::Disabled
        {
            self.deadline = None;
            let completion = self.client.checkpoint(context)?;
            if let Some(due) = completion.checked_add(self.limits.period_ms) {
                self.next_due = due;
            } else {
                self.running = false;
            }
            if self.client.state() == ClientState::Disabled {
                self.running = false;
            }
        }
        Ok(ScheduleEvent::Query(event))
    }
}
