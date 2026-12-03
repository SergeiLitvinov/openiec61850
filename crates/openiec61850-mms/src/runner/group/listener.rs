//! Listener admission into caller-owned sparse slots, sharing the original row poll path.
use super::{
    AdmissionError, AdmissionLimits, AdmissionSnapshot, ByteStream, CallerMmsEndpointConnection,
    CallerMmsGroupSchedule, CallerMmsGroupStop, CallerMmsGroupTurn, CallerMmsPollEndpoint,
    OperationContext, OperationStop, admission::snapshot_iter, poll_row,
};
use core::{error::Error, fmt};
use openiec61850_platform::{AcceptStatus, ByteListener, PeerMetadata};

/// One bounded listener turn. Configuration refusal returns the accepted stream explicitly.
/// Such a stream is outside the group: the caller must close or account for it before retrying.
pub enum CallerMmsListenStatus<S, C> {
    /// Slot containing the original new endpoint/transport pair. An index is local routing
    /// metadata, not an association identity or a durable token across detach/reuse.
    Accepted(usize),
    /// No ready transport; no endpoint factory was called and no slot was changed.
    WouldBlock,
    /// No slot was changed. The caller retains cleanup responsibility for this exact stream.
    ConfigureFailed {
        /// Original application error; never formatted by the group.
        error: C,
        /// Original accepted transport; not implicitly shut down or dropped by the group.
        stream: S,
    },
}

/// Listener refusal before configuration; only a transport failure has called the listener.
pub enum CallerMmsListenError<E> {
    /// Quota/capacity refusal. The group remains usable after explicit owner removal.
    Admission(AdmissionError),
    /// Permanent group clock/deadline/cancellation stop.
    Stopped(CallerMmsGroupStop),
    /// The proposed member's deadline has elapsed. Existing group members remain usable.
    MemberStopped(OperationStop),
    /// Original listener error; existing members remain eligible for polling.
    Transport(E),
}
impl<E> fmt::Debug for CallerMmsListenError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => f.debug_tuple("Admission").field(error).finish(),
            Self::Stopped(error) => f.debug_tuple("Stopped").field(error).finish(),
            Self::MemberStopped(error) => f.debug_tuple("MemberStopped").field(error).finish(),
            Self::Transport(_) => f.write_str("Transport([REDACTED])"),
        }
    }
}
impl<E> fmt::Display for CallerMmsListenError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => error.fmt(f),
            Self::Stopped(error) => error.fmt(f),
            Self::MemberStopped(error) => error.fmt(f),
            Self::Transport(_) => f.write_str("MMS listener transport failure"),
        }
    }
}
impl<E: Error + 'static> Error for CallerMmsListenError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Admission(error) => Some(error),
            Self::Stopped(error) => Some(error),
            Self::MemberStopped(error) => Some(error),
            Self::Transport(error) => Some(error),
        }
    }
}

/// Allocation-free listener deployment over sparse, caller-initialized `Option` slots.
/// Uses the same scheduler and original bounded row polling as the fixed Rust group.
/// The listener is borrowed per turn; OS, TLS/IP, policy, buffers and shutdown stay external.
/// Every resident owner, including a stopped row, remains charged until explicit detach.
/// Callers alternate bounded accept/poll turns to prevent an accept backlog starving peers.
/// Factories and backend callbacks must themselves return promptly and meet the desired
/// allocation policy. Local addresses/slot indexes do not authenticate a peer or admit AARQ.
pub struct CallerMmsListenerGroup<'slots, R, S> {
    slots: &'slots mut [Option<CallerMmsEndpointConnection<R, S>>],
    schedule: CallerMmsGroupSchedule,
    limits: AdmissionLimits,
}
impl<'slots, R: CallerMmsPollEndpoint, S: ByteStream> CallerMmsListenerGroup<'slots, R, S> {
    /// Borrow empty and/or original prepopulated slots after atomic budget validation.
    /// Failure changes no slot, endpoint, transport or listener.
    /// # Errors
    /// Invalid limits, unknown/zero charges, overflow or exceeded resident budget.
    pub fn try_new(
        slots: &'slots mut [Option<CallerMmsEndpointConnection<R, S>>],
        deadline_ms: u64,
        limits: AdmissionLimits,
    ) -> Result<Self, AdmissionError> {
        let usage = snapshot_iter(slots.iter().flatten())?;
        let schedule =
            CallerMmsGroupSchedule::with_limits(slots.len(), deadline_ms, limits, usage)?;
        Ok(Self {
            slots,
            schedule,
            limits,
        })
    }

    /// Current coherent resident accounting from original owners, including stopped rows.
    /// # Errors
    /// An original row has no positive declared charge, or aggregate bytes overflow.
    pub fn admission_snapshot(&self) -> Result<AdmissionSnapshot, AdmissionError> {
        snapshot_iter(self.slots.iter().flatten())
    }

    /// Original row for application AARQ decisions, typed response handling and cleanup.
    /// Access does not acknowledge events, revive failed rows or authorize a source.
    pub fn connection_mut(
        &mut self,
        index: usize,
    ) -> Option<&mut CallerMmsEndpointConnection<R, S>> {
        self.slots.get_mut(index)?.as_mut()
    }

    /// Return the exact original owner pair even after a permanent group stop.
    /// No shutdown, operation retirement or automatic replay occurs; all are caller decisions.
    pub fn detach(&mut self, index: usize) -> Option<CallerMmsEndpointConnection<R, S>> {
        self.slots.get_mut(index)?.take()
    }

    /// Return the same caller slot storage with all still-resident original owners intact.
    pub fn into_slots(self) -> &'slots mut [Option<CallerMmsEndpointConnection<R, S>>] {
        self.slots
    }

    /// Preflight one slot, connection, handshake and positive buffer charge, then attempt one
    /// original nonblocking accept. The factory sees transport metadata only after acceptance;
    /// it constructs the original endpoint in caller-provided storage, without an I/O poll.
    /// A conservative handshake reservation is checked even if the factory returns an already
    /// associated endpoint. Admission refusal changes no slot, fair cursor or observed clock.
    /// A successful accept stores the pair; it never accepts an MMS association automatically.
    /// # Errors
    /// Capacity/quota, sticky group stop, expired member deadline or original listener failure.
    pub fn try_accept<L: ByteListener<Stream = S>, C>(
        &mut self,
        listener: &L,
        context: OperationContext<'_>,
        deadline_ms: u64,
        buffered_octets: usize,
        configure: impl FnOnce(PeerMetadata) -> Result<R, C>,
    ) -> Result<CallerMmsListenStatus<S, C>, CallerMmsListenError<L::Error>> {
        let index = self
            .preflight(buffered_octets)
            .map_err(CallerMmsListenError::Admission)?;
        self.schedule
            .checkpoint(context)
            .map_err(CallerMmsListenError::Stopped)?;
        context
            .capped_at(deadline_ms)
            .checkpoint()
            .map_err(CallerMmsListenError::MemberStopped)?;
        match listener.accept().map_err(CallerMmsListenError::Transport)? {
            AcceptStatus::WouldBlock => Ok(CallerMmsListenStatus::WouldBlock),
            AcceptStatus::Accepted(stream) => match configure(stream.peer_metadata()) {
                Ok(endpoint) => {
                    self.slots[index] = Some(CallerMmsEndpointConnection::with_buffer_budget(
                        endpoint,
                        stream,
                        deadline_ms,
                        buffered_octets,
                    ));
                    Ok(CallerMmsListenStatus::Accepted(index))
                }
                Err(error) => Ok(CallerMmsListenStatus::ConfigureFailed { error, stream }),
            },
        }
    }

    fn preflight(&self, buffered_octets: usize) -> Result<usize, AdmissionError> {
        if buffered_octets == 0 {
            return Err(AdmissionError::InvalidLimits);
        }
        let index = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(AdmissionError::ConnectionLimit)?;
        let mut usage = self.admission_snapshot()?;
        usage.connections = usage
            .connections
            .checked_add(1)
            .ok_or(AdmissionError::ConnectionLimit)?;
        usage.handshakes = usage
            .handshakes
            .checked_add(1)
            .ok_or(AdmissionError::HandshakeLimit)?;
        usage.buffered_octets = usage
            .buffered_octets
            .checked_add(buffered_octets)
            .ok_or(AdmissionError::BufferedOctetLimit)?;
        self.limits.check_usage(usage)?;
        Ok(index)
    }

    /// Select at most one original live row; empty slots and stopped rows cannot monopolize it.
    /// Uses the same pending-event backpressure, retained reply and error isolation as the fixed
    /// group. A slot remains charged after EOF/failure until explicit detach.
    /// # Errors
    /// Sticky deadline/cancellation/clock/admission stop before any new protocol I/O.
    pub fn poll_next(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<Option<CallerMmsGroupTurn<'_, S::Error>>, CallerMmsGroupStop> {
        let context = context.capped_at(self.schedule.deadline_ms());
        let slots = &mut *self.slots;
        let Some(index) = self.schedule.select(
            context,
            || snapshot_iter(slots.iter().flatten()),
            |i| {
                slots[i]
                    .as_ref()
                    .is_some_and(CallerMmsEndpointConnection::is_running)
            },
        )?
        else {
            return Ok(None);
        };
        // Selection observes this same exclusively borrowed sparse slice.
        Ok(slots[index]
            .as_mut()
            .map(|row| poll_row(row, index, context)))
    }
}
