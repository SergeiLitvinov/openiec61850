//! Bounded scheduling and ownership for shared-model MMS server connections.
//!
//! Standard baseline: ISO 9506-1/-2:2003 Ed.2;
//! IEC 61850-8-1:2011+A1:2020 Ed.2.1. Verification: `PROVISIONAL`.

use crate::authorization::{AuthorizationPolicy, AuthorizationSubject};
use crate::fixed_connection::FixedConnectionError;
use crate::fixed_model::{FixedMmsModel, FixedModelError, JournalHistoryRequest};
use crate::report_control::AssociationId;
use alloc::collections::VecDeque;
use core::fmt;
use core::num::NonZeroUsize;
use openiec61850_mms::connection::{
    MmsAcceptError, MmsAcceptStatus, MmsConnection, MmsListener, MmsPumpStatus, MmsShutdownStatus,
};
use openiec61850_mms::journal::BorrowedLogHistorySnapshot;
use openiec61850_mms::runner::MmsRunner;
use openiec61850_platform::{
    AdmissionController, ByteListener, ByteStream, OperationContext, OperationStop, PeerMetadata,
};

/// Identity unique within one connection set, never reused by that set.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ServerConnectionId(u64);

impl ServerConnectionId {
    /// Data-set owner used by unsecured polling; unique within this set only.
    pub const fn association_id(self) -> AssociationId {
        AssociationId(self.0)
    }
}

/// Failure to retain an accepted connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionInsertError {
    /// Cooperative shutdown has started; this set cannot resume accepting.
    ShuttingDown,
    /// Configured connection count reached.
    Full,
    /// All identities have been used; identities never wrap.
    IdentityExhausted,
}

impl fmt::Display for ConnectionInsertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ShuttingDown => "server connection set is shutting down",
            Self::Full => "server connection set is full",
            Self::IdentityExhausted => "server connection identities exhausted",
        })
    }
}
impl core::error::Error for ConnectionInsertError {}

/// Why one connection was removed and its owned admission permit released.
#[derive(Debug)]
pub enum ConnectionClosed<E> {
    /// The shared shutdown deadline elapsed; remaining output was discarded.
    ShutdownDeadlineElapsed,
    /// Peer EOF and all queued output drained, followed by local write shutdown.
    EndOfStream,
    /// Application's absolute per-peer deadline elapsed; queued output was discarded.
    DeadlineElapsed,
    /// Peer transport, protocol or dispatch failed; queued output was discarded.
    Failed(FixedConnectionError<E>),
}

/// Result of one admission-aware accept attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerAccept {
    /// One accepted connection is now owned by this set.
    Accepted(ServerConnectionId),
    /// No peer was ready at the listener.
    WouldBlock,
    /// The listener was not polled because the set cannot retain another connection.
    NotAccepting(ConnectionInsertError),
}

/// Observable cooperative shutdown state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerShutdown {
    /// New connections may be retained, subject to limits.
    Running,
    /// Existing connections continue until removal or the absolute shutdown deadline.
    Draining {
        /// Absolute monotonic deadline in milliseconds.
        deadline_ms: u64,
    },
    /// Shutdown was requested and no connections remain owned by the set.
    Stopped,
}

/// One scheduling turn, always identifying the affected connection.
#[derive(Debug)]
pub enum ServerPoll<E> {
    /// No connections are retained.
    Empty,
    /// The connection remains in the set; upper events require application decisions.
    Active {
        /// Connection that received this turn.
        id: ServerConnectionId,
        /// Result of one bounded pump.
        status: MmsPumpStatus,
    },
    /// The connection and its dynamic data sets were removed; other owners survive.
    Closed {
        /// Removed connection identity.
        id: ServerConnectionId,
        /// Terminal condition for application cleanup and logging.
        reason: ConnectionClosed<E>,
    },
}

struct Entry<S> {
    id: ServerConnectionId,
    connection: MmsConnection<S>,
    deadline_ms: u64,
    association: Option<AssociationId>,
}

/// Owns a bounded set of connections served round-robin against a caller-owned model.
///
/// One poll services at most one peer, including when it is idle or expired. This
/// type creates no listeners, threads or timers. Use listener admission quotas for
/// aggregate buffers and incomplete handshakes before insertion. The application
/// handles association/release events via [`Self::connection_mut`], supplies trusted
/// authorization subjects, and consumes `Closed` events to clean up external state.
/// Polling removes dynamic data sets for the cached owner on every terminal path.
/// Always poll a set against the same model, with unique stable association owners;
/// use one set per model for unsecured polling. Dropping the set cannot clean up a
/// borrowed model: use `close` or poll cooperative shutdown to completion first.
/// Deadlines are absolute milliseconds in the same monotonic domain as polling;
/// they are not automatically renewed by peer traffic. Dropping the set is abrupt
/// shutdown, not an ACSE release or a graceful whole-server shutdown operation.
pub struct MmsServerConnections<S> {
    entries: VecDeque<Entry<S>>,
    maximum: NonZeroUsize,
    next_id: Option<u64>,
    shutdown_deadline_ms: Option<u64>,
}

impl<S: ByteStream> MmsServerConnections<S> {
    /// Creates an empty set without preallocating the maximum connection count.
    pub fn new(maximum: NonZeroUsize) -> Self {
        Self {
            entries: VecDeque::new(),
            maximum,
            next_id: Some(1),
            shutdown_deadline_ms: None,
        }
    }

    /// Returns the current connection count.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Stops admitting peers and starts a bounded cooperative drain, without I/O.
    ///
    /// Existing associations continue service and client-initiated release under
    /// the application's normal policy. No server-side ACSE release is invented.
    /// Repeated calls can only shorten the absolute deadline, never extend it.
    /// Continue polling with a live operation context: after expiry each poll
    /// removes at most one remaining peer and reports `ShutdownDeadlineElapsed`.
    /// Cancellation pauses this work; it does not override ownership or deadlines.
    /// Close/drop the caller-owned listener to stop its OS backlog as well.
    pub fn begin_shutdown(&mut self, deadline_ms: u64) {
        self.shutdown_deadline_ms = Some(
            self.shutdown_deadline_ms
                .map_or(deadline_ms, |previous| previous.min(deadline_ms)),
        );
    }

    /// Returns shutdown state; `Stopped` means no peers remain in this set.
    /// Connections explicitly transferred by `remove` remain the caller's responsibility.
    pub fn shutdown_state(&self) -> ServerShutdown {
        match self.shutdown_deadline_ms {
            None => ServerShutdown::Running,
            Some(_) if self.is_empty() => ServerShutdown::Stopped,
            Some(deadline_ms) => ServerShutdown::Draining { deadline_ms },
        }
    }

    fn insertion_error(&self) -> Option<ConnectionInsertError> {
        if self.shutdown_deadline_ms.is_some() {
            Some(ConnectionInsertError::ShuttingDown)
        } else if self.entries.len() == self.maximum.get() {
            Some(ConnectionInsertError::Full)
        } else if self.next_id.is_none() {
            Some(ConnectionInsertError::IdentityExhausted)
        } else {
            None
        }
    }

    /// Accepts at most one peer with listener admission quotas and set capacity checks.
    ///
    /// A full/stopping set does not poll the listener or invoke `configure`.
    /// Admission reserves caller-declared buffer bytes before runner construction;
    /// the retained connection owns the permit. `deadline_ms` is the new peer's
    /// absolute application deadline, independent of the set's shutdown deadline.
    /// The caller still owns the listener and association acceptance decisions.
    ///
    /// # Errors
    ///
    /// Returns transport, admission or runner factory errors. Failed accepted
    /// connections are dropped by the listener; existing peers remain unchanged.
    pub fn accept_with<L, F, C>(
        &mut self,
        listener: &MmsListener<L>,
        admission: &AdmissionController,
        buffered_octets: usize,
        deadline_ms: u64,
        configure: F,
    ) -> Result<ServerAccept, MmsAcceptError<L::Error, C>>
    where
        L: ByteListener<Stream = S>,
        F: FnOnce(PeerMetadata) -> Result<MmsRunner, C>,
    {
        if let Some(error) = self.insertion_error() {
            return Ok(ServerAccept::NotAccepting(error));
        }
        match listener.accept_with_admission(admission, buffered_octets, configure)? {
            MmsAcceptStatus::WouldBlock => Ok(ServerAccept::WouldBlock),
            MmsAcceptStatus::Accepted(connection) => {
                // Exclusive access to the set keeps insertion eligibility unchanged.
                match self.insert(*connection, deadline_ms) {
                    Ok(id) => Ok(ServerAccept::Accepted(id)),
                    Err(error) => Ok(ServerAccept::NotAccepting(error)),
                }
            }
        }
    }

    /// Retains a connection with an application-selected absolute lifetime deadline.
    ///
    /// # Errors
    ///
    /// Returns a capacity/identity error. On failure the supplied connection is
    /// dropped (including any queued bytes and admission permit), not retained.
    pub fn insert(
        &mut self,
        connection: MmsConnection<S>,
        deadline_ms: u64,
    ) -> Result<ServerConnectionId, ConnectionInsertError> {
        if let Some(error) = self.insertion_error() {
            return Err(error);
        }
        let value = self
            .next_id
            .ok_or(ConnectionInsertError::IdentityExhausted)?;
        self.next_id = value.checked_add(1);
        let id = ServerConnectionId(value);
        self.entries.push_back(Entry {
            id,
            connection,
            deadline_ms,
            association: None,
        });
        Ok(id)
    }

    /// Looks up a retained connection for explicit association/release/shutdown decisions.
    /// Lookup is linear in the bounded connection count. Removed identities never match a new peer.
    pub fn connection_mut(&mut self, id: ServerConnectionId) -> Option<&mut MmsConnection<S>> {
        self.entries
            .iter_mut()
            .find(|entry| entry.id == id)
            .map(|entry| &mut entry.connection)
    }

    /// Capture authorized journal history for a live association owned by this set.
    /// Use the current trusted subject and the same model, policy and monotonic clock
    /// used for polling. The local owner check does not authenticate the remote peer.
    /// # Errors
    /// Removed, expired, inactive or mismatched connection, or model/policy refusal.
    pub fn journal_history_snapshot_authorized<'a, P: AuthorizationPolicy + ?Sized>(
        &mut self,
        id: ServerConnectionId,
        model: &FixedMmsModel,
        request: JournalHistoryRequest<'a>,
        subject: AuthorizationSubject<'_>,
        policy: &P,
    ) -> Result<BorrowedLogHistorySnapshot<'a>, FixedModelError> {
        let (owner, _) = self
            .live_association(id, request.observed_at_ms)
            .ok_or(FixedModelError::AccessDenied)?;
        if owner != subject.association {
            return Err(FixedModelError::AccessDenied);
        }
        model.journal_history_snapshot_authorized(request, subject, policy)
    }

    /// Borrow the transport and cached owner of a service-ready connection before
    /// its connection and shutdown deadlines. Use the same clock as polling.
    pub fn live_association(
        &mut self,
        id: ServerConnectionId,
        now_ms: u64,
    ) -> Option<(AssociationId, &S)> {
        let entry = self.entries.iter_mut().find(|entry| entry.id == id)?;
        if now_ms >= entry.deadline_ms
            || self
                .shutdown_deadline_ms
                .is_some_and(|deadline| now_ms >= deadline)
            || !entry.connection.runner_mut().server_services_ready()
        {
            return None;
        }
        Some((entry.association?, entry.connection.stream()))
    }

    /// Changes a retained peer's absolute deadline, for example after association acceptance.
    /// Returns false for an unknown or removed identity. No traffic-triggered renewal is implied.
    pub fn set_deadline(&mut self, id: ServerConnectionId, deadline_ms: u64) -> bool {
        let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == id) else {
            return false;
        };
        entry.deadline_ms = deadline_ms;
        true
    }

    /// Removes one peer, transferring ownership without dropping queued bytes or its permit.
    /// The caller assumes data-set cleanup as well as draining/dropping the connection.
    /// Use `close` to drop a peer with automatic model cleanup.
    pub fn remove(&mut self, id: ServerConnectionId) -> Option<MmsConnection<S>> {
        let position = self.entries.iter().position(|entry| entry.id == id)?;
        self.entries.remove(position).map(|entry| entry.connection)
    }

    /// Services one peer without authorization; intended for isolated deployments only.
    ///
    /// # Errors
    ///
    /// Returns global cancellation/deadline stops without removing connections.
    /// Peer-specific failures and lifetime expiry are returned as `Closed` outcomes.
    pub fn poll_unsecured(
        &mut self,
        model: &mut FixedMmsModel,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<ServerPoll<S::Error>, OperationStop> {
        self.poll_with(model, context, now_ms, |entry, model| {
            let owner = entry.id.association_id();
            if entry.association.is_some_and(|previous| previous != owner) {
                return Err(FixedConnectionError::AssociationChanged);
            }
            entry.association = Some(owner);
            model.pump_connection_association(&mut entry.connection, context, now_ms, owner)
        })
    }

    /// Services one peer with the current subject resolved for that exact identity.
    /// The resolver must use trusted application state; this set does not authenticate peers.
    /// It is invoked once for the selected live peer, never for expired/absent peers.
    /// The association ID is bound on the first poll and must remain stable; changing
    /// it closes the peer and cleans up the original owner before dispatch.
    ///
    /// # Errors
    ///
    /// Returns global cancellation/deadline stops without removing connections.
    /// Peer-specific failures and lifetime expiry are returned as `Closed` outcomes.
    pub fn poll_authorized<'a, P: AuthorizationPolicy + ?Sized>(
        &mut self,
        model: &mut FixedMmsModel,
        context: OperationContext<'_>,
        now_ms: u64,
        subject: impl FnOnce(ServerConnectionId) -> AuthorizationSubject<'a>,
        policy: &P,
    ) -> Result<ServerPoll<S::Error>, OperationStop> {
        self.poll_with(model, context, now_ms, |entry, model| {
            let subject = subject(entry.id);
            if entry
                .association
                .is_some_and(|previous| previous != subject.association)
            {
                return Err(FixedConnectionError::AssociationChanged);
            }
            entry.association = Some(subject.association);
            model.pump_connection_authorized(
                &mut entry.connection,
                context,
                now_ms,
                subject,
                policy,
            )
        })
    }

    fn cleanup(model: &mut FixedMmsModel, entry: &Entry<S>) {
        if let Some(owner) = entry.association {
            model.disconnect(owner);
        }
    }

    /// Drops one peer and removes its dynamic data sets without draining output.
    /// Returns false if the peer is no longer retained.
    pub fn close(&mut self, id: ServerConnectionId, model: &mut FixedMmsModel) -> bool {
        let Some(position) = self.entries.iter().position(|entry| entry.id == id) else {
            return false;
        };
        if let Some(entry) = self.entries.remove(position) {
            Self::cleanup(model, &entry);
        }
        true
    }

    fn poll_with(
        &mut self,
        model: &mut FixedMmsModel,
        context: OperationContext<'_>,
        now_ms: u64,
        pump: impl FnOnce(
            &mut Entry<S>,
            &mut FixedMmsModel,
        ) -> Result<MmsPumpStatus, FixedConnectionError<S::Error>>,
    ) -> Result<ServerPoll<S::Error>, OperationStop> {
        context.checkpoint()?;
        let Some(mut entry) = self.entries.pop_front() else {
            return Ok(ServerPoll::Empty);
        };
        let id = entry.id;
        if self
            .shutdown_deadline_ms
            .is_some_and(|deadline| now_ms >= deadline)
        {
            Self::cleanup(model, &entry);
            return Ok(ServerPoll::Closed {
                id,
                reason: ConnectionClosed::ShutdownDeadlineElapsed,
            });
        }
        if now_ms >= entry.deadline_ms {
            Self::cleanup(model, &entry);
            return Ok(ServerPoll::Closed {
                id,
                reason: ConnectionClosed::DeadlineElapsed,
            });
        }
        let result = match pump(&mut entry, model) {
            Ok(MmsPumpStatus::EndOfStream) => match entry.connection.shutdown_write() {
                Ok(MmsShutdownStatus::Shutdown) => {
                    Self::cleanup(model, &entry);
                    return Ok(ServerPoll::Closed {
                        id,
                        reason: ConnectionClosed::EndOfStream,
                    });
                }
                Ok(MmsShutdownStatus::Draining { .. }) => Ok(MmsPumpStatus::Progress),
                Err(error) => Err(FixedConnectionError::Connection(error)),
            },
            result => result,
        };
        match result {
            Ok(status) => {
                self.entries.push_back(entry);
                Ok(ServerPoll::Active { id, status })
            }
            Err(error) => {
                if let FixedConnectionError::Connection(ref connection_error) = error
                    && let Some(stop) = connection_error.operation_stop()
                {
                    self.entries.push_front(entry);
                    return Err(stop);
                }
                Self::cleanup(model, &entry);
                Ok(ServerPoll::Closed {
                    id,
                    reason: ConnectionClosed::Failed(error),
                })
            }
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests;
