//! Owned fixed/SCL-model MMS server lifecycle.
//!
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1.
//! Verification: PROVISIONAL. This profile uses the standard ACSE/MMS contexts
//! of MmsStackConfig. ACSE credentials are unsupported and rejected.

use crate::authorization::{AuthenticationEvidence, AuthorizationPolicy, AuthorizationSubject};
use crate::connection_set::{
    ConnectionClosed, MmsServerConnections, ServerAccept, ServerConnectionId, ServerPoll,
    ServerShutdown,
};
use crate::fixed_model::FixedMmsModel;
use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::string::String;
use core::{net::SocketAddr, num::NonZeroUsize};
use openiec61850_mms::connection::{MmsAcceptError, MmsListener};
use openiec61850_mms::runner::{MmsRunner, MmsRunnerError};
use openiec61850_platform::{
    AdmissionController, AdmissionError, AdmissionLimits, AdmissionSnapshot, ByteListener,
    ByteStream, OperationContext, OperationStop, PeerMetadata,
};

mod audit;
pub use audit::{ServerAuditEvent, ServerAuditKind};
mod lifecycle;
#[cfg(feature = "std")]
mod tcp;
#[cfg(feature = "std")]
pub use tcp::{FixedServerBindError, StdFixedMmsServer};
#[cfg(all(test, feature = "std"))]
mod tests;

/// Limits of the owned server; all durations are nonzero milliseconds.
#[derive(Clone, Copy, Debug)]
pub struct FixedServerLimits {
    /// Aggregate connection, handshake and declared buffer quotas.
    pub admission: AdmissionLimits,
    /// Reservation per accepted stream, including its configured protocol/TLS buffers.
    /// This is a caller-declared budget, not a measured allocator footprint.
    pub buffered_octets_per_connection: usize,
    /// Maximum time from accept to accepted MMS association.
    pub handshake_timeout_ms: u64,
    /// Maximum lifetime after successful association; traffic never renews it.
    pub association_timeout_ms: u64,
    /// Maximum time for Conclude/release/output drain/EOF, capped by lifetime.
    pub close_timeout_ms: u64,
}

impl FixedServerLimits {
    /// Checks quotas and durations without opening a listener.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.admission.is_valid()
            && self.buffered_octets_per_connection != 0
            && self.buffered_octets_per_connection <= self.admission.max_buffered_octets
            && self.handshake_timeout_ms != 0
            && self.association_timeout_ms != 0
            && self.close_timeout_ms != 0
    }
}

/// Owned, non-secret authenticated identity, fixed for one accepted association.
#[derive(Clone, Debug)]
pub struct ServerIdentity {
    principal: Option<String>,
    evidence: AuthenticationEvidence,
}

impl ServerIdentity {
    /// Explicit unauthenticated identity for deployments allowing unsecured access.
    #[must_use]
    pub const fn anonymous() -> Self {
        Self {
            principal: None,
            evidence: AuthenticationEvidence {
                acse: false,
                tls: false,
            },
        }
    }

    /// Binds an application-validated TLS principal, at most 256 UTF-8 bytes.
    /// The application must inspect the stream's validated channel metadata; a
    /// network address or a claimed name is not authentication evidence.
    #[must_use]
    pub fn authenticated_tls(principal: &str) -> Option<Self> {
        if principal.is_empty() || principal.len() > 256 || principal.chars().any(char::is_control)
        {
            return None;
        }
        Some(Self {
            principal: Some(principal.to_owned()),
            evidence: AuthenticationEvidence {
                acse: false,
                tls: true,
            },
        })
    }
}

/// Application configuration and policy. Authentication defaults to rejection.
///
/// Configure a responder using MmsStackConfig's standard contexts (ACSE 1, MMS 3,
/// BER). Its advertised services must match the supplied model. The server owns
/// handshake/release decisions and calls authorization through the fixed model
/// before protected service dispatch. This does not add other ACSI service families.
pub trait FixedServerApplication<S: ByteStream>: AuthorizationPolicy {
    /// Observe a fixed-size security event. Must not block, panic or grow an unbounded queue.
    /// Default discards events; deployments requiring retention must configure a bounded sink.
    /// Authentication/configuration callbacks establish identity and cannot themselves be
    /// subject to per-service authorization. All supported model dispatch uses an audited policy.
    fn security_event(&self, _event: ServerAuditEvent) {}

    /// Constructs one bounded responder after admission has reserved its budget.
    ///
    /// # Errors
    /// Returns invalid stack/proposal configuration; only this accepted stream is dropped.
    fn responder(&mut self, peer: PeerMetadata) -> Result<MmsRunner, MmsRunnerError<S::Error>>;

    /// Selects whether to refuse an authenticated serving peer's Conclude.
    /// None permits normal shutdown. Some(encoding) sends further-communication-required
    /// and preserves model ownership, quotas and the original lifetime deadline.
    /// Standard encoding is recommended; primitive-tag compatibility must be explicitly
    /// selected for a peer verified to require it. This callback must perform bounded work.
    fn conclude_refusal(
        &mut self,
        _id: ServerConnectionId,
        _identity: &ServerIdentity,
    ) -> Option<openiec61850_mms::error_pdu::ConcludeErrorEncoding> {
        None
    }

    /// Validates the exact accepted stream and binds its identity once.
    /// No mutable/raw transport is exposed by the facade. Returning None closes
    /// this peer. Unsupported ACSE credentials are rejected before this callback.
    fn authenticate(&mut self, _stream: &S) -> Option<ServerIdentity> {
        None
    }
}

/// Why the facade terminated one peer.
#[derive(Debug)]
pub enum FixedServerClose<E> {
    /// Scheduler's transport/protocol/dispatch/deadline result.
    Connection(ConnectionClosed<E>),
    /// Authentication, credentials or application context was not accepted.
    AssociationDenied,
    /// Peer explicitly aborted the association; no normal release is implied.
    PeerAbort {
        /// User or provider that originated the ACSE Abort.
        source: openiec61850_acse::AbortSource,
        /// Optional decoded reason, without secret authentication material.
        diagnostic: Option<openiec61850_acse::AbortDiagnostic>,
    },
    /// An upper-layer event was invalid for the current lifecycle state.
    UnexpectedEvent,
    /// Queueing a lifecycle response or finishing write shutdown failed.
    Lifecycle(openiec61850_mms::connection::MmsConnectionError<E>),
}

/// One bounded scheduling turn; no internal event backlog is accumulated.
#[derive(Debug)]
pub enum FixedServerEvent<L, E> {
    /// No work was ready, or one peer made bounded protocol progress.
    Idle,
    /// Stream retained under handshake quotas.
    Accepted(ServerConnectionId),
    /// Identity bound and successful association response queued.
    Associated(ServerConnectionId),
    /// Positive MMS Conclude queued; waiting for ACSE release.
    Concluding(ServerConnectionId),
    /// Conclude was refused; the peer continues with its original lifetime deadline.
    ConcludeRefused(ServerConnectionId),
    /// Positive ACSE release queued; draining and waiting for peer EOF.
    Releasing(ServerConnectionId),
    /// One peer removed; its model ownership and quotas have been cleaned up.
    Closed {
        /// Stable, never-reused identity.
        id: ServerConnectionId,
        /// True after a client release request was accepted and its response queued.
        release_requested: bool,
        /// Terminal condition, including unsuccessful drain/deadline failures.
        reason: FixedServerClose<E>,
    },
    /// Accept/admission/configuration failure; existing peers remain serviceable.
    AcceptFailed(MmsAcceptError<L, MmsRunnerError<E>>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Handshake,
    Serving,
    AwaitingRelease,
    Draining,
    WriteClosed,
}

struct Peer {
    identity: Option<ServerIdentity>,
    phase: Phase,
    deadline_ms: u64,
}

/// Owns listener, model, peers, admission and application policy.
///
/// Each poll alternates one accept attempt with one round-robin peer turn so an
/// accept flood cannot starve retained peers. All state is bounded by configured
/// quotas. No threads, clocks, reconnects or automatic request replay are created.
/// Dropping the server drops every stream and the model together. Global operation
/// stops preserve ownership; continue polling with a live context or drop explicitly.
/// Deadlines use the caller's monotonic millisecond domain; addition saturates.
///
/// begin_shutdown drops the listener immediately and permits existing clients to
/// finish until a non-extendable deadline. It does not initiate server-side ACSE
/// release. Successful release includes queued output draining, write shutdown and
/// peer EOF. Authentication denial closes the transport without sending AARE.
pub struct FixedMmsServer<L: ByteListener, A> {
    listener: Option<MmsListener<L>>,
    model: FixedMmsModel,
    connections: MmsServerConnections<L::Stream>,
    admission: AdmissionController,
    application: A,
    limits: FixedServerLimits,
    peers: BTreeMap<ServerConnectionId, Peer>,
    accept_turn: bool,
    audit_now: u64,
}

impl<L: ByteListener, A: FixedServerApplication<L::Stream>> FixedMmsServer<L, A> {
    /// Takes ownership of an already bound listener and model.
    ///
    /// # Errors
    /// Invalid quotas/durations drop the supplied listener and model without accepting.
    pub fn new(
        listener: MmsListener<L>,
        model: FixedMmsModel,
        application: A,
        limits: FixedServerLimits,
    ) -> Result<Self, AdmissionError> {
        if !limits.is_valid() {
            return Err(AdmissionError::InvalidLimits);
        }
        let maximum = NonZeroUsize::new(limits.admission.max_connections)
            .ok_or(AdmissionError::InvalidLimits)?;
        Ok(Self {
            listener: Some(listener),
            model,
            application,
            limits,
            connections: MmsServerConnections::new(maximum),
            admission: AdmissionController::new(limits.admission)?,
            peers: BTreeMap::new(),
            accept_turn: true,
            audit_now: 0,
        })
    }

    /// Address of the owned listener; absent after shutdown begins.
    pub fn local_address(&self) -> Option<SocketAddr> {
        self.listener.as_ref().and_then(MmsListener::local_address)
    }

    /// Read-only shared runtime model, including committed client updates.
    pub const fn model(&self) -> &FixedMmsModel {
        &self.model
    }

    /// Trusted owner access between bounded poll turns; model methods retain their validation.
    /// Use this for atomic updates, journal appends, explicit UTC, and declared model additions.
    pub fn model_mut(&mut self) -> &mut FixedMmsModel {
        &mut self.model
    }

    /// Update live process data from the trusted owning application, retaining schema checks.
    /// Remote service requests still require per-association authorization.
    /// # Errors
    /// Model/encoding failure; missing references and type mismatches return per-item failures.
    pub fn update_value(
        &mut self,
        selection: &openiec61850_mms::variable_access::VariableSpecification<'_>,
        value: &openiec61850_mms::data::Data<'_>,
    ) -> Result<openiec61850_mms::variable_access::WriteResult, crate::fixed_model::FixedModelError>
    {
        self.model.update_local(selection, value)
    }

    /// Complete an enhanced physical command through the live model and its outbound queue.
    /// # Errors
    /// Unknown command, correlation mismatch, invalid encoding or full notification slot.
    pub fn complete_control(
        &mut self,
        reference: &str,
        owner: crate::report_control::AssociationId,
        number: u8,
        termination: crate::control::CommandTermination,
    ) -> Result<(), crate::fixed_model::FixedModelError> {
        self.model
            .complete_control(reference, owner, number, termination)
    }

    /// Current application policy; identities remain fixed for existing peers.
    pub const fn application_mut(&mut self) -> &mut A {
        &mut self.application
    }

    /// Current reserved quotas.
    pub fn usage(&self) -> AdmissionSnapshot {
        self.admission.snapshot()
    }

    /// Whether this server is accepting, draining, or stopped.
    pub fn shutdown_state(&self) -> ServerShutdown {
        self.connections.shutdown_state()
    }

    /// Stops listening immediately; repeated calls may only shorten the deadline.
    pub fn begin_shutdown(&mut self, deadline_ms: u64) {
        drop(self.listener.take());
        self.connections.begin_shutdown(deadline_ms);
    }

    /// Performs one bounded accept or peer lifecycle turn.
    ///
    /// # Errors
    /// Global cancellation/deadline stops preserve the listener and peers without
    /// doing I/O. Peer errors are isolated Closed/AcceptFailed events.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<FixedServerEvent<L::Error, <L::Stream as ByteStream>::Error>, OperationStop> {
        context.checkpoint()?;
        self.audit_now = now_ms;
        self.model.set_time(now_ms);
        self.model.poll_logs_automatic(now_ms);
        if self.accept_turn && self.listener.is_some() {
            self.accept_turn = false;
            return Ok(self.accept(now_ms));
        }
        self.accept_turn = true;
        let peers = &self.peers;
        let outcome = self.connections.poll_authorized(
            &mut self.model,
            context,
            now_ms,
            |id| {
                let identity = peers.get(&id).and_then(|peer| peer.identity.as_ref());
                AuthorizationSubject {
                    association: id.association_id(),
                    principal: identity.and_then(|identity| identity.principal.as_deref()),
                    evidence: identity.map_or(AuthenticationEvidence::default(), |identity| {
                        identity.evidence
                    }),
                }
            },
            &audit::AuditedPolicy::<_, L::Stream> {
                application: &self.application,
                now: now_ms,
                stream: core::marker::PhantomData,
            },
        )?;
        Ok(match outcome {
            ServerPoll::Empty => FixedServerEvent::Idle,
            ServerPoll::Closed { id, reason } => {
                self.closed(id, FixedServerClose::Connection(reason))
            }
            ServerPoll::Active { id, status } => {
                let event = self.advance(id, status, now_ms);
                match &event {
                    FixedServerEvent::Associated(id) => self.audit(
                        Some(*id),
                        ServerAuditKind::Authenticated {
                            tls: self.peers[id]
                                .identity
                                .as_ref()
                                .is_some_and(|i| i.evidence.tls),
                        },
                    ),
                    FixedServerEvent::ConcludeRefused(id) => {
                        self.audit(Some(*id), ServerAuditKind::ConcludeRefused);
                    }
                    FixedServerEvent::Concluding(id) | FixedServerEvent::Releasing(id) => {
                        self.audit(Some(*id), ServerAuditKind::Closing);
                    }
                    _ => {}
                }
                event
            }
        })
    }

    fn accept(
        &mut self,
        now_ms: u64,
    ) -> FixedServerEvent<L::Error, <L::Stream as ByteStream>::Error> {
        let Some(listener) = &self.listener else {
            return FixedServerEvent::Idle;
        };
        let deadline_ms = now_ms.saturating_add(self.limits.handshake_timeout_ms);
        match self.connections.accept_with(
            listener,
            &self.admission,
            self.limits.buffered_octets_per_connection,
            deadline_ms,
            |peer| self.application.responder(peer),
        ) {
            Ok(ServerAccept::Accepted(id)) => {
                self.peers.insert(
                    id,
                    Peer {
                        identity: None,
                        phase: Phase::Handshake,
                        deadline_ms,
                    },
                );
                self.audit(Some(id), ServerAuditKind::Accepted);
                FixedServerEvent::Accepted(id)
            }
            Ok(ServerAccept::WouldBlock) => FixedServerEvent::Idle,
            Ok(ServerAccept::NotAccepting(_)) => {
                self.audit(None, ServerAuditKind::ResourceLimit);
                FixedServerEvent::Idle
            }
            Err(error) => {
                self.audit(
                    None,
                    if matches!(error, MmsAcceptError::Admission(_)) {
                        ServerAuditKind::ResourceLimit
                    } else {
                        ServerAuditKind::AcceptFailure
                    },
                );
                FixedServerEvent::AcceptFailed(error)
            }
        }
    }

    fn audit(&self, id: Option<ServerConnectionId>, kind: ServerAuditKind) {
        self.application.security_event(ServerAuditEvent {
            monotonic_ms: self.audit_now,
            association: id.map(ServerConnectionId::association_id),
            kind,
        });
    }

    #[allow(
        clippy::match_wildcard_for_single_variants,
        reason = "Fallback for other variants"
    )]
    fn closed(
        &mut self,
        id: ServerConnectionId,
        reason: FixedServerClose<<L::Stream as ByteStream>::Error>,
    ) -> FixedServerEvent<L::Error, <L::Stream as ByteStream>::Error> {
        let kind = match &reason {
            FixedServerClose::AssociationDenied => {
                self.model.track_record(
                    id.association_id(),
                    crate::service_tracking::TrackedService::Association,
                    "$association/associate",
                    crate::service_tracking::ServiceResult::Failure {
                        error_class: 7,
                        error_code: 3,
                    },
                );
                Some(ServerAuditKind::AuthenticationRejected)
            }
            FixedServerClose::PeerAbort { .. } => {
                self.model.track_record(
                    id.association_id(),
                    crate::service_tracking::TrackedService::Association,
                    "$association/abort",
                    crate::service_tracking::ServiceResult::Success,
                );
                None
            }
            FixedServerClose::Connection(
                ConnectionClosed::DeadlineElapsed | ConnectionClosed::ShutdownDeadlineElapsed,
            ) => Some(ServerAuditKind::DeadlineExpired),
            FixedServerClose::Connection(ConnectionClosed::Failed(_))
            | FixedServerClose::UnexpectedEvent
            | FixedServerClose::Lifecycle(_) => Some(ServerAuditKind::InputOrTransportFailure),
            _ => None,
        };
        if let Some(kind) = kind {
            self.audit(Some(id), kind);
        }
        self.connections.close(id, &mut self.model);
        let release_requested = self
            .peers
            .remove(&id)
            .is_some_and(|peer| matches!(peer.phase, Phase::Draining | Phase::WriteClosed));
        self.audit(Some(id), ServerAuditKind::Closed);
        FixedServerEvent::Closed {
            id,
            release_requested,
            reason,
        }
    }
}
