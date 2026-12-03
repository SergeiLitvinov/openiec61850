//! Fixed-size non-secret operational audit events. IEC 62351 profile: PROVISIONAL.

use super::FixedServerApplication;
use crate::authorization::{
    AuthorizationDecision, AuthorizationPolicy, AuthorizationRequest, AuthorizedService,
};
use crate::report_control::AssociationId;
use openiec61850_platform::ByteStream;

/// Structured audit reason, without credentials, payloads, object names or unbounded text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerAuditKind {
    /// Stream retained under admission quotas.
    Accepted,
    /// Authentication completed; false explicitly denotes an unsecured association.
    Authenticated {
        /// Whether TLS authentication evidence was bound.
        tls: bool,
    },
    /// Authentication or application context/credentials were rejected.
    AuthenticationRejected,
    /// A service policy decision, emitted before the protected operation executes.
    Authorization {
        /// Protected service family.
        service: AuthorizedService,
        /// Exact allow/deny decision.
        decision: AuthorizationDecision,
    },
    /// Quota prevented acceptance; the listener was not polled.
    ResourceLimit,
    /// Transport, framing or malformed protocol/dispatch input terminated a peer.
    InputOrTransportFailure,
    /// Original peer or shutdown deadline expired.
    DeadlineExpired,
    /// Intentional Conclude/release transition.
    Closing,
    /// Conclude was refused; the association remains usable with its original deadline.
    ConcludeRefused,
    /// One peer and its ownership/quotas were removed.
    Closed,
    /// Listener/configuration failed without affecting established peers.
    AcceptFailure,
}
/// Synchronously delivered bounded event; applications own any retention/rate policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerAuditEvent {
    /// Caller's current monotonic millisecond timestamp.
    pub monotonic_ms: u64,
    /// Stable local association, absent for pre-admission events.
    pub association: Option<AssociationId>,
    /// Structured reason.
    pub kind: ServerAuditKind,
}
pub(super) struct AuditedPolicy<'a, A, S> {
    pub application: &'a A,
    pub now: u64,
    pub stream: core::marker::PhantomData<S>,
}
impl<S: ByteStream, A: FixedServerApplication<S>> AuthorizationPolicy for AuditedPolicy<'_, A, S> {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        let decision = self.application.authorize(request);
        self.application.security_event(ServerAuditEvent {
            monotonic_ms: self.now,
            association: Some(request.subject.association),
            kind: ServerAuditKind::Authorization {
                service: request.service,
                decision,
            },
        });
        decision
    }
}
