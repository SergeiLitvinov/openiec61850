//! Lifecycle response policy for the standard fixed-model profile.

use super::{
    FixedMmsServer, FixedServerApplication, FixedServerClose, FixedServerEvent, Phase,
    ServerConnectionId,
};
use crate::authorization::{
    AuthorizationDecision, AuthorizationPolicy, AuthorizationRequest, AuthorizationSubject,
    AuthorizedService,
};
use crate::service_tracking::{ServiceResult, TrackedService};
use openiec61850_acse::{AssociateDiagnostic, AssociateResponse, AssociateResult};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_mms::connection::{MmsConnectionError, MmsPumpStatus, MmsShutdownStatus};
use openiec61850_mms::runner::MmsEvent;
use openiec61850_platform::{ByteListener, ByteStream};
use openiec61850_presentation::{ContextResult, ContextResultKind};

impl<L: ByteListener, A: FixedServerApplication<L::Stream>> FixedMmsServer<L, A> {
    pub(super) fn advance(
        &mut self,
        id: ServerConnectionId,
        status: MmsPumpStatus,
        now_ms: u64,
    ) -> FixedServerEvent<L::Error, <L::Stream as ByteStream>::Error> {
        let phase = self.peers[&id].phase;
        let result = match status {
            MmsPumpStatus::Event(MmsEvent::Aborted { source, diagnostic }) => {
                return self.closed(id, FixedServerClose::PeerAbort { source, diagnostic });
            }
            MmsPumpStatus::Event(MmsEvent::AssociationRequested {
                application_context,
                authentication_present,
                ..
            }) if phase == Phase::Handshake => {
                if authentication_present || application_context != oid(&[1, 0, 9506, 2, 3]) {
                    return self.closed(id, FixedServerClose::AssociationDenied);
                }
                return self.associate(id, now_ms);
            }
            MmsPumpStatus::Event(MmsEvent::ConcludeRequested) if phase == Phase::Serving => {
                let refusal = self.authorized_conclude_refusal(id, now_ms);
                let runner = self
                    .connections
                    .connection_mut(id)
                    .expect("selected peer")
                    .runner_mut();
                if let Some(encoding) = refusal {
                    runner
                        .reject_conclude_with_encoding(
                            openiec61850_mms::error_pdu::ServiceError {
                                error_class: openiec61850_mms::error_pdu::ErrorClass {
                                    class: 9,
                                    value: 1,
                                },
                                additional_code: None,
                                additional_description: None,
                                service_specific_information: None,
                            },
                            encoding,
                        )
                        .map_err(MmsConnectionError::Runner)
                        .map(|()| (Phase::Serving, FixedServerEvent::ConcludeRefused(id)))
                } else {
                    runner
                        .respond_conclude()
                        .map_err(MmsConnectionError::Runner)
                        .map(|()| (Phase::AwaitingRelease, FixedServerEvent::Concluding(id)))
                }
            }
            MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. })
                if matches!(phase, Phase::Serving | Phase::AwaitingRelease) =>
            {
                self.connections
                    .connection_mut(id)
                    .expect("selected peer")
                    .runner_mut()
                    .respond_release(None)
                    .map_err(MmsConnectionError::Runner)
                    .map(|()| (Phase::Draining, FixedServerEvent::Releasing(id)))
            }
            MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => return self.drain(id),
            _ => return self.closed(id, FixedServerClose::UnexpectedEvent),
        };
        match result {
            Ok((phase, event)) => {
                let (reference, outcome) = match &event {
                    FixedServerEvent::ConcludeRefused(_) => (
                        "$association/conclude",
                        ServiceResult::Failure {
                            error_class: 9,
                            error_code: 1,
                        },
                    ),
                    FixedServerEvent::Concluding(_) => {
                        ("$association/conclude", ServiceResult::Success)
                    }
                    FixedServerEvent::Releasing(_) => {
                        ("$association/release", ServiceResult::Success)
                    }
                    _ => unreachable!("only conclude and release return a lifecycle transition"),
                };
                self.model.track_record(
                    id.association_id(),
                    TrackedService::Association,
                    reference,
                    outcome,
                );
                let peer = self.peers.get_mut(&id).expect("selected peer");
                peer.phase = phase;
                if phase != Phase::Serving {
                    peer.deadline_ms = peer
                        .deadline_ms
                        .min(now_ms.saturating_add(self.limits.close_timeout_ms));
                }
                self.connections.set_deadline(id, peer.deadline_ms);
                event
            }
            Err(error) => self.closed(id, FixedServerClose::Lifecycle(error)),
        }
    }

    fn authorized_conclude_refusal(
        &mut self,
        id: ServerConnectionId,
        now_ms: u64,
    ) -> Option<openiec61850_mms::error_pdu::ConcludeErrorEncoding> {
        let identity = self.peers[&id].identity.as_ref().expect("serving identity");
        let decision = super::audit::AuditedPolicy::<_, L::Stream> {
            application: &self.application,
            now: now_ms,
            stream: core::marker::PhantomData,
        }
        .authorize(AuthorizationRequest {
            subject: AuthorizationSubject {
                association: id.association_id(),
                principal: identity.principal.as_deref(),
                evidence: identity.evidence,
            },
            service: AuthorizedService::AssociationClose,
            object_reference: "$association/conclude",
        });
        if decision == AuthorizationDecision::Permit {
            self.application.conclude_refusal(id, identity)
        } else {
            Some(openiec61850_mms::error_pdu::ConcludeErrorEncoding::Standard)
        }
    }

    fn associate(
        &mut self,
        id: ServerConnectionId,
        now_ms: u64,
    ) -> FixedServerEvent<L::Error, <L::Stream as ByteStream>::Error> {
        let connection = self.connections.connection_mut(id).expect("selected peer");
        let Some(identity) = self.application.authenticate(connection.stream()) else {
            return self.closed(id, FixedServerClose::AssociationDenied);
        };
        let application_context = oid(&[1, 0, 9506, 2, 3]);
        let results = [1, 3].map(|_| ContextResult {
            result: ContextResultKind::Acceptance,
            transfer_syntax: Some(oid(&[2, 1, 1])),
            provider_reason: None,
        });
        match connection.respond_association(
            None,
            None,
            &results,
            AssociateResponse {
                application_context: &application_context,
                result: AssociateResult::Accepted,
                diagnostic: AssociateDiagnostic::User(0),
                responding: None,
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
        ) {
            Ok(()) => {
                let peer = self.peers.get_mut(&id).expect("selected peer");
                peer.identity = Some(identity);
                peer.phase = Phase::Serving;
                peer.deadline_ms = now_ms.saturating_add(self.limits.association_timeout_ms);
                self.connections.set_deadline(id, peer.deadline_ms);
                self.model.track_record(
                    id.association_id(),
                    TrackedService::Association,
                    "$association/associate",
                    ServiceResult::Success,
                );
                FixedServerEvent::Associated(id)
            }
            Err(error) => self.closed(id, FixedServerClose::Lifecycle(error)),
        }
    }

    fn drain(
        &mut self,
        id: ServerConnectionId,
    ) -> FixedServerEvent<L::Error, <L::Stream as ByteStream>::Error> {
        if self.peers[&id].phase == Phase::Draining {
            match self
                .connections
                .connection_mut(id)
                .expect("selected peer")
                .shutdown_write()
            {
                Ok(MmsShutdownStatus::Shutdown) => {
                    self.peers.get_mut(&id).expect("selected peer").phase = Phase::WriteClosed;
                }
                Ok(MmsShutdownStatus::Draining { .. }) => {}
                Err(error) => return self.closed(id, FixedServerClose::Lifecycle(error)),
            }
        }
        FixedServerEvent::Idle
    }
}

fn oid(arcs: &[u32]) -> ObjectIdentifier {
    ObjectIdentifier::new(arcs.to_vec()).expect("fixed valid protocol OID")
}
