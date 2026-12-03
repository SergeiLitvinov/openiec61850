//! Reusable configuration for the composed MMS stack.
//!
//! Standard baseline: ISO 9506-1/-2:2003 Ed.2;
//! IEC 61850-8-1:2011+A1:2020 Ed.2.1. Verification: `PROVISIONAL`.
//! This convenience profile uses presentation contexts 1 (ACSE) and 3 (MMS),
//! BER transfer syntax, Session version 2 and the duplex functional unit.
//! It does not define the application's supported services or accept associations.

use alloc::vec;
use openiec61850_acse::{AssociateRequest, DecodeLimits as AcseLimits};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_osi::{SessionConnectionOptions, SessionRunnerConfig, TpktStreamLimits};
use openiec61850_presentation::{ContextDefinition, DecodeLimits as PresentationLimits};

use crate::runner::{MmsRunner, MmsRunnerError};
use crate::server::ServerPolicy;
use crate::{DecodeLimits, InitiateRequest};

/// Owned resource configuration, reusable across independent connections.
///
/// Defaults use a 64 KiB COTP bound and the provisional MMS GT/DT Session profile.
/// One unsegmented SSDU carries at most 65,532 bytes; COTP fragments it as needed.
/// Applications should select smaller bounds where appropriate. Negotiation
/// capabilities are supplied separately, not inferred from linked codecs.
/// Use the lower-level [`MmsRunner`] constructors for custom contexts, selectors,
/// ACSE names or authentication. No sockets, threads, timers or TLS are created.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MmsStackConfig {
    /// Per-packet and pending-transmit bounds.
    pub framing: TpktStreamLimits,
    /// Accept extended peer COTP size offers while confirming a bounded class-0 size.
    pub extended_peer_size_offers: bool,
    /// Maximum reassembled COTP transport service data unit in bytes.
    pub maximum_tsdu_len: usize,
    /// Session segmentation, reassembly and responder negotiation settings.
    pub session: SessionRunnerConfig,
    /// Presentation decoding limits.
    pub presentation: PresentationLimits,
    /// ACSE decoding limits.
    pub acse: AcseLimits,
    /// MMS decoding and outgoing PDU limits.
    pub mms: DecodeLimits,
}

impl Default for MmsStackConfig {
    fn default() -> Self {
        Self {
            framing: TpktStreamLimits::default(),
            extended_peer_size_offers: true,
            maximum_tsdu_len: 65_536,
            session: SessionRunnerConfig {
                give_tokens_prefix: true,
                maximum_segment_payload: 65_532,
                ..SessionRunnerConfig::default()
            },
            presentation: PresentationLimits::default(),
            acse: AcseLimits::default(),
            mms: DecodeLimits::default(),
        }
    }
}

impl MmsStackConfig {
    /// Creates an initiator without ACSE authentication, names or selectors.
    ///
    /// `initiate_deadline_ms` is absolute in the caller's monotonic millisecond
    /// time domain, not a duration. The caller must still invoke [`MmsRunner::begin`]
    /// to select COTP TSAPs and the TPDU size, and attach/pump its transport.
    /// The returned runner owns all encoded negotiation data; it borrows neither
    /// this configuration nor `request`. `E` is the eventual stream error type.
    ///
    /// # Errors
    ///
    /// Returns typed lower-layer configuration or MMS initiation/encoding errors.
    pub fn unsecured_initiator<E>(
        &self,
        local_reference: u16,
        request: InitiateRequest<'_>,
        initiate_deadline_ms: u64,
    ) -> Result<MmsRunner, MmsRunnerError<E>> {
        let transfer = oid(&[2, 1, 1]);
        let contexts = [
            ContextDefinition {
                identifier: 1,
                abstract_syntax: oid(&[2, 2, 1, 0, 1]),
                transfer_syntaxes: vec![transfer.clone()],
            },
            ContextDefinition {
                identifier: 3,
                abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
                transfer_syntaxes: vec![transfer],
            },
        ];
        let application_context = oid(&[1, 0, 9506, 2, 3]);
        MmsRunner::initiator(
            local_reference,
            self.framing,
            self.maximum_tsdu_len,
            self.session,
            SessionConnectionOptions {
                version: 2,
                session_requirements: Some(2),
                ..SessionConnectionOptions::default()
            },
            self.presentation,
            None,
            None,
            &contexts,
            1,
            3,
            self.acse,
            self.mms,
            AssociateRequest {
                application_context: &application_context,
                called: None,
                calling: None,
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            request,
            initiate_deadline_ms,
        )
    }

    /// Creates an isolated responder using the explicitly supplied service policy.
    ///
    /// The runner owns its negotiation policy. Policy negotiation occurs when the
    /// peer's Initiate arrives; construction does not certify its capabilities.
    /// The application must inspect `AssociationRequested`, check the application
    /// context and authentication policy, then explicitly accept or reject it.
    /// This method never establishes an association or authenticated identity.
    /// `E` is the eventual stream error type.
    ///
    /// # Errors
    ///
    /// Returns typed lower-layer configuration errors.
    pub fn responder<E>(
        &self,
        local_reference: u16,
        policy: ServerPolicy<'_>,
    ) -> Result<MmsRunner, MmsRunnerError<E>> {
        let mut runner = MmsRunner::responder(
            local_reference,
            self.framing,
            self.maximum_tsdu_len,
            self.session,
            self.presentation,
            1,
            3,
            self.acse,
            self.mms,
            policy,
        )?;
        runner
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .set_extended_peer_size_offers(self.extended_peer_size_offers)
            .map_err(|error| {
                MmsRunnerError::Acse(openiec61850_acse::runner::AcseRunnerError::Presentation(
                    openiec61850_presentation::runner::PresentationRunnerError::Session(
                        openiec61850_osi::SessionRunnerError::Cotp(error),
                    ),
                ))
            })?;
        Ok(runner)
    }
}

fn oid(arcs: &[u32]) -> ObjectIdentifier {
    ObjectIdentifier::new(arcs.to_vec()).expect("valid fixed MMS profile OID")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BitString;
    use core::convert::Infallible;

    const BITS: BitString<'static> = BitString {
        unused_bits: 4,
        bytes: &[0xf0],
    };

    fn request() -> InitiateRequest<'static> {
        InitiateRequest {
            local_detail_calling: None,
            proposed_max_outstanding_calling: 2,
            proposed_max_outstanding_called: 1,
            proposed_nesting_level: Some(8),
            proposed_version: 1,
            proposed_parameter_cbb: BITS,
            services_supported_calling: BITS,
        }
    }

    fn policy() -> ServerPolicy<'static> {
        ServerPolicy {
            max_confirmed_pdu_size: 1024,
            local_detail_called: None,
            max_outstanding_calling: 2,
            max_outstanding_called: 1,
            max_nesting_level: Some(8),
            version: 1,
            parameter_cbb: BITS,
            services_supported: BITS,
        }
    }

    #[test]
    fn defaults_construct_but_do_not_establish_endpoints() {
        let config = MmsStackConfig::default();
        let mut client = config
            .unsecured_initiator::<Infallible>(1, request(), 100)
            .unwrap();
        let mut server = config.responder::<Infallible>(2, policy()).unwrap();
        assert_eq!(
            client.queue_data::<Infallible>(&[0xa0, 0]),
            Err(MmsRunnerError::UnexpectedState)
        );
        assert_eq!(
            server.queue_data::<Infallible>(&[0xa0, 0]),
            Err(MmsRunnerError::UnexpectedState)
        );
    }

    #[test]
    fn invalid_framing_is_returned_for_both_roles() {
        for framing in [
            TpktStreamLimits {
                maximum_packet_len: 6,
                maximum_pending_transmit: 8192,
            },
            TpktStreamLimits {
                maximum_packet_len: 65_536,
                maximum_pending_transmit: 131_072,
            },
            TpktStreamLimits {
                maximum_packet_len: 1024,
                maximum_pending_transmit: 1023,
            },
        ] {
            let config = MmsStackConfig {
                framing,
                ..MmsStackConfig::default()
            };
            assert!(matches!(
                config.unsecured_initiator::<Infallible>(1, request(), 100),
                Err(MmsRunnerError::Acse(_))
            ));
            assert!(matches!(
                config.responder::<Infallible>(2, policy()),
                Err(MmsRunnerError::Acse(_))
            ));
        }
    }

    #[test]
    fn invalid_capability_bits_are_not_silently_replaced() {
        let mut request = request();
        request.proposed_parameter_cbb.unused_bits = 8;
        assert!(matches!(
            MmsStackConfig::default().unsecured_initiator::<Infallible>(1, request, 100),
            Err(MmsRunnerError::Client(_))
        ));
    }
}
