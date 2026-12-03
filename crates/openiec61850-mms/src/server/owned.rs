//! Alloc-backed MMS server state and handler adapters; exported at the original module path.
use super::{DispatchError, ServerError, ServerPolicy, ServerState};
#[cfg(test)]
use crate::confirmed::ConfirmedError;
use crate::confirmed::{
    ConfirmedPdu, ConfirmedService, ConfirmedTracker, decode_confirmed_request,
    encode_bounded_confirmed_response,
};
use crate::{BitString, InitiateResponse, decode_initiate_request, encode_initiate_response};
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
/// Owned result of one successful Initiate negotiation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiatedServerParameters {
    /// Optional caller receive-PDU bound advertised in Initiate.
    pub local_detail_calling: Option<u32>,
    /// Maximum simultaneous requests accepted from the client.
    pub max_outstanding_calling: u16,
    /// Maximum simultaneous requests the server may initiate.
    pub max_outstanding_called: u16,
    /// Negotiated data nesting level.
    pub nesting_level: Option<u16>,
    /// Intersection of caller and server parameter capabilities.
    pub parameter_cbb_unused_bits: u8,
    /// Owned intersection of caller and server parameter capabilities.
    pub parameter_cbb: Vec<u8>,
}

/// Owned service payload returned by a confirmed-service handler.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerServiceResponse {
    /// Response service CHOICE tag number.
    pub tag_number: u32,
    /// Whether the response service uses constructed BER encoding.
    pub constructed: bool,
    /// Service contents without its identifier and length.
    pub contents: Vec<u8>,
}

/// Application callback for one decoded confirmed service.
pub trait ConfirmedServiceHandler {
    /// Application-defined handler error.
    type Error;

    /// Processes a borrowed service and returns its owned response payload.
    ///
    /// # Errors
    ///
    /// Returns an application-defined error when no response can be produced.
    fn handle(
        &mut self,
        request: ConfirmedService<'_>,
    ) -> Result<ServerServiceResponse, Self::Error>;

    /// Process a service with its invocation ID and complete response PDU budget.
    /// The budget includes the response envelope and service headers.
    /// Use [`crate::confirmed::measure_confirmed_response`] to check the exact size
    /// before applying application changes.
    ///
    /// # Errors
    /// Returns an application-defined error when no response can be produced.
    fn handle_with_response_limit(
        &mut self,
        request: ConfirmedPdu<'_>,
        _maximum_response_bytes: usize,
    ) -> Result<ServerServiceResponse, Self::Error> {
        self.handle(request.service)
    }
}

/// Application callback that consumes and returns complete confirmed MMS PDUs.
pub trait ConfirmedPduHandler {
    /// Application-defined handler error.
    type Error;

    /// Processes one complete Confirmed-RequestPDU and returns its complete response PDU.
    ///
    /// # Errors
    ///
    /// Returns an application-defined error when no response can be produced.
    fn handle_pdu(&mut self, request: &[u8]) -> Result<Vec<u8>, Self::Error>;

    /// Process a request with the complete encoded response budget in bytes.
    /// Implementations can check this budget before committing application changes.
    /// The default delegates to the original handler.
    ///
    /// # Errors
    /// Returns an application-defined error when no response can be produced.
    fn handle_pdu_with_response_limit(
        &mut self,
        request: &[u8],
        _maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, Self::Error> {
        self.handle_pdu(request)
    }
}

impl<F, E> ConfirmedServiceHandler for F
where
    F: for<'request> FnMut(ConfirmedService<'request>) -> Result<ServerServiceResponse, E>,
{
    type Error = E;

    fn handle(
        &mut self,
        request: ConfirmedService<'_>,
    ) -> Result<ServerServiceResponse, Self::Error> {
        self(request)
    }
}

fn intersect_bits(left: BitString<'_>, right: BitString<'_>) -> (u8, Vec<u8>) {
    let intersection = super::Intersection::new(left, right);
    (
        intersection.unused,
        (0..intersection.octets)
            .map(|index| intersection.byte(index))
            .collect(),
    )
}

#[derive(Clone, Debug)]
struct OwnedServerPolicy {
    max_confirmed_pdu_size: usize,
    local_detail_called: Option<u32>,
    max_outstanding_calling: u16,
    max_outstanding_called: u16,
    max_nesting_level: Option<u16>,
    version: u16,
    parameter_cbb_unused_bits: u8,
    parameter_cbb: Vec<u8>,
    services_supported_unused_bits: u8,
    services_supported: Vec<u8>,
}

impl OwnedServerPolicy {
    fn view(&self) -> ServerPolicy<'_> {
        ServerPolicy {
            max_confirmed_pdu_size: self.max_confirmed_pdu_size,
            local_detail_called: self.local_detail_called,
            max_outstanding_calling: self.max_outstanding_calling,
            max_outstanding_called: self.max_outstanding_called,
            max_nesting_level: self.max_nesting_level,
            version: self.version,
            parameter_cbb: self.parameter_cbb(),
            services_supported: self.services_supported(),
        }
    }
    fn parameter_cbb(&self) -> BitString<'_> {
        BitString {
            unused_bits: self.parameter_cbb_unused_bits,
            bytes: &self.parameter_cbb,
        }
    }

    fn services_supported(&self) -> BitString<'_> {
        BitString {
            unused_bits: self.services_supported_unused_bits,
            bytes: &self.services_supported,
        }
    }
}

/// One MMS server association with owned policy and independent request limits.
#[derive(Clone, Debug)]
pub struct ServerAssociation {
    policy: OwnedServerPolicy,
    state: ServerState,
    negotiated: Option<NegotiatedServerParameters>,
    incoming: Option<ConfirmedTracker>,
    outgoing: Option<ConfirmedTracker>,
}

impl ServerAssociation {
    /// Creates an idle association and copies the immutable capability bit strings from `policy`.
    pub fn new(policy: ServerPolicy<'_>) -> Self {
        Self {
            policy: OwnedServerPolicy {
                max_confirmed_pdu_size: policy.max_confirmed_pdu_size,
                local_detail_called: policy.local_detail_called,
                max_outstanding_calling: policy.max_outstanding_calling,
                max_outstanding_called: policy.max_outstanding_called,
                max_nesting_level: policy.max_nesting_level,
                version: policy.version,
                parameter_cbb_unused_bits: policy.parameter_cbb.unused_bits,
                parameter_cbb: policy.parameter_cbb.bytes.to_vec(),
                services_supported_unused_bits: policy.services_supported.unused_bits,
                services_supported: policy.services_supported.bytes.to_vec(),
            },
            state: ServerState::Idle,
            negotiated: None,
            incoming: None,
            outgoing: None,
        }
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> ServerState {
        self.state
    }

    /// Local accepted confirmed PDU capacity, independent of the peer's receive budget.
    #[must_use]
    pub const fn receive_pdu_limit(&self) -> usize {
        self.policy.max_confirmed_pdu_size
    }

    /// Complete outgoing confirmed PDU budget: local capacity and the peer's advertised size.
    /// Before Initiate only the local capacity is available. This does not imply association readiness.
    #[must_use]
    pub fn transmit_pdu_limit(&self) -> usize {
        self.negotiated
            .as_ref()
            .and_then(|parameters| parameters.local_detail_calling)
            .map_or(self.policy.max_confirmed_pdu_size, |peer| {
                self.policy.max_confirmed_pdu_size.min(peer as usize)
            })
    }

    /// Returns negotiated parameters after a successful Initiate exchange.
    #[must_use]
    pub fn negotiated(&self) -> Option<&NegotiatedServerParameters> {
        self.negotiated.as_ref()
    }

    /// Accepts an Initiate Request and atomically appends its response.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] for malformed input, policy rejection, or non-idle state.
    pub fn accept_initiate(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), ServerError> {
        self.require_state(ServerState::Idle)?;
        let request = decode_initiate_request(input)?;
        let negotiated_fields = super::negotiate(request, self.policy.view())?;
        let max_calling = negotiated_fields.max_calling;
        let max_called = negotiated_fields.max_called;
        let nesting = negotiated_fields.nesting;
        let (unused_bits, parameter_cbb) =
            intersect_bits(request.proposed_parameter_cbb, self.policy.parameter_cbb());
        let negotiated = NegotiatedServerParameters {
            local_detail_calling: request.local_detail_calling,
            max_outstanding_calling: max_calling,
            max_outstanding_called: max_called,
            nesting_level: nesting,
            parameter_cbb_unused_bits: unused_bits,
            parameter_cbb,
        };
        let mut encoded = Vec::new();
        encode_initiate_response(
            InitiateResponse {
                local_detail_called: self.policy.local_detail_called,
                negotiated_max_outstanding_calling: max_calling,
                negotiated_max_outstanding_called: max_called,
                negotiated_nesting_level: nesting,
                negotiated_version: self.policy.version,
                negotiated_parameter_cbb: BitString {
                    unused_bits,
                    bytes: &negotiated.parameter_cbb,
                },
                services_supported_called: self.policy.services_supported(),
            },
            &mut encoded,
        )?;
        self.incoming = Some(ConfirmedTracker::new(usize::from(max_calling)));
        self.outgoing = Some(ConfirmedTracker::new(usize::from(max_called)));
        self.negotiated = Some(negotiated);
        self.state = ServerState::Associated;
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Tears down the association and clears all request tracking.
    pub fn close(&mut self) {
        self.state = ServerState::Idle;
        self.negotiated = None;
        self.incoming = None;
        self.outgoing = None;
    }

    /// Registers a confirmed request received from the client.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] outside an association or for duplicate/excess requests.
    pub fn register_incoming(&mut self, invoke_id: u32) -> Result<(), ServerError> {
        self.incoming_mut()?.register(invoke_id)?;
        Ok(())
    }

    /// Completes a confirmed request received from the client.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] outside an association or for an unknown request.
    pub fn complete_incoming(&mut self, invoke_id: u32) -> Result<(), ServerError> {
        self.incoming_mut()?.complete(invoke_id)?;
        Ok(())
    }

    pub(crate) fn require_incoming(&mut self, invoke_id: u32) -> Result<(), ServerError> {
        if self.incoming_mut()?.contains(invoke_id) {
            Ok(())
        } else {
            Err(crate::confirmed::ConfirmedError::UnknownInvokeId(invoke_id).into())
        }
    }

    /// Registers a confirmed request initiated by the server.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] outside an association or for duplicate/excess requests.
    pub fn register_outgoing(&mut self, invoke_id: u32) -> Result<(), ServerError> {
        self.outgoing_mut()?.register(invoke_id)?;
        Ok(())
    }

    /// Completes a confirmed request initiated by the server.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] outside an association or for an unknown request.
    pub fn complete_outgoing(&mut self, invoke_id: u32) -> Result<(), ServerError> {
        self.outgoing_mut()?.complete(invoke_id)?;
        Ok(())
    }

    pub(crate) fn require_outgoing(&mut self, invoke_id: u32) -> Result<(), ServerError> {
        if self.outgoing_mut()?.contains(invoke_id) {
            Ok(())
        } else {
            Err(crate::confirmed::ConfirmedError::UnknownInvokeId(invoke_id).into())
        }
    }

    /// Dispatches one confirmed request and atomically appends its response.
    ///
    /// The invocation identifier is reserved before calling the application handler and released on
    /// every handler or encoding outcome. The handler is not called for duplicate or excess IDs.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError`] for invalid association state, malformed/oversized PDUs, tracking
    /// failures, or an application handler error.
    pub fn dispatch_confirmed<H>(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        handler: &mut H,
    ) -> Result<(), DispatchError<H::Error>>
    where
        H: ConfirmedServiceHandler,
    {
        let (id, response) = self.prepare_confirmed(input, self.transmit_pdu_limit(), handler)?;
        self.complete_incoming(id)?;
        output.extend_from_slice(&response);
        Ok(())
    }

    pub(crate) fn prepare_confirmed<H>(
        &mut self,
        input: &[u8],
        maximum_response_bytes: usize,
        handler: &mut H,
    ) -> Result<(u32, Vec<u8>), DispatchError<H::Error>>
    where
        H: ConfirmedServiceHandler,
    {
        self.require_state(ServerState::Associated)?;
        if input.len() > self.policy.max_confirmed_pdu_size {
            return Err(ServerError::ConfirmedPduLimit(self.policy.max_confirmed_pdu_size).into());
        }
        let request = decode_confirmed_request(input).map_err(ServerError::Confirmed)?;
        self.register_incoming(request.invoke_id)?;
        let response = match handler.handle_with_response_limit(request, maximum_response_bytes) {
            Ok(response) => response,
            Err(error) => {
                self.complete_incoming(request.invoke_id)?;
                return Err(DispatchError::Handler(error));
            }
        };
        let mut encoded = Vec::new();
        if let Err(error) = encode_bounded_confirmed_response(
            ConfirmedPdu {
                invoke_id: request.invoke_id,
                service: ConfirmedService {
                    tag_number: response.tag_number,
                    constructed: response.constructed,
                    contents: &response.contents,
                },
            },
            maximum_response_bytes,
            &mut encoded,
        ) {
            self.complete_incoming(request.invoke_id)?;
            return Err(match error {
                openiec61850_ber::SliceEncodeError::BufferTooSmall { .. } => {
                    ServerError::ConfirmedPduLimit(maximum_response_bytes)
                }
                error @ openiec61850_ber::SliceEncodeError::SizeOverflow => {
                    ServerError::Confirmed(crate::confirmed::ConfirmedError::BerSlice(error))
                }
            }
            .into());
        }
        Ok((request.invoke_id, encoded))
    }

    /// Dispatches one complete confirmed PDU and atomically appends its complete response.
    ///
    /// The invocation identifier is tracked before the application callback and released on every
    /// outcome. Confirmed-ResponsePDU, Confirmed-ErrorPDU and RejectPDU must decode with the
    /// same invoke ID; a handler Reject must include originalInvokeID. Correlated negative
    /// responses are sent without terminating the association. Other PDU families
    /// and malformed/oversized/unrelated replies are rejected atomically.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError`] for association, size, codec, correlation, tracking, or handler
    /// failures.
    pub fn dispatch_confirmed_pdu<H>(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        handler: &mut H,
    ) -> Result<(), DispatchError<H::Error>>
    where
        H: ConfirmedPduHandler,
    {
        let (id, response) =
            self.prepare_confirmed_pdu(input, self.transmit_pdu_limit(), handler)?;
        self.complete_incoming(id)?;
        output.extend_from_slice(&response);
        Ok(())
    }

    pub(crate) fn prepare_confirmed_pdu<H>(
        &mut self,
        input: &[u8],
        maximum_response_bytes: usize,
        handler: &mut H,
    ) -> Result<(u32, Vec<u8>), DispatchError<H::Error>>
    where
        H: ConfirmedPduHandler,
    {
        self.require_state(ServerState::Associated)?;
        if input.len() > self.policy.max_confirmed_pdu_size {
            return Err(ServerError::ConfirmedPduLimit(self.policy.max_confirmed_pdu_size).into());
        }
        let request = decode_confirmed_request(input).map_err(ServerError::Confirmed)?;
        self.register_incoming(request.invoke_id)?;
        let response = match handler.handle_pdu_with_response_limit(input, maximum_response_bytes) {
            Ok(response) => response,
            Err(error) => {
                self.complete_incoming(request.invoke_id)?;
                return Err(DispatchError::Handler(error));
            }
        };
        if response.len() > self.transmit_pdu_limit() {
            self.complete_incoming(request.invoke_id)?;
            return Err(ServerError::ConfirmedPduLimit(self.transmit_pdu_limit()).into());
        }
        if let Err(error) = super::validate_response(request.invoke_id, &response) {
            self.complete_incoming(request.invoke_id)?;
            return Err(DispatchError::Server(error));
        }
        Ok((request.invoke_id, response))
    }

    fn incoming_mut(&mut self) -> Result<&mut ConfirmedTracker, ServerError> {
        self.require_state(ServerState::Associated)?;
        self.incoming.as_mut().ok_or(ServerError::InvalidState {
            expected: ServerState::Associated,
            actual: self.state,
        })
    }

    fn outgoing_mut(&mut self) -> Result<&mut ConfirmedTracker, ServerError> {
        self.require_state(ServerState::Associated)?;
        self.outgoing.as_mut().ok_or(ServerError::InvalidState {
            expected: ServerState::Associated,
            actual: self.state,
        })
    }

    fn require_state(&self, expected: ServerState) -> Result<(), ServerError> {
        super::require_state(self.state, expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InitiateRequest, decode_initiate_response, encode_initiate_request};

    const SERVER_BITS: BitString<'static> = BitString {
        unused_bits: 4,
        bytes: &[0xf0],
    };

    fn policy() -> ServerPolicy<'static> {
        ServerPolicy {
            max_confirmed_pdu_size: 1024,
            local_detail_called: Some(65_000),
            max_outstanding_calling: 2,
            max_outstanding_called: 1,
            max_nesting_level: Some(8),
            version: 1,
            parameter_cbb: SERVER_BITS,
            services_supported: SERVER_BITS,
        }
    }

    fn request(version: u16) -> Vec<u8> {
        let mut encoded = Vec::new();
        encode_initiate_request(
            InitiateRequest {
                local_detail_calling: None,
                proposed_max_outstanding_calling: 4,
                proposed_max_outstanding_called: 3,
                proposed_nesting_level: Some(12),
                proposed_version: version,
                proposed_parameter_cbb: BitString {
                    unused_bits: 4,
                    bytes: &[0xc0],
                },
                services_supported_calling: SERVER_BITS,
            },
            &mut encoded,
        )
        .expect("request encode");
        encoded
    }

    #[test]
    fn outgoing_budget_uses_peer_and_local_capacity_and_releases_rejected_slot() {
        for peer in [None, Some(64), Some(2048)] {
            let mut server = ServerAssociation::new(policy());
            assert_eq!(server.transmit_pdu_limit(), 1024);
            let original = request(1);
            let mut initiation = crate::decode_initiate_request(&original).unwrap();
            initiation.local_detail_calling = peer;
            let mut input = Vec::new();
            encode_initiate_request(initiation, &mut input).unwrap();
            server.accept_initiate(&input, &mut Vec::new()).unwrap();
            let limit = peer.map_or(1024, |peer| (peer as usize).min(1024));
            assert_eq!(server.transmit_pdu_limit(), limit);
            if peer == Some(64) {
                struct TooLarge;
                impl ConfirmedPduHandler for TooLarge {
                    type Error = core::convert::Infallible;
                    fn handle_pdu(&mut self, _: &[u8]) -> Result<Vec<u8>, Self::Error> {
                        let mut bytes = Vec::new();
                        crate::confirmed::encode_identify_response(
                            7,
                            crate::confirmed::IdentifyResponse {
                                vendor_name: &[b'V'; 80],
                                model_name: b"M",
                                revision: b"1",
                            },
                            &mut bytes,
                        )
                        .unwrap();
                        Ok(bytes)
                    }
                }
                input.clear();
                crate::confirmed::encode_identify_request(7, &mut input);
                let mut output = vec![0xaa];
                assert_eq!(
                    server.dispatch_confirmed_pdu(&input, &mut output, &mut TooLarge),
                    Err(DispatchError::Server(ServerError::ConfirmedPduLimit(64)))
                );
                assert_eq!(output, [0xaa]);
                // A failed reply must not occupy the invoke slot or tear down the association.
                server.register_incoming(7).unwrap();
                server.complete_incoming(7).unwrap();
                assert_eq!(server.state(), ServerState::Associated);
            }
            server.close();
            assert_eq!(server.transmit_pdu_limit(), 1024);
        }
    }

    #[test]
    fn negotiates_policy_and_tracks_each_direction() {
        let mut server = ServerAssociation::new(policy());
        let mut response = Vec::new();
        server
            .accept_initiate(&request(1), &mut response)
            .expect("accept initiate");
        let decoded = decode_initiate_response(&response).expect("response decode");
        assert_eq!(decoded.negotiated_max_outstanding_calling, 2);
        assert_eq!(decoded.negotiated_max_outstanding_called, 1);
        assert_eq!(decoded.negotiated_nesting_level, Some(8));
        assert_eq!(decoded.negotiated_parameter_cbb.bytes, &[0xc0]);
        assert_eq!(server.state(), ServerState::Associated);

        server.register_incoming(1).expect("incoming 1");
        server.register_incoming(2).expect("incoming 2");
        assert_eq!(
            server.register_incoming(3),
            Err(ServerError::Confirmed(ConfirmedError::OutstandingLimit(2)))
        );
        server.register_outgoing(10).expect("outgoing");
        assert_eq!(
            server.register_outgoing(11),
            Err(ServerError::Confirmed(ConfirmedError::OutstandingLimit(1)))
        );
        server.complete_incoming(1).expect("complete incoming");
        server.complete_outgoing(10).expect("complete outgoing");
    }

    #[test]
    fn policy_rejection_is_atomic() {
        let mut server = ServerAssociation::new(policy());
        let mut output = vec![0xaa];
        assert_eq!(
            server.accept_initiate(&request(2), &mut output),
            Err(ServerError::UnsupportedVersion {
                supported: 1,
                proposed: 2,
            })
        );
        assert_eq!(server.state(), ServerState::Idle);
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn dispatches_confirmed_service_and_releases_invoke_id() {
        let mut server = ServerAssociation::new(policy());
        server
            .accept_initiate(&request(1), &mut Vec::new())
            .expect("associate");
        let mut request = Vec::new();
        crate::confirmed::encode_identify_request(7, &mut request);
        let mut handler = |service: ConfirmedService<'_>| {
            assert_eq!(service.tag_number, 2);
            Ok::<_, &'static str>(ServerServiceResponse {
                tag_number: 2,
                constructed: true,
                contents: vec![0x80, 1, b'V', 0x81, 1, b'M', 0x82, 1, b'1'],
            })
        };
        let mut output = vec![0xaa];
        server
            .dispatch_confirmed(&request, &mut output, &mut handler)
            .expect("dispatch");
        let (invoke_id, identify) =
            crate::confirmed::decode_identify_response(&output[1..]).expect("decode response");
        assert_eq!(invoke_id, 7);
        assert_eq!(identify.vendor_name, b"V");
        server.register_incoming(7).expect("invoke ID released");
    }

    #[test]
    fn handler_failure_is_atomic_and_releases_invoke_id() {
        let mut server = ServerAssociation::new(policy());
        server
            .accept_initiate(&request(1), &mut Vec::new())
            .expect("associate");
        let mut request = Vec::new();
        crate::confirmed::encode_identify_request(9, &mut request);
        let mut handler =
            |_service: ConfirmedService<'_>| Err::<ServerServiceResponse, _>("unavailable");
        let mut output = vec![0xaa];
        assert_eq!(
            server.dispatch_confirmed(&request, &mut output, &mut handler),
            Err(DispatchError::Handler("unavailable"))
        );
        assert_eq!(output, [0xaa]);
        server.register_incoming(9).expect("invoke ID released");
    }

    #[test]
    fn oversized_handler_response_is_atomic_and_releases_invoke_id() {
        let mut server = ServerAssociation::new(policy());
        server
            .accept_initiate(&request(1), &mut Vec::new())
            .expect("associate");
        let mut request = Vec::new();
        crate::confirmed::encode_identify_request(11, &mut request);
        let mut handler = |_service: ConfirmedService<'_>| {
            Ok::<_, &'static str>(ServerServiceResponse {
                tag_number: 2,
                constructed: false,
                contents: vec![0; 1024],
            })
        };
        let mut output = vec![0xaa];
        assert_eq!(
            server.dispatch_confirmed(&request, &mut output, &mut handler),
            Err(DispatchError::Server(ServerError::ConfirmedPduLimit(1024)))
        );
        assert_eq!(output, [0xaa]);
        server.register_incoming(11).expect("invoke ID released");
    }

    #[test]
    fn full_pdu_dispatch_accepts_correlated_errors_and_recovers_tracking_on_rejection() {
        use crate::error_pdu::{
            ConfirmedErrorPdu, ErrorClass, ServiceError, encode_confirmed_error,
        };
        struct Reply(Vec<u8>);
        impl ConfirmedPduHandler for Reply {
            type Error = core::convert::Infallible;
            fn handle_pdu(&mut self, _: &[u8]) -> Result<Vec<u8>, Self::Error> {
                Ok(self.0.clone())
            }
        }
        fn negative(id: u32) -> Vec<u8> {
            let mut wire = Vec::new();
            encode_confirmed_error(
                ConfirmedErrorPdu {
                    invoke_id: id,
                    modifier_position: None,
                    service_error: ServiceError {
                        error_class: ErrorClass { class: 7, value: 2 },
                        additional_code: None,
                        additional_description: None,
                        service_specific_information: None,
                    },
                },
                &mut wire,
            )
            .unwrap();
            wire
        }
        let mut server = ServerAssociation::new(policy());
        server
            .accept_initiate(&request(1), &mut Vec::new())
            .unwrap();
        let mut request = Vec::new();
        crate::confirmed::encode_identify_request(99, &mut request);
        let valid = negative(99);
        server.register_incoming(98).unwrap();
        for bad in [negative(98), vec![0xa2, 0], vec![0xa4, 0], vec![0; 1025]] {
            let mut output = vec![0x42];
            assert!(
                server
                    .dispatch_confirmed_pdu(&request, &mut output, &mut Reply(bad))
                    .is_err()
            );
            assert_eq!(output, [0x42]);
            // The failed reply must release the original ID, without consuming a different one.
            server
                .dispatch_confirmed_pdu(&request, &mut output, &mut Reply(valid.clone()))
                .unwrap();
            assert_eq!(&output[1..], valid);
            assert_eq!(server.state(), ServerState::Associated);
        }
        server.complete_incoming(98).unwrap();
        let mut positive = Vec::new();
        crate::confirmed::encode_identify_response(
            99,
            crate::confirmed::IdentifyResponse {
                vendor_name: b"vendor",
                model_name: b"model",
                revision: b"1",
            },
            &mut positive,
        )
        .unwrap();
        let mut output = Vec::new();
        server
            .dispatch_confirmed_pdu(&request, &mut output, &mut Reply(positive.clone()))
            .unwrap();
        assert_eq!(output, positive);
    }

    #[test]
    fn full_pdu_reject_requires_exact_id_and_preserves_other_pending_requests() {
        use crate::error_pdu::{RejectPdu, RejectReason, encode_reject};
        struct Reply(Vec<u8>);
        impl ConfirmedPduHandler for Reply {
            type Error = core::convert::Infallible;
            fn handle_pdu(&mut self, _: &[u8]) -> Result<Vec<u8>, Self::Error> {
                Ok(self.0.clone())
            }
        }
        fn rejection(id: Option<u32>) -> Vec<u8> {
            let mut bytes = Vec::new();
            encode_reject(
                RejectPdu {
                    original_invoke_id: id,
                    reason: RejectReason {
                        pdu_type: 1,
                        value: 1,
                    },
                },
                &mut bytes,
            )
            .unwrap();
            bytes
        }
        let mut server = ServerAssociation::new(policy());
        server
            .accept_initiate(&request(1), &mut Vec::new())
            .unwrap();
        server.register_incoming(98).unwrap();
        let mut request = Vec::new();
        crate::confirmed::encode_identify_request(99, &mut request);
        let valid = rejection(Some(99));
        for invalid in [
            rejection(None),
            rejection(Some(98)),
            vec![0xa4, 0],
            vec![0; 1025],
        ] {
            let mut output = vec![0x42];
            assert!(
                server
                    .dispatch_confirmed_pdu(&request, &mut output, &mut Reply(invalid))
                    .is_err()
            );
            assert_eq!(output, [0x42]);
            server
                .dispatch_confirmed_pdu(&request, &mut output, &mut Reply(valid.clone()))
                .unwrap();
            assert_eq!(&output[1..], valid);
            assert_eq!(server.state(), ServerState::Associated);
        }
        server.complete_incoming(98).unwrap();
        server.register_incoming(99).unwrap();
        server.complete_incoming(99).unwrap();
    }
}
