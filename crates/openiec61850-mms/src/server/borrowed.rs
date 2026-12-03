//! Core server association with caller negotiation bytes, slots and dispatch scratch.
use super::{
    DispatchError, Intersection, Negotiation, ServerError, ServerPolicy, ServerState, negotiate,
    require_state, validate_response,
};
use crate::confirmed::{
    BorrowedConfirmedTracker, ConfirmedError, ConfirmedSlot, decode_confirmed_request,
};
use crate::writer::{Writer, encode_into, measured};
use crate::{
    BitString, DecodeLimits, INITIATE_RESPONSE, InitiateFields, InitiateRequest, MmsSliceError,
    PARAMETER_CBB, decode_initiate_request_with_limits,
};
use openiec61850_ber::SliceEncodeError;

/// Independent memory regions for negotiated capabilities and both request directions.
#[derive(Debug)]
pub struct BorrowedServerBuffers<'a> {
    /// Retained intersected parameter capability octets; unused tail is preserved.
    pub parameter_cbb: &'a mut [u8],
    /// Incoming client request slots.
    pub incoming: &'a mut [ConfirmedSlot],
    /// Server-initiated request slots.
    pub outgoing: &'a mut [ConfirmedSlot],
}
/// Borrowed negotiated metadata independent of the original Initiate receive buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedNegotiatedServerParameters<'a> {
    /// Optional caller receive-PDU detail.
    pub local_detail_calling: Option<u32>,
    /// Accepted incoming request capacity.
    pub max_outstanding_calling: u16,
    /// Accepted server-initiated request capacity.
    pub max_outstanding_called: u16,
    /// Negotiated nesting level.
    pub nesting_level: Option<u16>,
    /// Capability intersection retained in caller storage.
    pub parameter_cbb: BitString<'a>,
}
/// Application handler writing a complete response PDU into explicit caller scratch.
/// Scratch may change on failure, and application side effects cannot be rolled back.
/// No response is published until full codec/correlation/quota/capacity validation.
pub trait CallerConfirmedPduHandler {
    /// Application failure type, including insufficient response scratch if applicable.
    type Error;
    /// Handle a complete confirmed request and return bytes written to response scratch.
    /// # Errors
    /// Application errors; no output PDU is published on any failure.
    fn handle_pdu(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, Self::Error>;
}
impl<F, E> CallerConfirmedPduHandler for F
where
    F: FnMut(&[u8], &mut [u8]) -> Result<usize, E>,
{
    type Error = E;
    fn handle_pdu(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, E> {
        self(request, response)
    }
}
#[derive(Clone, Copy, Debug)]
struct Metadata {
    fields: Negotiation,
    octets: usize,
    unused: u8,
}
/// One server association with an immutable borrowed policy and caller-owned storage.
/// Construction/failed negotiation never writes caller storage. Initiate input is
/// not retained. No allocator, transport, clock or implicit request replay is installed.
/// ```
/// use openiec61850_mms::{server::*,confirmed::ConfirmedSlot,BitString,InitiateRequest,
///     encode_initiate_request_into,decode_initiate_response};
/// let bits=BitString {unused_bits:0,bytes:&[]};
/// let policy=ServerPolicy {max_confirmed_pdu_size:1024,local_detail_called:None,
///     max_outstanding_calling:1,max_outstanding_called:1,max_nesting_level:None,
///     version:1,parameter_cbb:bits,services_supported:bits};
/// let mut capabilities=[];
/// let mut incoming=[ConfirmedSlot::EMPTY;1]; let mut outgoing=[ConfirmedSlot::EMPTY;1];
/// let mut server=BorrowedServerAssociation::new(policy,BorrowedServerBuffers {
///     parameter_cbb:&mut capabilities,incoming:&mut incoming,outgoing:&mut outgoing});
/// let request=InitiateRequest {local_detail_calling:None,proposed_max_outstanding_calling:1,
///     proposed_max_outstanding_called:1,proposed_nesting_level:None,proposed_version:1,
///     proposed_parameter_cbb:bits,services_supported_calling:bits};
/// let mut input=[0;64]; let count=encode_initiate_request_into(request,&mut input)?;
/// let mut output=[0xa5;64]; let length=server.accept_initiate(&input[..count],&mut output)?;
/// assert_eq!(decode_initiate_response(&output[..length])?.negotiated_max_outstanding_calling,1);
/// assert_eq!(server.state(),ServerState::Associated);
/// # Ok::<(),Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct BorrowedServerAssociation<'policy, 'memory> {
    policy: ServerPolicy<'policy>,
    state: ServerState,
    limits: DecodeLimits,
    parameter_cbb: &'memory mut [u8],
    incoming: BorrowedConfirmedTracker<'memory>,
    outgoing: BorrowedConfirmedTracker<'memory>,
    negotiated: Option<Metadata>,
}
fn response(
    request: InitiateRequest<'_>,
    policy: ServerPolicy<'_>,
    fields: Negotiation,
    intersection: &Intersection<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), MmsSliceError> {
    let value = InitiateFields {
        local_detail: policy.local_detail_called,
        max_calling: fields.max_calling,
        max_called: fields.max_called,
        nesting: fields.nesting,
        version: policy.version,
        parameter_cbb: request.proposed_parameter_cbb,
        services: policy.services_supported,
    };
    let parameter = |writer: &mut Writer<'_>| {
        let length = intersection
            .octets
            .checked_add(1)
            .ok_or(SliceEncodeError::SizeOverflow)?;
        writer.header(PARAMETER_CBB, length)?;
        writer.raw(&[intersection.unused])?;
        for index in 0..intersection.octets {
            writer.raw(&[intersection.byte(index)])?;
        }
        Ok::<(), MmsSliceError>(())
    };
    crate::initiate::encode_initiate_with_parameter(INITIATE_RESPONSE, value, parameter, writer)
}
impl<'policy, 'memory> BorrowedServerAssociation<'policy, 'memory> {
    /// Start idle, borrowing immutable policy and all storage without writing it.
    pub fn new(policy: ServerPolicy<'policy>, buffers: BorrowedServerBuffers<'memory>) -> Self {
        Self::with_limits(policy, buffers, DecodeLimits::default())
    }
    /// Start idle with explicit incoming Initiate decode quotas. Policy is validated on negotiation.
    pub fn with_limits(
        policy: ServerPolicy<'policy>,
        buffers: BorrowedServerBuffers<'memory>,
        limits: DecodeLimits,
    ) -> Self {
        let BorrowedServerBuffers {
            parameter_cbb,
            incoming,
            outgoing,
        } = buffers;
        Self {
            policy,
            state: ServerState::Idle,
            limits,
            parameter_cbb,
            incoming: BorrowedConfirmedTracker::empty(incoming),
            outgoing: BorrowedConfirmedTracker::empty(outgoing),
            negotiated: None,
        }
    }
    /// Current lifecycle state.
    pub const fn state(&self) -> ServerState {
        self.state
    }
    /// Local receive budget, independent of the peer's advertised receive detail.
    pub const fn receive_pdu_limit(&self) -> usize {
        self.policy.max_confirmed_pdu_size
    }
    /// Conservative transmit budget: local capacity and the caller's advertised receive detail.
    /// Before Initiate only local capacity applies; this does not imply readiness.
    pub fn transmit_pdu_limit(&self) -> usize {
        self.negotiated
            .and_then(|metadata| metadata.fields.local_detail_calling)
            .map_or(self.policy.max_confirmed_pdu_size, |peer| {
                self.policy.max_confirmed_pdu_size.min(peer as usize)
            })
    }
    /// Retained negotiated metadata; its capability view borrows caller memory through self.
    pub fn negotiated(&self) -> Option<BorrowedNegotiatedServerParameters<'_>> {
        self.negotiated
            .map(|metadata| BorrowedNegotiatedServerParameters {
                local_detail_calling: metadata.fields.local_detail_calling,
                max_outstanding_calling: metadata.fields.max_calling,
                max_outstanding_called: metadata.fields.max_called,
                nesting_level: metadata.fields.nesting,
                parameter_cbb: BitString {
                    unused_bits: metadata.unused,
                    bytes: &self.parameter_cbb[..metadata.octets],
                },
            })
    }
    /// Accept Initiate and encode its response atomically across output/state/all caller regions.
    /// Exact negotiated limits are never silently reduced to fit local storage.
    /// All storage/output preflight finishes before any writes; success preserves unused tails.
    /// # Errors
    /// Invalid state, incoming decode/quotas, existing policy/version/zero-limit rejection,
    /// exact capability/slot/output capacity or encoded size overflow. Failure preserves
    /// state, capability bytes, both slot arrays and every output byte.
    pub fn accept_initiate(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, ServerError> {
        require_state(self.state, ServerState::Idle)?;
        let request = decode_initiate_request_with_limits(input, self.limits)?;
        let fields = negotiate(request, self.policy)?;
        let intersection =
            Intersection::new(request.proposed_parameter_cbb, self.policy.parameter_cbb);
        self.incoming
            .require_capacity(usize::from(fields.max_calling))?;
        self.outgoing
            .require_capacity(usize::from(fields.max_called))?;
        if self.parameter_cbb.len() < intersection.octets {
            return Err(ServerError::StorageTooSmall {
                resource: "parameter CBB",
                required: intersection.octets,
            });
        }
        let encode =
            |writer: &mut Writer<'_>| response(request, self.policy, fields, &intersection, writer);
        let required = measured(encode)?;
        if output.len() < required {
            return Err(
                MmsSliceError::Output(SliceEncodeError::BufferTooSmall { required }).into(),
            );
        }
        let length = encode_into(output, encode)?;
        for (index, byte) in self.parameter_cbb[..intersection.octets]
            .iter_mut()
            .enumerate()
        {
            *byte = intersection.byte(index);
        }
        self.incoming.reset(usize::from(fields.max_calling))?;
        self.outgoing.reset(usize::from(fields.max_called))?;
        self.negotiated = Some(Metadata {
            fields,
            octets: intersection.octets,
            unused: intersection.unused,
        });
        self.state = ServerState::Associated;
        Ok(length)
    }
    /// Tear down locally without zeroing buffers, wire cancellation or transport cleanup.
    pub fn close(&mut self) {
        self.state = ServerState::Idle;
        self.negotiated = None;
        self.incoming.clear();
        self.outgoing.clear();
    }
    /// Count outstanding incoming requests.
    pub fn incoming_pending_count(&self) -> usize {
        self.incoming.pending_count()
    }
    /// Count outstanding server-initiated requests.
    pub fn outgoing_pending_count(&self) -> usize {
        self.outgoing.pending_count()
    }
    /// Register a request received from the client.
    /// # Errors
    /// Invalid state, duplicate invoke ID or negotiated incoming capacity.
    pub fn register_incoming(&mut self, invoke_id: u32) -> Result<(), ServerError> {
        require_state(self.state, ServerState::Associated)?;
        self.incoming.register(invoke_id)?;
        Ok(())
    }
    pub(crate) fn preflight_incoming(&self, invoke_id: u32) -> Result<(), ServerError> {
        require_state(self.state, ServerState::Associated)?;
        self.incoming.registration_index(invoke_id)?;
        Ok(())
    }
    /// Complete an incoming request.
    /// # Errors
    /// Invalid state or unknown invoke ID.
    pub fn complete_incoming(&mut self, invoke_id: u32) -> Result<(), ServerError> {
        require_state(self.state, ServerState::Associated)?;
        self.incoming.complete(invoke_id)?;
        Ok(())
    }
    /// Register a server-initiated request independently of incoming capacity.
    /// # Errors
    /// Invalid state, duplicate invoke ID or negotiated outgoing capacity.
    pub fn register_outgoing(&mut self, invoke_id: u32) -> Result<(), ServerError> {
        require_state(self.state, ServerState::Associated)?;
        self.outgoing.register(invoke_id)?;
        Ok(())
    }
    pub(crate) fn preflight_outgoing(&self, invoke_id: u32) -> Result<(), ServerError> {
        require_state(self.state, ServerState::Associated)?;
        self.outgoing.registration_index(invoke_id)?;
        Ok(())
    }
    /// Complete a server-initiated request.
    /// # Errors
    /// Invalid state or unknown invoke ID.
    pub fn complete_outgoing(&mut self, invoke_id: u32) -> Result<(), ServerError> {
        require_state(self.state, ServerState::Associated)?;
        self.outgoing.complete(invoke_id)?;
        Ok(())
    }
    pub(crate) fn require_incoming(&self, invoke_id: u32) -> Result<(), ServerError> {
        require_state(self.state, ServerState::Associated)?;
        self.incoming.require(invoke_id)?;
        Ok(())
    }
    pub(crate) fn require_outgoing(&self, invoke_id: u32) -> Result<(), ServerError> {
        require_state(self.state, ServerState::Associated)?;
        self.outgoing.require(invoke_id)?;
        Ok(())
    }
    /// Dispatch one complete request using caller response scratch, then publish its response.
    /// Reserve the request ID before calling the handler and release it on every Result
    /// outcome. Duplicate/capacity/invalid-input errors never invoke the handler.
    /// The response scratch visible to the handler is capped by final output capacity and
    /// the directional transmit budget, allowing mutation handlers to preflight before side effects.
    /// Full Confirmed Response/Error/Reject validation requires the original invoke ID;
    /// correlated negatives preserve the association. Scratch and application side
    /// effects may change on failure; output remains wholly unchanged and previously
    /// pending requests remain tracked. Panics are outside this Result cleanup contract.
    /// # Errors
    /// State, policy/quota, codec, correlation, reported scratch length, output capacity,
    /// tracking or application failure; no partial output is published.
    pub fn dispatch_confirmed_pdu_into<H: CallerConfirmedPduHandler>(
        &mut self,
        input: &[u8],
        scratch: &mut [u8],
        output: &mut [u8],
        handler: &mut H,
    ) -> Result<usize, DispatchError<H::Error>> {
        require_state(self.state, ServerState::Associated)?;
        if input.len() > self.policy.max_confirmed_pdu_size {
            return Err(ServerError::ConfirmedPduLimit(self.policy.max_confirmed_pdu_size).into());
        }
        let request = decode_confirmed_request(input).map_err(ServerError::Confirmed)?;
        self.register_incoming(request.invoke_id)?;
        let capacity = scratch
            .len()
            .min(output.len())
            .min(self.transmit_pdu_limit());
        let scratch = &mut scratch[..capacity];
        let result = (|| {
            let length = handler
                .handle_pdu(input, scratch)
                .map_err(DispatchError::Handler)?;
            if length > scratch.len() {
                return Err(ServerError::InvalidResponseLength {
                    returned: length,
                    capacity: scratch.len(),
                }
                .into());
            }
            if length > self.transmit_pdu_limit() {
                return Err(ServerError::ConfirmedPduLimit(self.transmit_pdu_limit()).into());
            }
            validate_response(request.invoke_id, &scratch[..length])?;
            if output.len() < length {
                return Err(ServerError::Confirmed(ConfirmedError::BerSlice(
                    SliceEncodeError::BufferTooSmall { required: length },
                ))
                .into());
            }
            output[..length].copy_from_slice(&scratch[..length]);
            Ok(length)
        })();
        self.complete_incoming(request.invoke_id)?;
        result
    }
    /// Reclaim all original regions without zeroing or resumable state; no wire cleanup.
    pub fn into_buffers(self) -> BorrowedServerBuffers<'memory> {
        BorrowedServerBuffers {
            parameter_cbb: self.parameter_cbb,
            incoming: self.incoming.into_storage(),
            outgoing: self.outgoing.into_storage(),
        }
    }
}
