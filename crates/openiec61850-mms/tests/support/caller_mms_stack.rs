// Project-authored fixed-array association fixture shared by host and freestanding checks.
use core::convert::Infallible;
use openiec61850_acse::{
    AbortDiagnostic, AbortSource, AssociateDiagnostic, AssociateResult, BorrowedAbort,
    BorrowedAssociateRequest, BorrowedAssociateResponse, BorrowedAuthentication,
    BorrowedAuthenticationValue, BorrowedContextNames, BorrowedExternals, BorrowedReleaseRequest,
    BorrowedReleaseResponse, DecodeLimits as AcseLimits, ReleaseRequestReason,
    ReleaseResponseReason, runner::AcseBuffers,
};
use openiec61850_ber::ObjectIdentifierRef;
use openiec61850_osi::*;
use openiec61850_platform::{
    ByteStream, NeverCancel, OperationContext, PeerMetadata, ReceiveStatus, TransmitStatus,
};
use openiec61850_presentation::{runner::*, *};

struct Storage {
    rx: [u8; 4096],
    tx: [u8; 4096],
    tsdu: [u8; 4096],
    ssdu: [u8; 2048],
    connection: [u8; 2048],
    session_scratch: [u8; 2048],
    contexts: [u8; 128],
    ppdu_rx: [u8; 2048],
    ppdu_tx: [u8; 2048],
    application_context: [u8; 32],
    acse_rx: [u8; 2048],
    acse_tx: [u8; 2048],
}
impl Storage {
    fn new() -> Self {
        Self {
            rx: [0xa5; 4096],
            tx: [0xa5; 4096],
            tsdu: [0xa5; 4096],
            ssdu: [0xa5; 2048],
            connection: [0xa5; 2048],
            session_scratch: [0xa5; 2048],
            contexts: [0xa5; 128],
            ppdu_rx: [0xa5; 2048],
            ppdu_tx: [0xa5; 2048],
            application_context: [0xa5; 32],
            acse_rx: [0xa5; 2048],
            acse_tx: [0xa5; 2048],
        }
    }
    fn buffers(&mut self) -> AcseBuffers<'_> {
        AcseBuffers {
            presentation: PresentationBuffers {
                session: SessionBuffers {
                    cotp: CotpBuffers {
                        receive_frame: &mut self.rx,
                        transmit_frame: &mut self.tx,
                        receive_tsdu: &mut self.tsdu,
                    },
                    receive_ssdu: &mut self.ssdu,
                    connection: &mut self.connection,
                    transmit_session: &mut self.session_scratch,
                },
                proposed_contexts: &mut self.contexts,
                receive_presentation: &mut self.ppdu_rx,
                transmit_presentation: &mut self.ppdu_tx,
            },
            application_context: &mut self.application_context,
            receive_acse: &mut self.acse_rx,
            transmit_acse: &mut self.acse_tx,
        }
    }
    fn unchanged(&self) -> bool {
        [
            &self.rx[..],
            &self.tx,
            &self.tsdu,
            &self.ssdu,
            &self.connection,
            &self.session_scratch,
            &self.contexts,
            &self.ppdu_rx,
            &self.ppdu_tx,
            &self.application_context,
            &self.acse_rx,
            &self.acse_tx,
        ]
        .into_iter()
        .all(|bytes| bytes.iter().all(|byte| *byte == 0xa5))
    }
}
fn framing() -> TpktStreamLimits {
    TpktStreamLimits {
        maximum_packet_len: 512,
        maximum_pending_transmit: 4096,
    }
}
fn session_config(mms: bool) -> SessionRunnerConfig {
    SessionRunnerConfig {
        give_tokens_prefix: mms,
        maximum_ssdu_len: 1024,
        maximum_segment_payload: if mms { 400 } else { 124 },
        ..Default::default()
    }
}
fn options() -> SessionConnectionOptions<'static> {
    SessionConnectionOptions {
        version: 2,
        session_requirements: Some(2),
        calling_selector: Some(&[1, 2]),
        called_selector: Some(&[3, 4]),
        ..Default::default()
    }
}
fn oid(arcs: &[u32]) -> ObjectIdentifierRef<'_> {
    ObjectIdentifierRef::from_arcs(arcs).unwrap()
}
fn contexts<'a>(syntax: &'a [ObjectIdentifierRef<'a>]) -> [BorrowedContextDefinition<'a>; 2] {
    [
        BorrowedContextDefinition {
            identifier: 1,
            abstract_syntax: oid(&[2, 2, 1, 0, 1]),
            transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(syntax),
        },
        BorrowedContextDefinition {
            identifier: 3,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(syntax),
        },
    ]
}
fn results() -> [BorrowedContextResult<'static>; 2] {
    [BorrowedContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(oid(&[2, 1, 1])),
        provider_reason: None,
    }; 2]
}
fn request() -> BorrowedAssociateRequest<'static> {
    BorrowedAssociateRequest {
        application_context: oid(&[1, 0, 9506, 2, 3]),
        called: None,
        calling: None,
        authentication: Some(BorrowedAuthentication {
            mechanism: oid(&[2, 2, 3, 1]),
            value: BorrowedAuthenticationValue::Charstring(b"policy"),
        }),
        application_context_names: BorrowedContextNames::default(),
        implementation_information: Some(b"caller"),
        user_information: BorrowedExternals::from_slice(&[]),
    }
}
fn response(result: AssociateResult) -> BorrowedAssociateResponse<'static> {
    BorrowedAssociateResponse {
        application_context: oid(&[1, 0, 9506, 2, 3]),
        result,
        diagnostic: AssociateDiagnostic::User(0),
        responding: None,
        authentication: None,
        application_context_names: BorrowedContextNames::default(),
        implementation_information: None,
        user_information: BorrowedExternals::from_slice(&[]),
    }
}
fn release_request() -> BorrowedReleaseRequest<'static> {
    BorrowedReleaseRequest {
        reason: Some(ReleaseRequestReason::Normal),
        user_information: BorrowedExternals::from_slice(&[]),
    }
}
fn release_response(reason: ReleaseResponseReason) -> BorrowedReleaseResponse<'static> {
    BorrowedReleaseResponse {
        reason: Some(reason),
        user_information: BorrowedExternals::from_slice(&[]),
    }
}
fn abort() -> BorrowedAbort<'static> {
    BorrowedAbort {
        source: AbortSource::User,
        diagnostic: Some(AbortDiagnostic::ProtocolError),
        user_information: BorrowedExternals::from_slice(&[]),
    }
}

use openiec61850_mms::confirmed::*;
use openiec61850_mms::server::*;
use openiec61850_mms::{BitString, DecodeLimits as MmsLimits, InitiateRequest, runner::*};
type Upper = UpperStorage<1024>;
struct UpperStorage<const N: usize> {
    rx: [u8; N],
    tx: [u8; N],
    cbb: [u8; 8],
    incoming: [ConfirmedSlot; 4],
    outgoing: [ConfirmedSlot; 4],
}
impl<const N: usize> UpperStorage<N> {
    fn new() -> Self {
        Self {
            rx: [0xa5; N],
            tx: [0xa5; N],
            cbb: [0xa5; 8],
            incoming: [ConfirmedSlot::EMPTY; 4],
            outgoing: [ConfirmedSlot::EMPTY; 4],
        }
    }
}
fn initiate() -> InitiateRequest<'static> {
    InitiateRequest {
        local_detail_calling: Some(1024),
        proposed_max_outstanding_calling: 4,
        proposed_max_outstanding_called: 4,
        proposed_nesting_level: Some(4),
        proposed_version: 1,
        proposed_parameter_cbb: BitString {
            unused_bits: 0,
            bytes: &[0xff],
        },
        services_supported_calling: BitString {
            unused_bits: 0,
            bytes: &[0xff],
        },
    }
}
fn policy() -> ServerPolicy<'static> {
    ServerPolicy {
        max_confirmed_pdu_size: 1024,
        local_detail_called: Some(1024),
        max_outstanding_calling: 4,
        max_outstanding_called: 4,
        max_nesting_level: Some(4),
        version: 1,
        parameter_cbb: BitString {
            unused_bits: 0,
            bytes: &[0xff],
        },
        services_supported: BitString {
            unused_bits: 0,
            bytes: &[0xff],
        },
    }
}
fn client<'a>(
    storage: &'a mut Storage,
    upper: &'a mut Upper,
    mms: bool,
) -> BorrowedMmsRunner<'static, 'a> {
    client_with_deadline(storage, upper, mms, 100)
}
fn client_with_deadline<'a>(
    storage: &'a mut Storage,
    upper: &'a mut Upper,
    mms: bool,
    deadline: u64,
) -> BorrowedMmsRunner<'static, 'a> {
    client_with_tsdu_limit(storage, upper, mms, deadline, 512)
}
fn client_with_tsdu_limit<'a, const N: usize>(
    storage: &'a mut Storage,
    upper: &'a mut UpperStorage<N>,
    mms: bool,
    deadline: u64,
    maximum_tsdu: usize,
) -> BorrowedMmsRunner<'static, 'a> {
    client_with_receive_detail(storage, upper, mms, deadline, maximum_tsdu, Some(1024))
}
fn client_with_receive_detail<'a, const N: usize>(
    storage: &'a mut Storage,
    upper: &'a mut UpperStorage<N>,
    mms: bool,
    deadline: u64,
    maximum_tsdu: usize,
    receive_detail: Option<u32>,
) -> BorrowedMmsRunner<'static, 'a> {
    client_with_framing(storage, upper, mms, deadline, maximum_tsdu, receive_detail, framing())
}
fn client_with_framing<'a, const N: usize>(
    storage: &'a mut Storage,
    upper: &'a mut UpperStorage<N>,
    mms: bool,
    deadline: u64,
    maximum_tsdu: usize,
    receive_detail: Option<u32>,
    framing: TpktStreamLimits,
) -> BorrowedMmsRunner<'static, 'a> {
    let syntax = [oid(&[2, 1, 1])];
    let definitions = contexts(&syntax);
    BorrowedMmsRunner::initiator::<Infallible>(
        1,
        framing,
        maximum_tsdu,
        SessionRunnerConfig { maximum_ssdu_len: maximum_tsdu.max(1024), ..session_config(mms) },
        options(),
        DecodeLimits::default(),
        Some(&[1]),
        Some(&[2]),
        BorrowedContexts::from_slice(&definitions),
        1,
        3,
        AcseLimits::default(),
        MmsLimits::default(),
        &request(),
        InitiateRequest { local_detail_calling: receive_detail, ..initiate() },
        deadline,
        MmsBuffers {
            acse: storage.buffers(),
            receive_mms: &mut upper.rx,
            transmit_mms: &mut upper.tx,
        },
        &mut upper.incoming,
    )
    .unwrap()
}
fn server<'a>(
    storage: &'a mut Storage,
    upper: &'a mut Upper,
    mms: bool,
) -> BorrowedMmsRunner<'static, 'a> {
    server_with_tsdu_limit(storage, upper, mms, 512)
}
fn server_with_tsdu_limit<'a>(
    storage: &'a mut Storage,
    upper: &'a mut Upper,
    mms: bool,
    maximum_tsdu: usize,
) -> BorrowedMmsRunner<'static, 'a> {
    server_with_policy(storage, upper, mms, maximum_tsdu, policy())
}
fn server_with_policy<'a>(
    storage: &'a mut Storage,
    upper: &'a mut Upper,
    mms: bool,
    maximum_tsdu: usize,
    policy: ServerPolicy<'static>,
) -> BorrowedMmsRunner<'static, 'a> {
    server_with_session(storage, upper, maximum_tsdu, policy, session_config(mms))
}
fn server_with_session<'a, const N: usize>(
    storage: &'a mut Storage,
    upper: &'a mut UpperStorage<N>,
    maximum_tsdu: usize,
    policy: ServerPolicy<'static>,
    session: SessionRunnerConfig,
) -> BorrowedMmsRunner<'static, 'a> {
    BorrowedMmsRunner::responder::<Infallible>(
        2,
        framing(),
        maximum_tsdu,
        session,
        DecodeLimits::default(),
        1,
        3,
        AcseLimits::default(),
        MmsLimits::default(),
        policy,
        MmsBuffers {
            acse: storage.buffers(),
            receive_mms: &mut upper.rx,
            transmit_mms: &mut upper.tx,
        },
        BorrowedServerBuffers {
            parameter_cbb: &mut upper.cbb,
            incoming: &mut upper.incoming,
            outgoing: &mut upper.outgoing,
        },
    )
    .unwrap()
}
