//! Stable local admission diagnostics; no textual error matching or guessed source positions.
use crate::{
    client::MmsClientError,
    connection::MmsConnectionError,
    ied::IedError,
    runner::{MmsRunnerError, NegativeResponse},
};
use alloc::{boxed::Box, vec::Vec};
use openiec61850_osi::TpktStreamError;
use openiec61850_platform::OperationStop;

/// Stable observation stage. Positions in a diagnostic refer to the indicated stage's input.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionStage {
    /// Local admission, before a metadata observation.
    Admission = 1,
    /// First ConfRev before types.
    RevisionBefore = 2,
    /// Complete ordered membership before types.
    MembersBefore = 3,
    /// Repeated ConfRev before types.
    RevisionBeforeAgain = 4,
    /// Member type query or FCDA AlternateAccess selection.
    MemberType = 5,
    /// First ConfRev after types.
    RevisionAfter = 6,
    /// Complete ordered membership after types.
    MembersAfter = 7,
    /// Repeated ConfRev after types.
    RevisionAfterAgain = 8,
    /// Compile selected SCL paths/basic types against all observed column schemas.
    Compile = 9,
    /// Actual RCB.DatSet before member types.
    DataSetBefore = 10,
    /// Actual RCB.RptID before member types.
    ReportIdBefore = 11,
    /// Actual RCB.DatSet after member types.
    DataSetAfter = 12,
    /// Actual RCB.RptID after member types.
    ReportIdAfter = 13,
    /// Actual multicast control root type before DataSet schema reads.
    ControlTypeBefore = 14,
    /// Actual multicast identity/DatSet/ConfRev before DataSet schema reads.
    ControlValuesBefore = 15,
    /// Repeated multicast control root type after DataSet schema reads.
    ControlTypeAfter = 16,
    /// Repeated multicast identity/DatSet/ConfRev after DataSet schema reads.
    ControlValuesAfter = 17,
    /// Repeated DataSet column type and every selected array bound before final membership.
    MemberTypeAfter = 18,
}
/// Stable refusal category. Remote codes remain separate from these local reason codes.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionReason {
    /// Invalid local argument.
    InvalidArgument = 1,
    /// Busy/completed/inapplicable local state.
    InvalidState = 2,
    /// Foreign or replaced client/association.
    ForeignClient = 3,
    /// Observed ConfRev differs from the explicit expected revision.
    RevisionMismatch = 4,
    /// Ordered membership has a different length.
    MemberCountMismatch = 5,
    /// A known ordered member does not match the expected logical FCDA.
    MemberMismatch = 6,
    /// Representation/basic profile is unsupported, rather than proved incompatible.
    Unsupported = 7,
    /// Observed/selected type or shape differs from its expected profile or prior schema.
    SchemaMismatch = 8,
    /// Selected named component is missing.
    ComponentMissing = 9,
    /// Selected named component occurs more than once.
    ComponentAmbiguous = 10,
    /// Array cardinality or selected index differs from the admitted source.
    ArrayCardinality = 11,
    /// Bounded resource quota prevents admission.
    Quota = 12,
    /// Correlated remote data-access failure.
    PeerAccess = 13,
    /// Correlated remote ConfirmedError.
    PeerService = 14,
    /// Correlated remote Reject.
    PeerReject = 15,
    /// Cooperative cancellation.
    Cancelled = 16,
    /// Original operation/request deadline elapsed.
    Deadline = 17,
    /// Underlying transport failure.
    Transport = 18,
    /// Unexpected/malformed/uncorrelated protocol outcome.
    Protocol = 19,
    /// Unsolicited reports require the original bounded handler.
    ReportHandler = 20,
    /// Internal observation invariant failed.
    Internal = 21,
    /// Decoded current control DatSet differs from the explicitly expected DataSet.
    DataSetMismatch = 22,
    /// Decoded current RCB.RptID differs from the explicitly expected report identity.
    ReportIdMismatch = 23,
    /// Actual multicast GoID/MsvID differs from the explicit expectation.
    ControlIdentityMismatch = 24,
    /// The exact immutable engineering source was explicitly retired or its owner destroyed.
    SourceRetired = 25,
}
/// Diagnostic retained independently of partial schema storage. No diagnostic grants authority.
/// Optional positions are zero-based and populated only at the actual failing loop/operation.
/// Name bytes are bounded prefixes (at most 129 octets), not necessarily UTF-8.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionDiagnostic {
    /// Exact observation stage.
    pub stage: ProjectionStage,
    /// Stable reason category.
    pub reason: ProjectionReason,
    /// Original bounded static explanation; existing string-error APIs retain this message.
    pub message: &'static str,
    /// Optional native locations, values and bounded name prefixes.
    pub detail: Box<ProjectionDiagnosticDetail>,
}
/// Native comparison evidence; absent values are unknown and must not be inferred.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProjectionDiagnosticDetail {
    /// Selected input row, when known.
    pub input: Option<usize>,
    /// DataSet-output column, when known.
    pub member: Option<usize>,
    /// Named path/AlternateAccess step, when known; interpreted according to stage.
    pub selection: Option<usize>,
    /// Expected revision, when this failure compares ConfRev.
    pub expected_revision: Option<u32>,
    /// Observed revision, only after successfully decoding it.
    pub observed_revision: Option<u32>,
    /// Expected membership/cardinality/count, when compared.
    pub expected_count: Option<usize>,
    /// Actual membership/cardinality/count, when known.
    pub observed_count: Option<usize>,
    /// Correlated remote access/error/reject code.
    pub peer_code: Option<i64>,
    /// Correlated remote error class/rejected PDU category.
    pub peer_category: Option<u32>,
    /// Bounded expected name prefix, if available at the failing comparison.
    pub expected_name: Vec<u8>,
    /// Bounded actual name prefix, if available at the failing comparison.
    pub observed_name: Vec<u8>,
    /// Expected name was observed/known at comparison; may legitimately be empty.
    pub expected_name_known: bool,
    /// Actual name was decoded at comparison; may legitimately be empty.
    pub observed_name_known: bool,
}
impl ProjectionDiagnostic {
    /// Construct an unpositioned refusal; does not infer a source/member index.
    pub fn new(stage: ProjectionStage, reason: ProjectionReason, message: &'static str) -> Self {
        Self {
            stage,
            reason,
            message,
            detail: Box::default(),
        }
    }
    pub(crate) fn at_member(mut self, member: usize) -> Self {
        self.detail.member = Some(member);
        self
    }
    pub(crate) fn at_input(mut self, input: usize, member: usize) -> Self {
        self.detail.input = Some(input);
        self.detail.member = Some(member);
        self
    }
    pub(crate) fn at_selection(mut self, selection: usize) -> Self {
        self.detail.selection = Some(selection);
        self
    }
    pub(crate) fn counts(mut self, expected: usize, observed: usize) -> Self {
        self.detail.expected_count = Some(expected);
        self.detail.observed_count = Some(observed);
        self
    }
    pub(crate) fn names(mut self, expected: &[u8], observed: &[u8]) -> Self {
        self.detail.expected_name_known = !expected.is_empty();
        self.detail.observed_name_known = !observed.is_empty();
        self.detail.expected_name = expected[..expected.len().min(129)].to_vec();
        self.detail.observed_name = observed[..observed.len().min(129)].to_vec();
        self
    }
    pub(crate) fn identity_names(self, expected: &[u8], observed: &[u8]) -> Self {
        let mut diagnostic = self.names(expected, observed);
        diagnostic.detail.expected_name_known = true;
        diagnostic.detail.observed_name_known = true;
        diagnostic
    }
    /// Classify a typed IED failure without parsing its display string. Specific comparisons
    /// attach their native positions/counts before using this generic fallback.
    pub fn from_error<E>(stage: ProjectionStage, error: &IedError<E>) -> Self {
        use ProjectionReason as R;
        let (reason, message) = match error {
            IedError::Access(_) => (R::PeerAccess, "peer data-access failure"),
            IedError::Negative(NegativeResponse::Service { .. }) => {
                (R::PeerService, "peer service failure")
            }
            IedError::Negative(NegativeResponse::Rejected(_)) => {
                (R::PeerReject, "peer rejected request")
            }
            IedError::Client(error) => (client_reason(error), "MMS client observation failure"),
            IedError::Invalid(message) => (R::InvalidState, *message),
            _ => (R::Protocol, "unexpected IED observation failure"),
        };
        let mut diagnostic = Self::new(stage, reason, message);
        match error {
            IedError::Access(code) => diagnostic.detail.peer_code = Some(*code),
            IedError::Negative(NegativeResponse::Rejected(value)) => {
                diagnostic.detail.peer_code = Some(value.value);
                diagnostic.detail.peer_category = Some(u32::from(value.pdu_type));
            }
            IedError::Negative(NegativeResponse::Service { error_class, .. }) => {
                diagnostic.detail.peer_code = Some(error_class.value);
                diagnostic.detail.peer_category = Some(u32::from(error_class.class));
            }
            IedError::Client(MmsClientError::ResultCount { expected, actual }) => {
                diagnostic.detail.expected_count = Some(*expected);
                diagnostic.detail.observed_count = Some(*actual);
            }
            _ => {}
        }
        diagnostic
    }
}
fn client_reason<E>(error: &MmsClientError<E>) -> ProjectionReason {
    use ProjectionReason as R;
    match error {
        MmsClientError::Stopped(stop) => stop_reason(*stop),
        MmsClientError::RequestTimeout(_) => R::Deadline,
        MmsClientError::Busy | MmsClientError::NotReady(_) | MmsClientError::AlreadyFailed => {
            R::InvalidState
        }
        MmsClientError::InvokeIdsExhausted
        | MmsClientError::Protocol(MmsRunnerError::PduLimit(_)) => R::Quota,
        MmsClientError::ReportControl(_) => R::SchemaMismatch,
        MmsClientError::Protocol(MmsRunnerError::VariableAccess(error)) => {
            codec_reason(error).unwrap_or(R::Protocol)
        }
        MmsClientError::Unexpected(status)
            if matches!(
                status.as_ref(),
                crate::connection::MmsPumpStatus::EndOfStream
            ) =>
        {
            R::Transport
        }
        MmsClientError::Connection(error) => match error {
            MmsConnectionError::Framing(TpktStreamError::Stopped(stop)) => stop_reason(*stop),
            MmsConnectionError::Framing(TpktStreamError::Transport(_))
            | MmsConnectionError::Shutdown(_) => R::Transport,
            _ => R::Protocol,
        },
        _ => R::Protocol,
    }
}
pub(super) fn codec_reason(
    error: &crate::variable_access::VariableAccessError,
) -> Option<ProjectionReason> {
    use crate::variable_access::VariableAccessError as V;
    match error {
        V::ResourceLimitExceeded { .. } => Some(ProjectionReason::Quota),
        V::DuplicateTypeComponent => Some(ProjectionReason::ComponentAmbiguous),
        V::UnsupportedRepresentation(_) => Some(ProjectionReason::Unsupported),
        _ => None,
    }
}
fn stop_reason(stop: OperationStop) -> ProjectionReason {
    match stop {
        OperationStop::Cancelled => ProjectionReason::Cancelled,
        OperationStop::DeadlineElapsed => ProjectionReason::Deadline,
    }
}
