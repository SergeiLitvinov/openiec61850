//! Shared bounded RCB metadata admission and original-ID response preflight; no allocator or I/O.
use super::{
    BrcbAttribute, CallerRcbAttribute, CallerRcbReference, CallerRcbValue, CallerUrcbConfig,
    UrcbAttribute,
};
use crate::{
    data::BorrowedData,
    runner::MmsOperation,
    variable_access::{
        BorrowedAccessResult, ObjectName, VariableAccessLimits,
        decode_get_named_variable_list_attributes_response_borrowed,
        decode_read_response_borrowed_with_limits,
    },
};
use core::{error::Error, fmt};
/// One fixed original-source capture's count and cumulative wire-byte quotas.
#[derive(Clone, Copy, Debug)]
pub struct CallerRcbMetadataLimits {
    /// Full dataset size, 1..4096 for this declared profile.
    pub maximum_members: usize,
    /// Aggregate complete response PDUs; positive, never refreshed between steps.
    pub maximum_response_bytes: usize,
}
/// Four acknowledged observations followed by complete-only publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerRcbMetadataPhase {
    /// Read exact configured RptID.
    ReportId,
    /// Read exact configured DatSet.
    DataSet,
    /// Read checked u32 ConfRev.
    ConfigurationRevision,
    /// Read the configured domain/item named-list attributes and full member count.
    Members,
    /// All four original-source operations acknowledged.
    Ready,
    /// Source/deadline/definitive outcome failed; no metadata publication.
    Failed,
}
/// Capture preflight, correlation or definitive peer outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerRcbMetadataError {
    /// Invalid count/byte/name profile.
    InvalidConfig,
    /// Busy/inactive/stale original operation or acknowledgement.
    InvalidState,
    /// Original fixed deadline expired.
    Deadline,
    /// Whole-query byte/count quota exceeded.
    Limit,
    /// Malformed/wrong-ID/service/scalar or extra results; original ownership remains.
    Response,
    /// Exact scalar DataAccessError; retire the original request before failing the source.
    Denied(i64),
    /// RptID/DatSet differs from immutable acknowledged configuration.
    ConfigurationMismatch,
}
impl fmt::Display for CallerRcbMetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "caller RCB metadata: {self:?}")
    }
}
impl Error for CallerRcbMetadataError {}
/// Complete observed identity. The enclosing binding establishes continuous source provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerRcbReportMetadata {
    /// Checked on-wire configuration revision.
    pub configuration_revision: u32,
    /// Complete named-list member count, including absent report positions.
    pub member_count: usize,
}
/// Detached response preflight. Private fields prevent arbitrary phase/byte mutation.
/// It is not a transferable source proof; enclosing bindings retain original association/guard.
#[derive(Clone, Copy, Debug)]
pub struct CallerRcbMetadataAck {
    id: u32,
    phase: CallerRcbMetadataPhase,
    previous_bytes: usize,
    total_bytes: usize,
    revision: u32,
    members: usize,
    failure: Option<CallerRcbMetadataError>,
}
impl CallerRcbMetadataAck {
    /// Exact original invocation already checked during preflight.
    pub const fn invoke_id(self) -> u32 {
        self.id
    }
    /// Definitive peer outcome; malformed/quota failures do not produce an acknowledgement.
    pub const fn failure(self) -> Option<CallerRcbMetadataError> {
        self.failure
    }
}
/// Transport-independent admission/readback/recovery reused by Rust and C bindings.
pub struct CallerRcbMetadataCapture {
    phase: CallerRcbMetadataPhase,
    pending: Option<u32>,
    deadline: u64,
    effective_deadline: u64,
    limits: CallerRcbMetadataLimits,
    bytes: usize,
    revision: u32,
    members: usize,
}
impl CallerRcbMetadataCapture {
    /// Construct an empty fixed-deadline capture; source ownership is a binding responsibility.
    /// # Errors
    /// Zero byte quota or member bound outside the declared 1..4096 profile.
    pub fn new(
        limits: CallerRcbMetadataLimits,
        deadline: u64,
    ) -> Result<Self, CallerRcbMetadataError> {
        if !(1..=4096).contains(&limits.maximum_members) || limits.maximum_response_bytes == 0 {
            return Err(CallerRcbMetadataError::InvalidConfig);
        }
        Ok(Self {
            phase: CallerRcbMetadataPhase::ReportId,
            pending: None,
            deadline,
            effective_deadline: deadline,
            limits,
            bytes: 0,
            revision: 0,
            members: 0,
        })
    }
    /// Current observation/recovery phase.
    pub const fn phase(&self) -> CallerRcbMetadataPhase {
        self.phase
    }
    /// Original ID retained until exact retirement, even after failure/deadline.
    pub const fn pending(&self) -> Option<u32> {
        self.pending
    }
    /// Fixed original deadline.
    pub const fn deadline_ms(&self) -> u64 {
        self.deadline
    }
    pub(super) const fn effective_deadline_ms(&self) -> u64 {
        self.effective_deadline
    }
    pub(super) fn tighten_deadline(&mut self, deadline: u64) {
        self.effective_deadline = self.effective_deadline.min(deadline);
    }
    /// Aggregate acknowledged complete PDU bytes.
    pub const fn accepted_response_bytes(&self) -> usize {
        self.bytes
    }
    /// Current typed operation contract; no unrelated service can retire this ID.
    pub const fn operation(&self) -> MmsOperation {
        if matches!(self.phase, CallerRcbMetadataPhase::Members) {
            MmsOperation::GetNamedVariableListAttributes
        } else {
            MmsOperation::Read {
                expected_count: Some(1),
            }
        }
    }
    /// Original limits, unchanged for every response.
    pub const fn limits(&self) -> CallerRcbMetadataLimits {
        self.limits
    }
    /// Preflight admission before queuing; expiry latches failure without consuming an ID.
    /// # Errors
    /// Pending/complete/failed capture or expired original deadline.
    pub fn preflight(&mut self, now: u64) -> Result<(), CallerRcbMetadataError> {
        self.check_deadline(now)?;
        if self.pending.is_some()
            || matches!(
                self.phase,
                CallerRcbMetadataPhase::Ready | CallerRcbMetadataPhase::Failed
            )
        {
            return Err(CallerRcbMetadataError::InvalidState);
        }
        Ok(())
    }
    /// Latch group expiry while retaining pending ID; Ready is not expired by startup deadlines.
    /// # Errors
    /// Expired or failed capture.
    pub fn check_deadline(&mut self, now: u64) -> Result<(), CallerRcbMetadataError> {
        if self.phase == CallerRcbMetadataPhase::Failed {
            return Err(CallerRcbMetadataError::InvalidState);
        }
        if self.phase != CallerRcbMetadataPhase::Ready && now >= self.effective_deadline {
            self.fail();
            return Err(CallerRcbMetadataError::Deadline);
        }
        Ok(())
    }
    /// Commit one already queued original ID; only call after successful typed admission.
    /// # Errors
    /// Original phase is busy/complete/failed or deadline has expired.
    pub fn admit(&mut self, id: u32, now: u64) -> Result<(), CallerRcbMetadataError> {
        self.preflight(now)?;
        self.pending = Some(id);
        Ok(())
    }
    /// Plan one mapped common scalar, absent only for dataset attributes or inactive states.
    pub fn attribute(&self, reference: CallerRcbReference<'_>) -> Option<CallerRcbAttribute> {
        let a = match self.phase {
            CallerRcbMetadataPhase::ReportId => UrcbAttribute::ReportId,
            CallerRcbMetadataPhase::DataSet => UrcbAttribute::DataSet,
            CallerRcbMetadataPhase::ConfigurationRevision => UrcbAttribute::ConfigurationRevision,
            _ => return None,
        };
        Some(
            if reference.class() == super::super::report::ReportClass::Unbuffered {
                CallerRcbAttribute::Unbuffered(a)
            } else {
                CallerRcbAttribute::Buffered(BrcbAttribute::Common(a))
            },
        )
    }
    /// Preflight an entire response with exact original ID, shared codecs/scalars and whole-query quotas.
    /// No caller or protocol state changes; inspect definitive failure before original typed retirement.
    /// # Errors
    /// No pending operation, malformed/wrong-ID/service/scalar, count/byte quotas or incomplete profile.
    #[allow(
        clippy::too_many_lines,
        reason = "Whole positive-response preflight must precede original typed retirement"
    )]
    pub fn observe(
        &self,
        reference: CallerRcbReference<'_>,
        config: CallerUrcbConfig<'_>,
        payload: &[u8],
        mut bounds: VariableAccessLimits,
    ) -> Result<CallerRcbMetadataAck, CallerRcbMetadataError> {
        let expected = self.pending.ok_or(CallerRcbMetadataError::InvalidState)?;
        if matches!(
            self.phase,
            CallerRcbMetadataPhase::Ready | CallerRcbMetadataPhase::Failed
        ) {
            return Err(CallerRcbMetadataError::InvalidState);
        }
        let total_bytes = self
            .bytes
            .checked_add(payload.len())
            .filter(|n| *n <= self.limits.maximum_response_bytes)
            .ok_or(CallerRcbMetadataError::Limit)?;
        let (id, revision, members, failure) = if self.phase == CallerRcbMetadataPhase::Members {
            bounds.max_items = self.limits.maximum_members.min(bounds.max_items);
            let (id, attributes) =
                decode_get_named_variable_list_attributes_response_borrowed(payload, bounds)
                    .map_err(|_| CallerRcbMetadataError::Response)?;
            if attributes.variables.is_empty()
                || attributes.variables.len() > self.limits.maximum_members
            {
                return Err(CallerRcbMetadataError::Limit);
            }
            (id, self.revision, attributes.variables.len(), None)
        } else {
            bounds.max_items = 1;
            let (id, values) = decode_read_response_borrowed_with_limits(payload, bounds)
                .map_err(|_| CallerRcbMetadataError::Response)?;
            if values.len() != 1 {
                return Err(CallerRcbMetadataError::Response);
            }
            let attribute = self
                .attribute(reference)
                .ok_or(CallerRcbMetadataError::InvalidState)?;
            let (revision, failure) = match values.iter().next() {
                Some(BorrowedAccessResult::Failure(code)) => {
                    (self.revision, Some(CallerRcbMetadataError::Denied(code)))
                }
                Some(BorrowedAccessResult::Success(value)) => {
                    CallerRcbValue::read(attribute, value)
                        .map_err(|_| CallerRcbMetadataError::Response)?;
                    match (self.phase, value) {
                        (CallerRcbMetadataPhase::ReportId, BorrowedData::VisibleString(v)) => (
                            self.revision,
                            (v != config.report_id.as_bytes())
                                .then_some(CallerRcbMetadataError::ConfigurationMismatch),
                        ),
                        (CallerRcbMetadataPhase::DataSet, BorrowedData::VisibleString(v)) => (
                            self.revision,
                            (v != config.data_set.as_bytes())
                                .then_some(CallerRcbMetadataError::ConfigurationMismatch),
                        ),
                        (
                            CallerRcbMetadataPhase::ConfigurationRevision,
                            BorrowedData::Unsigned(v),
                        ) => (
                            u32::try_from(v).map_err(|_| CallerRcbMetadataError::Response)?,
                            None,
                        ),
                        _ => return Err(CallerRcbMetadataError::Response),
                    }
                }
                _ => return Err(CallerRcbMetadataError::Response),
            };
            (id, revision, 0, failure)
        };
        if id != expected {
            return Err(CallerRcbMetadataError::Response);
        }
        Ok(CallerRcbMetadataAck {
            id,
            phase: self.phase,
            previous_bytes: self.bytes,
            total_bytes,
            revision,
            members,
            failure,
        })
    }
    /// Commit an exact current preflight after original typed-response retirement.
    /// # Errors
    /// Stale phase/ID/accounting, or the definitive acknowledged peer failure.
    pub fn acknowledge(&mut self, ack: CallerRcbMetadataAck) -> Result<(), CallerRcbMetadataError> {
        if self.pending != Some(ack.id)
            || self.phase != ack.phase
            || self.bytes != ack.previous_bytes
        {
            return Err(CallerRcbMetadataError::InvalidState);
        }
        self.pending = None;
        self.bytes = ack.total_bytes;
        self.revision = ack.revision;
        self.members = ack.members;
        if let Some(failure) = ack.failure {
            self.fail();
            return Err(failure);
        }
        self.phase = match self.phase {
            CallerRcbMetadataPhase::ReportId => CallerRcbMetadataPhase::DataSet,
            CallerRcbMetadataPhase::DataSet => CallerRcbMetadataPhase::ConfigurationRevision,
            CallerRcbMetadataPhase::ConfigurationRevision => CallerRcbMetadataPhase::Members,
            CallerRcbMetadataPhase::Members => CallerRcbMetadataPhase::Ready,
            _ => return Err(CallerRcbMetadataError::InvalidState),
        };
        Ok(())
    }
    /// Hide partial/completed identity and preserve any original pending request for explicit recovery.
    pub fn fail(&mut self) {
        self.phase = CallerRcbMetadataPhase::Failed;
    }
    /// Explicit local cancellation or confirmed negative retirement of exactly this capture's ID.
    /// # Errors
    /// Missing/wrong original ID; all state remains unchanged.
    pub fn retire(&mut self, id: u32) -> Result<(), CallerRcbMetadataError> {
        if self.pending != Some(id) {
            return Err(CallerRcbMetadataError::InvalidState);
        }
        self.pending = None;
        self.fail();
        Ok(())
    }
    /// Complete metadata only. The binding must additionally check continuous original-source evidence.
    pub const fn metadata(&self) -> Option<CallerRcbReportMetadata> {
        if matches!(self.phase, CallerRcbMetadataPhase::Ready) {
            Some(CallerRcbReportMetadata {
                configuration_revision: self.revision,
                member_count: self.members,
            })
        } else {
            None
        }
    }
}
/// Parse the declared full domain/item DatSet profile, never inferring VMD/association scope.
/// # Errors
/// Empty/oversized components or additional slash. Shared MMS encoding performs remaining checks.
pub fn rcb_metadata_data_set(
    config: CallerUrcbConfig<'_>,
    maximum_identifier: usize,
) -> Result<ObjectName<'_>, CallerRcbMetadataError> {
    let (domain, item) = config
        .data_set
        .split_once('/')
        .ok_or(CallerRcbMetadataError::InvalidConfig)?;
    if domain.is_empty()
        || item.is_empty()
        || domain.len() > maximum_identifier
        || item.len() > maximum_identifier
        || item.contains('/')
    {
        return Err(CallerRcbMetadataError::InvalidConfig);
    }
    Ok(ObjectName::DomainSpecific {
        domain_id: domain.as_bytes(),
        item_id: item.as_bytes(),
    })
}
