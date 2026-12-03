//! Original-association control profile discovery with independent caller PDU retention.
use super::{
    BorrowedData, BorrowedType, ByteStream, CallerControlAttachError, CallerControlAttribute,
    CallerControlCommand, CallerControlError, CallerControlNumbers, CallerControlReference,
    CallerControlSchemas, CallerControlSession, CallerControlSessionError, CallerIedClient,
    CallerIedClientError, CallerMmsPollError, CallerMmsPollTurn, ControlModel, DataLimits,
    MmsResponseLimits, OperationContext, TypeLimits, fmt,
};
use crate::{
    runner::{BorrowedMmsResponseValue, MmsPhase},
    variable_access::{BorrowedAccessResult, type_description::decode_response_borrowed},
};
use core::convert::Infallible;

/// Independent caller metadata regions. No region is erased, and incoming pages are copied
/// only after full schema/capacity/quota validation. Optional unused regions may be empty.
pub struct CallerControlMetadataStorage<'a> {
    /// Oper attributes complete response PDU.
    pub operate: &'a mut [u8],
    /// SBOw attributes PDU, required only for observed SboEnhanced.
    pub select_with_value: &'a mut [u8],
    /// Explicitly requested Cancel attributes PDU.
    pub cancel: &'a mut [u8],
}
/// Fixed metadata query limits; receive/protocol/workspace storage is additional.
#[derive(Clone, Copy, Debug)]
pub struct CallerControlDiscoveryLimits {
    /// Complete resolved type tree/name/PDU profile, used unchanged across metadata responses.
    pub types: TypeLimits,
    /// Shared command template validation profile; actual command is checked at session start.
    pub data: DataLimits,
    /// Aggregate complete retained metadata PDU bytes.
    pub max_pdu_bytes: usize,
}
/// Read-only online discovery steps; none consumes ctlNum or selects/operates an object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerControlDiscoveryPhase {
    /// CF.ctlModel Read.
    Model,
    /// Exact CO.Oper type attributes.
    Operate,
    /// Exact CO.SBOw metadata for enhanced SBO only.
    SelectWithValue,
    /// Explicit CO.Cancel metadata lookup.
    Cancel,
    /// All requested profile fields retained and validated.
    Complete,
    /// Discovery failed; original client and raw buffers can be recovered.
    Failed,
}
/// Discovery uses the existing original-client/profile/deadline/access error vocabulary.
pub type CallerControlDiscoveryError<E> = CallerControlSessionError<E>;
/// Rejected discovery returns original client and untouched regions.
pub struct CallerControlDiscoveryAttachError<'p, 'm, 'o, 'r, 'b> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    storage: CallerControlMetadataStorage<'b>,
    reason: CallerControlDiscoveryError<Infallible>,
}
impl fmt::Debug for CallerControlDiscoveryAttachError<'_, '_, '_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerControlDiscoveryAttachError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl<'p, 'm, 'o, 'r, 'b> CallerControlDiscoveryAttachError<'p, 'm, 'o, 'r, 'b> {
    /// Inspect preflight refusal.
    pub const fn reason(&self) -> &CallerControlDiscoveryError<Infallible> {
        &self.reason
    }
    /// Recover unchanged association and metadata owners.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        CallerControlMetadataStorage<'b>,
    ) {
        (self.client, self.storage)
    }
}
/// Completed schemas borrow independent caller metadata, never client receive memory.
/// Sequential peer reads are observed provenance, not an atomic model snapshot.
#[derive(Clone, Copy, Debug)]
pub struct CallerDiscoveredControlProfile<'a> {
    /// Observed model.
    pub model: ControlModel,
    /// Exact observed Oper schema.
    pub operate: BorrowedType<'a>,
    /// Observed SBOw schema for SboEnhanced only.
    pub select_with_value: Option<BorrowedType<'a>>,
    /// Explicitly requested observed Cancel schema.
    pub cancel: Option<BorrowedType<'a>>,
}
impl<'a> CallerDiscoveredControlProfile<'a> {
    /// Compose schemas with an explicit normal SBO token supplied by the declared peer profile.
    /// Discovery never issues a mutating SBO Read to obtain such a token.
    pub const fn schemas(self, normal_sbo_token: Option<&'a [u8]>) -> CallerControlSchemas<'a> {
        CallerControlSchemas {
            operate: self.operate,
            select_with_value: self.select_with_value,
            cancel: self.cancel,
            normal_sbo_token,
        }
    }
}
/// Move-only completed profile plus the exact original client; direct session attachment
/// preserves their association relationship and the observed reference/type quotas.
pub struct CallerControlDiscoveryResult<'c, 'p, 'm, 'o, 'r, 'b> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    reference: CallerControlReference<'c>,
    profile: CallerDiscoveredControlProfile<'b>,
    limits: CallerControlDiscoveryLimits,
}
impl<'c, 'p, 'm, 'o, 'r, 'b> CallerControlDiscoveryResult<'c, 'p, 'm, 'o, 'r, 'b> {
    /// Inspect detached immutable metadata; copying this view does not authenticate another client.
    pub const fn profile(&self) -> CallerDiscoveredControlProfile<'b> {
        self.profile
    }
    /// Bind one immutable command directly on the original discovered association.
    /// # Errors
    /// Normal token/profile/owners/command-number or workspace admission failure.
    #[allow(
        clippy::result_large_err,
        reason = "Preserve original caller client/workspace without allocation"
    )]
    pub fn into_session<'t, 'w, 'q>(
        self,
        command: CallerControlCommand<'t>,
        normal_sbo_token: Option<&'t [u8]>,
        workspace: &'w mut [u8],
        numbers: &'q mut CallerControlNumbers,
        deadline: u64,
    ) -> Result<
        CallerControlSession<'t, 'p, 'm, 'o, 'r, 'w, 'q>,
        CallerControlAttachError<'p, 'm, 'o, 'r, 'w>,
    >
    where
        'c: 't,
        'b: 't,
    {
        CallerControlSession::new(
            self.client,
            self.reference,
            self.profile.model,
            self.profile.schemas(normal_sbo_token),
            command,
            workspace,
            numbers,
            self.limits.types,
            self.limits.data,
            deadline,
        )
    }
    /// Detach original client and immutable profile explicitly; association provenance is then application-owned.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        CallerDiscoveredControlProfile<'b>,
    ) {
        (self.client, self.profile)
    }
}
/// Exclusive read-only online profile plan with one unchanged deadline and fresh original IDs.
/// Compound discovery never selects a control, allocates ctlNum, retries optional fields or
/// invents unsupported Cancel/SBOw metadata. Drop does no I/O; cancel/recover a pending query.
pub struct CallerControlDiscovery<'c, 'p, 'm, 'o, 'r, 'b> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    reference: CallerControlReference<'c>,
    storage: CallerControlMetadataStorage<'b>,
    limits: CallerControlDiscoveryLimits,
    deadline: u64,
    discover_cancel: bool,
    phase: CallerControlDiscoveryPhase,
    pending: Option<u32>,
    model: Option<ControlModel>,
    operate_length: usize,
    select_length: usize,
    cancel_length: usize,
    pdu_bytes: usize,
}
impl<'c, 'p, 'm, 'o, 'r, 'b> CallerControlDiscovery<'c, 'p, 'm, 'o, 'r, 'b> {
    /// Require the original idle association and declared metadata regions. Cancel is explicit;
    /// optional SBOw region is required later only if ctlModel observes SboEnhanced.
    /// # Errors
    /// Invalid buffers/budget/item capacity or busy/nonassociated client; owners returned.
    #[allow(
        clippy::result_large_err,
        reason = "Return original association and caller metadata without allocation"
    )]
    pub fn new(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        reference: CallerControlReference<'c>,
        storage: CallerControlMetadataStorage<'b>,
        limits: CallerControlDiscoveryLimits,
        discover_cancel: bool,
        deadline: u64,
    ) -> Result<Self, CallerControlDiscoveryAttachError<'p, 'm, 'o, 'r, 'b>> {
        let admission = (|| {
            if client.mms().phase() != MmsPhase::Associated || client.mms().pending_count() != 0 {
                return Err(CallerControlDiscoveryError::State);
            }
            if storage.operate.is_empty()
                || (discover_cancel && storage.cancel.is_empty())
                || limits.max_pdu_bytes == 0
            {
                return Err(CallerControlDiscoveryError::Profile(
                    CallerControlError::Capacity,
                ));
            }
            let mut item = [0u8; 256];
            let capacity = client.item.len().min(item.len());
            for attribute in [
                CallerControlAttribute::Model,
                CallerControlAttribute::Operate,
                CallerControlAttribute::SelectWithValue,
            ] {
                reference
                    .attribute_into(
                        attribute,
                        client.limits.max_identifier_length,
                        &mut item[..capacity],
                    )
                    .map_err(|e| {
                        CallerControlDiscoveryError::Client(CallerIedClientError::Reference(e))
                    })?;
            }
            if discover_cancel {
                reference
                    .attribute_into(
                        CallerControlAttribute::Cancel,
                        client.limits.max_identifier_length,
                        &mut item[..capacity],
                    )
                    .map_err(|e| {
                        CallerControlDiscoveryError::Client(CallerIedClientError::Reference(e))
                    })?;
            }
            Ok(())
        })();
        if let Err(reason) = admission {
            return Err(CallerControlDiscoveryAttachError {
                client,
                storage,
                reason,
            });
        }
        Ok(Self {
            client,
            reference,
            storage,
            limits,
            deadline,
            discover_cancel,
            phase: CallerControlDiscoveryPhase::Model,
            pending: None,
            model: None,
            operate_length: 0,
            select_length: 0,
            cancel_length: 0,
            pdu_bytes: 0,
        })
    }
    /// Current acknowledged lookup step.
    pub const fn phase(&self) -> CallerControlDiscoveryPhase {
        self.phase
    }
    /// Original pending request ID.
    pub const fn pending(&self) -> Option<u32> {
        self.pending
    }
    /// Retained aggregate metadata bytes; incomplete profile is not exposed.
    pub const fn retained_bytes(&self) -> usize {
        self.pdu_bytes
    }
    /// Inspect original client without parallel mutation.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        &self.client
    }
    /// One injected transport turn under the original discovery deadline.
    /// # Errors
    /// Original transport/protocol error; explicit cancellation/recovery required.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        let context = context.with_deadline(self.deadline);
        self.deadline = context.deadline_ms();
        context.checkpoint().map_err(|stop| {
            CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(stop))
        })?;
        self.client.poll_next(stream, context)
    }
    /// Route interleaved reports independently of metadata and original deadline.
    /// # Errors
    /// Original DATA/router/backpressure failure.
    pub fn accept_reports<E>(
        &self,
        epoch: u64,
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
        self.client.accept_report_router(epoch, router)
    }
    /// Route interleaved original-client reports with a fixed partial-assembly deadline.
    /// Service IDs, group deadlines and recovery ownership remain unchanged. Failed
    /// admission retains the packet for explicit handling; no polling or I/O is performed.
    /// Epoch/binding provenance remains an application responsibility.
    /// # Errors
    /// Original DATA/session admission, selected queue pressure, clock or deadline failure.
    pub fn accept_reports_with_deadline<E>(
        &self,
        epoch: u64,
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
        now: u64,
        deadline: u64,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
        self.client
            .accept_report_router_with_deadline(epoch, router, now, deadline)
    }
    /// Admit one next scalar/metadata request without automatic chaining.
    /// # Errors
    /// Deadline/pending state, required SBOw storage or original request admission.
    pub fn advance<E>(&mut self, now: u64) -> Result<Option<u32>, CallerControlDiscoveryError<E>> {
        use CallerControlDiscoveryPhase as P;
        if matches!(self.phase, P::Complete | P::Failed) {
            return Ok(None);
        }
        if now >= self.deadline {
            self.cancel::<E>()?;
            return Err(CallerControlDiscoveryError::Deadline);
        }
        if self.pending.is_some() {
            return Err(CallerControlDiscoveryError::State);
        }
        if self.phase == P::SelectWithValue && self.storage.select_with_value.is_empty() {
            self.phase = P::Failed;
            return Err(CallerControlDiscoveryError::Profile(
                CallerControlError::Capacity,
            ));
        }
        let id = if self.phase == P::Model {
            self.client
                .read_control_model(self.reference, self.deadline)
        } else {
            let attribute = match self.phase {
                P::Operate => CallerControlAttribute::Operate,
                P::SelectWithValue => CallerControlAttribute::SelectWithValue,
                P::Cancel => CallerControlAttribute::Cancel,
                _ => return Err(CallerControlDiscoveryError::State),
            };
            self.client.control_attributes(
                self.reference,
                attribute,
                self.limits.types,
                self.deadline,
            )
        }
        .map_err(CallerControlDiscoveryError::Client)?;
        self.pending = Some(id);
        Ok(Some(id))
    }
    /// Accept exact original response; schema/budget/capacity checks precede region writes.
    /// # Errors
    /// Unsupported ctlModel/template, negative/access/shape/deadline or storage/resource failure.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep complete phase admission and state commit together"
    )]
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        mut limits: MmsResponseLimits,
    ) -> Result<CallerControlDiscoveryPhase, CallerControlDiscoveryError<E>> {
        use CallerControlDiscoveryPhase as P;
        if matches!(self.phase, P::Complete | P::Failed) {
            return Err(CallerControlDiscoveryError::State);
        }
        let id = self.pending.ok_or(CallerControlDiscoveryError::State)?;
        if now >= self.deadline {
            self.cancel::<E>()?;
            return Err(CallerControlDiscoveryError::Deadline);
        }
        limits.types = self.limits.types;
        let outcome = (|| {
            let length = self
                .client
                .client
                .received_payload::<E>()
                .map_err(|e| CallerControlDiscoveryError::Client(CallerIedClientError::Mms(e)))?
                .len();
            let response = self
                .client
                .accept_response(now, limits)
                .map_err(|e| CallerControlDiscoveryError::Client(CallerIedClientError::Mms(e)))?;
            if response.invoke_id != id {
                return Err(CallerControlDiscoveryError::Response);
            }
            match response.value {
                BorrowedMmsResponseValue::Negative(_) => Err(CallerControlDiscoveryError::Negative),
                BorrowedMmsResponseValue::Read(values) if self.phase == P::Model => {
                    match values.iter().next() {
                        Some(BorrowedAccessResult::Success(BorrowedData::Integer(value))) => Ok((
                            Some(
                                ControlModel::from_wire(value)
                                    .map_err(CallerControlDiscoveryError::Profile)?,
                            ),
                            0,
                            self.pdu_bytes,
                        )),
                        Some(BorrowedAccessResult::Failure(code)) => {
                            Err(CallerControlDiscoveryError::Denied(code))
                        }
                        _ => Err(CallerControlDiscoveryError::Response),
                    }
                }
                BorrowedMmsResponseValue::VariableAccessAttributes(attributes)
                    if self.phase != P::Model =>
                {
                    super::termination::validate_control_schema(
                        attributes.description,
                        self.limits.types,
                        self.limits.data,
                    )
                    .map_err(CallerControlDiscoveryError::Profile)?;
                    let capacity = match self.phase {
                        P::Operate => self.storage.operate.len(),
                        P::SelectWithValue => self.storage.select_with_value.len(),
                        P::Cancel => self.storage.cancel.len(),
                        _ => return Err(CallerControlDiscoveryError::State),
                    };
                    let total = self
                        .pdu_bytes
                        .checked_add(length)
                        .filter(|n| *n <= self.limits.max_pdu_bytes)
                        .ok_or(CallerControlDiscoveryError::Profile(
                            CallerControlError::Capacity,
                        ))?;
                    if length > capacity {
                        return Err(CallerControlDiscoveryError::Profile(
                            CallerControlError::Capacity,
                        ));
                    }
                    Ok((None, length, total))
                }
                _ => Err(CallerControlDiscoveryError::Response),
            }
        })();
        if self.client.mms().pending_operation(id).is_none() {
            self.pending = None;
        }
        let (model, length, total) = match outcome {
            Ok(value) => value,
            Err(e) => {
                self.phase = P::Failed;
                return Err(e);
            }
        };
        if let Some(model) = model {
            self.model = Some(model);
        } else {
            let payload =
                self.client.client.received_payload::<E>().map_err(|e| {
                    CallerControlDiscoveryError::Client(CallerIedClientError::Mms(e))
                })?;
            let (region, retained_length) = match self.phase {
                P::Operate => (&mut self.storage.operate, &mut self.operate_length),
                P::SelectWithValue => {
                    (&mut self.storage.select_with_value, &mut self.select_length)
                }
                P::Cancel => (&mut self.storage.cancel, &mut self.cancel_length),
                _ => return Err(CallerControlDiscoveryError::State),
            };
            region[..length].copy_from_slice(payload);
            *retained_length = length;
            self.pdu_bytes = total;
        }
        self.phase = match self.phase {
            P::Model => P::Operate,
            P::Operate if self.model == Some(ControlModel::SboEnhanced) => P::SelectWithValue,
            P::Operate | P::SelectWithValue if self.discover_cancel => P::Cancel,
            P::Operate | P::SelectWithValue | P::Cancel => P::Complete,
            _ => return Err(CallerControlDiscoveryError::State),
        };
        Ok(self.phase)
    }
    /// Retire a local query and hide incomplete metadata; never claims remote model stability.
    /// # Errors
    /// Original cancellation failure leaves pending metadata available for recovery.
    pub fn cancel<E>(&mut self) -> Result<(), CallerControlDiscoveryError<E>> {
        if self.phase == CallerControlDiscoveryPhase::Complete {
            return Ok(());
        }
        self.phase = CallerControlDiscoveryPhase::Failed;
        if let Some(id) = self.pending {
            if self.client.mms().pending_operation(id).is_some() {
                self.client.mms_mut().cancel(id).map_err(|e| {
                    CallerControlDiscoveryError::Client(CallerIedClientError::Mms(e))
                })?;
            }
            self.pending = None;
        }
        Ok(())
    }
    /// Detach a complete retained profile with the exact original client for direct session creation.
    /// # Errors
    /// Incomplete plan returned intact for explicit cancellation/recovery.
    #[allow(
        clippy::result_large_err,
        reason = "Return original discovery owners without allocation"
    )]
    /// # Panics
    /// Only if an internal invariant of preflighted mappings or immutable validated storage is broken.
    pub fn into_result(self) -> Result<CallerControlDiscoveryResult<'c, 'p, 'm, 'o, 'r, 'b>, Self> {
        if self.phase != CallerControlDiscoveryPhase::Complete {
            return Err(self);
        }
        let operate: &'b [u8] = self.storage.operate;
        let select: &'b [u8] = self.storage.select_with_value;
        let cancel: &'b [u8] = self.storage.cancel;
        let profile = CallerDiscoveredControlProfile {
            model: self.model.expect("completed model"),
            operate: retained(operate, self.operate_length, self.limits.types),
            select_with_value: (self.select_length != 0)
                .then(|| retained(select, self.select_length, self.limits.types)),
            cancel: (self.cancel_length != 0)
                .then(|| retained(cancel, self.cancel_length, self.limits.types)),
        };
        Ok(CallerControlDiscoveryResult {
            client: self.client,
            reference: self.reference,
            profile,
            limits: self.limits,
        })
    }
    /// Recover original client/raw metadata and phase/pending state; no implicit cancellation.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        CallerControlMetadataStorage<'b>,
        CallerControlDiscoveryPhase,
        Option<u32>,
    ) {
        (self.client, self.storage, self.phase, self.pending)
    }
}
fn retained(bytes: &[u8], length: usize, limits: TypeLimits) -> BorrowedType<'_> {
    decode_response_borrowed(&bytes[..length], limits)
        .expect("validated retained control metadata")
        .1
        .description
}
