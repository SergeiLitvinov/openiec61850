//! Exclusive immutable-command lifecycle on original caller-memory association.
mod lifecycle;
use super::{
    BorrowedData, BorrowedType, ByteStream, CallerControlAttribute, CallerControlCommand,
    CallerControlError, CallerControlReference, CallerIedClient, CallerIedClientError,
    CallerMmsPollError, CallerMmsPollTurn, CallerTerminationBinding, CommandTermination,
    ControlModel, DataLimits, Error, MmsResponseLimits, OperationContext, TypeLimits, fmt,
};
use crate::{
    runner::{BorrowedMmsResponse, BorrowedMmsResponseValue, MmsPhase},
    variable_access::{
        BorrowedAccessResult, WriteResult, information_report::InformationReportLimits,
    },
};
use core::convert::Infallible;
pub use lifecycle::*;

/// Caller-owned association command-number budget; never wraps or resets implicitly.
/// Retain this exact sequence for all control sessions on one association; creating a new
/// sequence is an explicit application decision and does not prove reconnection.
#[derive(Debug)]
pub struct CallerControlNumbers {
    next: u16,
}
impl CallerControlNumbers {
    /// Start at an explicit number 0..255, or exhausted sentinel 256.
    /// # Errors
    /// Outside the declared one-association budget.
    pub fn new(next: u16) -> Result<Self, CallerControlSessionError<Infallible>> {
        if next > 256 {
            return Err(CallerControlSessionError::NumberExhausted);
        }
        Ok(Self { next })
    }
    /// Next unused number; None means exhausted.
    pub const fn next(&self) -> Option<u8> {
        if self.next < 256 {
            Some(self.next.to_le_bytes()[0])
        } else {
            None
        }
    }
}
/// Exact observed service schemas, retained independently of client receive storage.
#[derive(Clone, Copy)]
pub struct CallerControlSchemas<'a> {
    /// Original Oper metadata; also used to validate command and correlate termination.
    pub operate: BorrowedType<'a>,
    /// Exact SBOw metadata for enhanced selection.
    pub select_with_value: Option<BorrowedType<'a>>,
    /// Exact Cancel metadata; absent means explicit wire Cancel unavailable.
    pub cancel: Option<BorrowedType<'a>>,
    /// Exact expected nonempty normal SBO token from the declared peer profile (<=129 bytes).
    /// No token spelling/derivation is invented by the library.
    pub normal_sbo_token: Option<&'a [u8]>,
}

impl fmt::Debug for CallerControlSchemas<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerControlSchemas")
            .field("has_sbow", &self.select_with_value.is_some())
            .field("has_cancel", &self.cancel.is_some())
            .field("has_sbo_token", &self.normal_sbo_token.is_some())
            .finish_non_exhaustive()
    }
}
/// Explicit one-command state; successful Oper Write is not enhanced completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerControlPhase {
    /// Command may be selected or directly operated according to observed model.
    Idle,
    /// Original Select request awaits acknowledgement.
    Selecting,
    /// Selection acknowledged; the immutable same command can Operate/Cancel.
    Selected,
    /// Original Oper request awaits acknowledgement, potentially with early termination.
    Operating,
    /// Oper acknowledged; enhanced termination pending.
    AwaitTermination,
    /// Normal scheduled Oper acknowledged; explicit application outcome reconciliation required.
    Scheduled,
    /// Original Cancel request awaits acknowledgement.
    Canceling,
    /// Ordinary operation/outcome completed, without pending original IDs.
    Complete,
    /// Explicit Cancel acknowledged.
    Cancelled,
    /// Failure/cancellation; remote selection/outcome may remain uncertain.
    Failed,
}
/// Original control lifecycle failure.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerControlSessionError<E> {
    /// Original IED/MMS mapping, queue or response error.
    Client(CallerIedClientError<E>),
    /// Checked schema/payload/correlation failure.
    Profile(CallerControlError),
    /// Invalid state/model/token/profile or nonexclusive/nonassociated client.
    State,
    /// No remaining one-association command number; never wrap.
    NumberExhausted,
    /// Original command deadline expired.
    Deadline,
    /// Scalar Read/Write access denial.
    Denied(i64),
    /// Original confirmed negative reply.
    Negative,
    /// Wrong scalar/service/token/correlation shape.
    Response,
}
impl<E: fmt::Display> fmt::Display for CallerControlSessionError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(e) => e.fmt(f),
            Self::Profile(e) => e.fmt(f),
            Self::State => f.write_str("caller control session state"),
            Self::NumberExhausted => f.write_str("caller control number exhausted"),
            Self::Deadline => f.write_str("caller control deadline"),
            Self::Denied(code) => write!(f, "caller control access {code}"),
            Self::Negative => f.write_str("caller control negative response"),
            Self::Response => f.write_str("caller control response"),
        }
    }
}
impl<E: core::error::Error + 'static> Error for CallerControlSessionError<E> {}
/// Failed admission returns original client and unchanged payload workspace.
pub struct CallerControlAttachError<'p, 'm, 'o, 'r, 'b> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    workspace: &'b mut [u8],
    reason: CallerControlSessionError<Infallible>,
}
impl fmt::Debug for CallerControlAttachError<'_, '_, '_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerControlAttachError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl<'p, 'm, 'o, 'r, 'b> CallerControlAttachError<'p, 'm, 'o, 'r, 'b> {
    /// Inspect rejected profile/owners.
    pub const fn reason(&self) -> &CallerControlSessionError<Infallible> {
        &self.reason
    }
    /// Recover the unchanged client and payload workspace.
    pub fn into_parts(self) -> (CallerIedClient<'p, 'm, 'o, 'r>, &'b mut [u8]) {
        (self.client, self.workspace)
    }
}
/// Explicit local control recovery record; no rollback/disconnection is inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerControlRecovery {
    /// Current acknowledged phase.
    pub phase: CallerControlPhase,
    /// Original pending MMS request.
    pub pending: Option<u32>,
    /// Number reserved after first successful request admission, if any.
    pub command_number: Option<u8>,
    /// Selection mutation admitted without acknowledged Oper/Cancel completion.
    pub selection_possible: bool,
    /// Oper mutation admitted without acknowledged terminal outcome/Cancel.
    pub outcome_possible: bool,
    /// Correlated early/latest enhanced termination, even on subsequent Write failure.
    pub termination: Option<CommandTermination>,
}
/// One immutable command, original client and explicit association number sequence.
/// Supplied model/schemas/token require application provenance from this original peer.
/// Command/origin/activation/check inputs cannot change between Select/Operate/Cancel.
/// One fixed deadline spans Select, Operate and termination; explicit Cancel supplies
/// its own cleanup deadline. No implicit Select/Cancel/retry/reconnect, allocation or Drop I/O.
/// Recover and reconcile/close the external transport when abandoning uncertain state.
pub struct CallerControlSession<'c, 'p, 'm, 'o, 'r, 'b, 'q> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    reference: CallerControlReference<'c>,
    schemas: CallerControlSchemas<'c>,
    command: CallerControlCommand<'c>,
    workspace: &'b mut [u8],
    numbers: &'q mut CallerControlNumbers,
    deadline: u64,
    types: TypeLimits,
    data: DataLimits,

    lifecycle: CallerControlLifecycle,
}
impl<'c, 'p, 'm, 'o, 'r, 'b, 'q> CallerControlSession<'c, 'p, 'm, 'o, 'r, 'b, 'q> {
    /// Adopt an exclusive original association and explicitly observed model/schema profile.
    /// Only owners/profile/address admission occurs; payload is validated before any command.
    /// # Errors
    /// Busy/nonassociated client, required metadata/token, exhausted numbers or item capacity.
    #[allow(
        clippy::result_large_err,
        reason = "Return original caller owners without allocation"
    )]
    #[allow(
        clippy::too_many_arguments,
        reason = "All independent caller owners and validation budgets are explicit"
    )]
    pub fn new(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        reference: CallerControlReference<'c>,
        model: ControlModel,
        schemas: CallerControlSchemas<'c>,
        command: CallerControlCommand<'c>,
        workspace: &'b mut [u8],
        numbers: &'q mut CallerControlNumbers,
        types: TypeLimits,
        data: DataLimits,
        deadline: u64,
    ) -> Result<Self, CallerControlAttachError<'p, 'm, 'o, 'r, 'b>> {
        let admission = (|| {
            if client.mms().phase() != MmsPhase::Associated || client.mms().pending_count() != 0 {
                return Err(CallerControlSessionError::State);
            }
            numbers
                .next()
                .ok_or(CallerControlSessionError::NumberExhausted)?;
            if workspace.is_empty()
                || (model == ControlModel::SboEnhanced && schemas.select_with_value.is_none())
                || (model == ControlModel::SboNormal
                    && schemas
                        .normal_sbo_token
                        .is_none_or(|token| token.is_empty() || token.len() > 129))
            {
                return Err(CallerControlSessionError::State);
            }
            let mut item = [0u8; 256];
            let capacity = client.item.len().min(item.len());
            for attribute in [
                Some(CallerControlAttribute::Operate),
                model.sbo().then_some(if model == ControlModel::SboNormal {
                    CallerControlAttribute::Select
                } else {
                    CallerControlAttribute::SelectWithValue
                }),
                schemas.cancel.map(|_| CallerControlAttribute::Cancel),
            ]
            .into_iter()
            .flatten()
            {
                reference
                    .attribute_into(
                        attribute,
                        client.limits.max_identifier_length,
                        &mut item[..capacity],
                    )
                    .map_err(|e| {
                        CallerControlSessionError::Client(CallerIedClientError::Reference(e))
                    })?;
            }
            CallerControlLifecycle::new(
                model,
                super::scheduled_activation(command.operate_at),
                numbers,
            )
        })();
        let lifecycle = match admission {
            Ok(number) => number,
            Err(reason) => {
                return Err(CallerControlAttachError {
                    client,
                    workspace,
                    reason,
                });
            }
        };
        Ok(Self {
            client,
            reference,
            schemas,
            command,
            workspace,
            numbers,
            deadline,
            types,
            data,
            lifecycle,
        })
    }
    /// Current acknowledged state.
    pub const fn phase(&self) -> CallerControlPhase {
        self.lifecycle.recovery.phase
    }
    /// Inspect original association without parallel mutation.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        &self.client
    }
    /// Explicit local uncertainty, including early reports.
    pub const fn recovery(&self) -> CallerControlRecovery {
        self.lifecycle.recovery()
    }
    /// One injected original transport turn, bounded by original command/current cleanup deadline.
    /// # Errors
    /// Original transport/protocol failure; explicit local abandonment required.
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
    fn live<E>(&mut self, now: u64) -> Result<(), CallerControlSessionError<E>> {
        if now >= self.deadline {
            self.abandon::<E>()?;
            return Err(CallerControlSessionError::Deadline);
        }
        if self.lifecycle.recovery.pending.is_some() {
            return Err(CallerControlSessionError::State);
        }
        Ok(())
    }
    fn queue_write<E>(
        &mut self,
        attribute: CallerControlAttribute,
        schema: BorrowedType<'_>,
    ) -> Result<u32, CallerControlSessionError<E>> {
        let payload = self
            .command
            .payload_into(
                attribute,
                schema,
                self.lifecycle.number,
                false,
                self.types,
                self.data,
                self.workspace,
            )
            .map_err(CallerControlSessionError::Profile)?;
        self.client
            .write_control(self.reference, payload, self.deadline)
            .map_err(CallerControlSessionError::Client)
    }
    /// Explicit model-specific Select; original Oper payload is preflighted before selection.
    /// # Errors
    /// Wrong model/state, deadline, invalid command or original queue admission.
    pub fn begin_select<E>(&mut self, now: u64) -> Result<u32, CallerControlSessionError<E>> {
        self.lifecycle
            .preflight::<E>(CallerControlStep::Select, self.numbers)?;
        if self.lifecycle.recovery.phase != CallerControlPhase::Idle || !self.lifecycle.model.sbo()
        {
            return Err(CallerControlSessionError::State);
        }
        self.live(now)?;
        self.command
            .payload_into(
                CallerControlAttribute::Operate,
                self.schemas.operate,
                self.lifecycle.number,
                false,
                self.types,
                self.data,
                self.workspace,
            )
            .map_err(CallerControlSessionError::Profile)?;
        let id = if self.lifecycle.model == ControlModel::SboNormal {
            self.client
                .select_control(self.reference, self.deadline)
                .map_err(CallerControlSessionError::Client)?
        } else {
            self.queue_write(
                CallerControlAttribute::SelectWithValue,
                self.schemas
                    .select_with_value
                    .ok_or(CallerControlSessionError::State)?,
            )?
        };
        self.lifecycle
            .admitted::<E>(CallerControlStep::Select, id, self.numbers)?;
        Ok(id)
    }
    /// Explicit Operate with the same immutable selected parameters and number.
    /// # Errors
    /// Missing selection/wrong phase, original deadline, payload or queue rejection.
    pub fn begin_operate<E>(&mut self, now: u64) -> Result<u32, CallerControlSessionError<E>> {
        self.lifecycle
            .preflight::<E>(CallerControlStep::Operate, self.numbers)?;
        if (self.lifecycle.model.sbo()
            && self.lifecycle.recovery.phase != CallerControlPhase::Selected)
            || (!self.lifecycle.model.sbo()
                && self.lifecycle.recovery.phase != CallerControlPhase::Idle)
        {
            return Err(CallerControlSessionError::State);
        }
        self.live(now)?;
        let id = self.queue_write(CallerControlAttribute::Operate, self.schemas.operate)?;
        self.lifecycle
            .admitted::<E>(CallerControlStep::Operate, id, self.numbers)?;
        Ok(id)
    }
    /// Explicit Cancel of selected/acknowledged pending outcome with its own cleanup deadline.
    /// No Cancel is allowed while an original step acknowledgement remains pending.
    /// # Errors
    /// Wrong state/missing exact Cancel metadata, expired cleanup deadline or admission failure.
    pub fn begin_cancel<E>(
        &mut self,
        now: u64,
        deadline: u64,
    ) -> Result<u32, CallerControlSessionError<E>> {
        self.lifecycle
            .preflight::<E>(CallerControlStep::Cancel, self.numbers)?;
        if !matches!(
            self.lifecycle.recovery.phase,
            CallerControlPhase::Selected
                | CallerControlPhase::AwaitTermination
                | CallerControlPhase::Scheduled
        ) || self.lifecycle.recovery.pending.is_some()
        {
            return Err(CallerControlSessionError::State);
        }
        if now >= deadline {
            return Err(CallerControlSessionError::Deadline);
        }
        let schema = self
            .schemas
            .cancel
            .ok_or(CallerControlSessionError::State)?;
        let previous = self.deadline;
        self.deadline = deadline;
        let id = match self.queue_write(CallerControlAttribute::Cancel, schema) {
            Ok(id) => id,
            Err(e) => {
                self.deadline = previous;
                return Err(e);
            }
        };
        self.lifecycle
            .admitted::<E>(CallerControlStep::Cancel, id, self.numbers)?;
        Ok(id)
    }
    /// Accept the original scalar acknowledgement, never substituting an early termination.
    /// # Errors
    /// Correlation/shape/token/deadline/negative/access failure; possible ownership preserved.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<CallerControlPhase, CallerControlSessionError<E>> {
        use CallerControlPhase as P;
        if !matches!(
            self.lifecycle.recovery.phase,
            P::Selecting | P::Operating | P::Canceling
        ) {
            return Err(CallerControlSessionError::State);
        }
        let id = self
            .lifecycle
            .recovery
            .pending
            .ok_or(CallerControlSessionError::State)?;
        if now >= self.deadline {
            self.abandon::<E>()?;
            return Err(CallerControlSessionError::Deadline);
        }
        let outcome = (|| {
            let BorrowedMmsResponse {
                invoke_id, value, ..
            } = self
                .client
                .accept_response(now, limits)
                .map_err(|e| CallerControlSessionError::Client(CallerIedClientError::Mms(e)))?;
            if invoke_id != id {
                return Err(CallerControlSessionError::Response);
            }
            match value {
                BorrowedMmsResponseValue::Negative(_) => {
                    return Err(CallerControlSessionError::Negative);
                }
                BorrowedMmsResponseValue::Read(values)
                    if self.lifecycle.recovery.phase == P::Selecting
                        && self.lifecycle.model == ControlModel::SboNormal =>
                {
                    match values.iter().next() {
                        Some(BorrowedAccessResult::Success(BorrowedData::VisibleString(token)))
                            if Some(token) == self.schemas.normal_sbo_token => {}
                        Some(BorrowedAccessResult::Failure(code)) => {
                            return Err(CallerControlSessionError::Denied(code));
                        }
                        _ => return Err(CallerControlSessionError::Response),
                    }
                }
                BorrowedMmsResponseValue::Write(values)
                    if !(self.lifecycle.recovery.phase == P::Selecting
                        && self.lifecycle.model == ControlModel::SboNormal) =>
                {
                    match values.iter().next() {
                        Some(WriteResult::Success) => {}
                        Some(WriteResult::Failure(code)) => {
                            return Err(CallerControlSessionError::Denied(code));
                        }
                        _ => return Err(CallerControlSessionError::Response),
                    }
                }
                _ => return Err(CallerControlSessionError::Response),
            }
            Ok(())
        })();
        if let Err(e) = outcome {
            if self.client.mms().pending_operation(id).is_none() {
                self.lifecycle.retired(id);
            }
            self.lifecycle.fail();
            return Err(e);
        }
        self.lifecycle.accept_success::<E>(id)
    }
    /// Correlate enhanced reports during Oper acknowledgement or subsequent termination wait.
    /// Unrelated reports remain available for explicit routing. Conflicts stop the command.
    /// # Errors
    /// Original deadline/envelope, schema/correlation conflict; no pending Write retirement.
    pub fn accept_termination<E>(
        &mut self,
        now: u64,
        limits: InformationReportLimits,
    ) -> Result<Option<CommandTermination>, CallerControlSessionError<E>> {
        if !self.lifecycle.model.enhanced()
            || !matches!(
                self.lifecycle.recovery.phase,
                CallerControlPhase::Operating | CallerControlPhase::AwaitTermination
            )
        {
            return Ok(None);
        }
        if now >= self.deadline {
            self.abandon::<E>()?;
            return Err(CallerControlSessionError::Deadline);
        }
        let mut item = [0u8; 256];
        let oper = self
            .reference
            .attribute_into(
                CallerControlAttribute::Operate,
                self.client.limits.max_identifier_length,
                &mut item,
            )
            .map_err(|e| CallerControlSessionError::Client(CallerIedClientError::Reference(e)))?;
        let binding = CallerTerminationBinding::new(
            oper.object_name(),
            self.schemas.operate,
            self.command.origin,
            self.lifecycle.number,
            self.types,
            self.data,
        )
        .map_err(CallerControlSessionError::Profile)?;
        let result = match self.client.accept_control_termination(binding, limits) {
            Ok(result) => result,
            Err(error) => {
                self.lifecycle.fail();
                return Err(CallerControlSessionError::Client(error));
            }
        };
        if let Some(result) = result {
            self.lifecycle.termination::<E>(result)?;
        }
        Ok(result)
    }
    /// Admit unrelated reports on the original client without changing control state.
    /// # Errors
    /// Original DATA/router/backpressure error.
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
    /// Explicitly acknowledge independently reconciled normal scheduled outcome.
    /// # Errors
    /// Not a normal scheduled command awaiting application outcome.
    pub fn acknowledge_scheduled_outcome(
        &mut self,
    ) -> Result<(), CallerControlSessionError<Infallible>> {
        self.lifecycle.acknowledge_scheduled_outcome()
    }
    /// Abandon locally without wire Cancel or remote rollback; original invoke fences retained.
    /// # Errors
    /// Original local cancellation failure preserves pending metadata and uncertainty.
    pub fn abandon<E>(&mut self) -> Result<(), CallerControlSessionError<E>> {
        if matches!(
            self.lifecycle.recovery.phase,
            CallerControlPhase::Complete | CallerControlPhase::Cancelled
        ) {
            return Ok(());
        }
        self.lifecycle.fail();
        if let Some(id) = self.lifecycle.recovery.pending {
            if self.client.mms().pending_operation(id).is_some() {
                self.client
                    .mms_mut()
                    .cancel(id)
                    .map_err(|e| CallerControlSessionError::Client(CallerIedClientError::Mms(e)))?;
            }
            self.lifecycle.retired(id);
        }
        Ok(())
    }
    /// Recover original association/workspace and uncertainty; number sequence stays advanced.
    /// This neither cancels nor sends cleanup. Close/reconcile any unresolved external transport.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        &'b mut [u8],
        CallerControlRecovery,
    ) {
        let recovery = self.recovery();
        (self.client, self.workspace, recovery)
    }
}
