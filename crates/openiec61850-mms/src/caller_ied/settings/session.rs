//! Exclusive SGCB/SE edit lifecycle using the original caller-memory association.
use super::{
    BorrowedAlternateAccess, BorrowedData, ByteStream, CallerIedClient, CallerIedClientError,
    CallerMmsPollError, CallerMmsPollTurn, CallerSettingGroupReference, CallerSettingValueClass,
    CallerSettingValueSchema, Error, FunctionalConstraint, MmsResponseLimits, OperationContext,
    SettingGroupCommand, SettingGroupError, SettingGroupStatus, fmt,
};
use crate::{
    runner::{BorrowedMmsResponseValue, MmsPhase},
    variable_access::{BorrowedAccessResult, WriteResult},
};
use core::convert::Infallible;
mod lifecycle;
pub use lifecycle::*;
mod metadata;
pub use metadata::*;

/// Explicit edit state. Acknowledgements and readback are separate steps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerSettingGroupPhase {
    /// Check the group range and absence of a currently selected edit group.
    Checking,
    /// Select the requested group after the initial check.
    Selecting,
    /// Read back the selected group before accepting SE writes.
    VerifyingSelection,
    /// Accept explicit SG/SE reads, SE writes, Confirm or Release.
    Editing,
    /// One SG/SE Read awaits inspection of its exact original result.
    Reading,
    /// Root SG/SE metadata awaits original correlation and independent retention.
    Describing,
    /// One SE Write awaits its original acknowledgement.
    Writing,
    /// Confirm awaits its original acknowledgement.
    Confirming,
    /// Determine whether the peer released edit selection on Confirm.
    VerifyingConfirmation,
    /// Confirm acknowledged, but readback still shows the selected group.
    Confirmed,
    /// Explicit EditSG=0 awaits acknowledgement.
    Releasing,
    /// Read back EditSG=0 after explicit Release.
    VerifyingRelease,
    /// Edit selection read back as released; inspect confirmed/discarded outcome.
    Complete,
    /// Failure; local recovery preserves possible remote changes and pending ownership.
    Failed,
}
/// Original association or explicit edit-profile failure.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerSettingGroupSessionError<E> {
    /// Original mapping, request admission or response failure.
    Client(CallerIedClientError<E>),
    /// Shared SGCB scalar validation.
    Profile(SettingGroupError),
    /// Wrong phase, nonexclusive association or invalid declared limits.
    State,
    /// An edit selection already exists, differs from readback or did not release.
    Selection,
    /// Staging must address the same logical device as the SGCB.
    Domain,
    /// Declared admitted SE-write budget exhausted; never replay automatically.
    WriteLimit,
    /// Selected value/schema mismatch, invalid tree or explicit type/Data quota excess.
    Value,
    /// Complete metadata PDU exceeds the declared retention budget or destination.
    MetadataCapacity,
    /// External engineering lease was lost or its association/model evidence changed.
    Engineering,
    /// Original command/current explicit cleanup deadline expired.
    Deadline,
    /// Scalar SE/SGCB Write was refused by the peer.
    Denied(i64),
    /// Confirmed negative response.
    Negative,
    /// Wrong original invoke ID or response shape.
    Response,
}
impl<E: fmt::Display> fmt::Display for CallerSettingGroupSessionError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(error) => error.fmt(f),
            Self::Profile(error) => error.fmt(f),
            Self::State => f.write_str("caller setting-group session state"),
            Self::Selection => f.write_str("caller setting-group selection readback"),
            Self::Domain => f.write_str("caller setting-group logical device"),
            Self::WriteLimit => f.write_str("caller setting-group write limit"),
            Self::Value => f.write_str("caller setting-group selected value/schema"),
            Self::MetadataCapacity => f.write_str("caller setting-group metadata capacity"),
            Self::Engineering => f.write_str("caller setting-group engineering evidence changed"),
            Self::Deadline => f.write_str("caller setting-group deadline"),
            Self::Denied(code) => write!(f, "caller setting-group write access {code}"),
            Self::Negative => f.write_str("caller setting-group negative response"),
            Self::Response => f.write_str("caller setting-group response"),
        }
    }
}
impl<E: Error + 'static> Error for CallerSettingGroupSessionError<E> {}

/// Failed attachment retains the unchanged original client and item workspace.
pub struct CallerSettingGroupAttachError<'p, 'm, 'o, 'r> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    reason: CallerSettingGroupSessionError<Infallible>,
}
impl fmt::Debug for CallerSettingGroupAttachError<'_, '_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerSettingGroupAttachError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl<'p, 'm, 'o, 'r> CallerSettingGroupAttachError<'p, 'm, 'o, 'r> {
    /// Inspect rejected owners, range, limits or complete SGCB mapping storage.
    pub const fn reason(&self) -> &CallerSettingGroupSessionError<Infallible> {
        &self.reason
    }
    /// Recover the unchanged association owners and mapping workspace.
    pub fn into_client(self) -> CallerIedClient<'p, 'm, 'o, 'r> {
        self.client
    }
}
/// Local record, not proof of current remote ownership or a transactional snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent recovery facts can be true simultaneously"
)]
pub struct CallerSettingGroupRecovery {
    /// Current acknowledged phase.
    pub phase: CallerSettingGroupPhase,
    /// Original request still pending, if any.
    pub pending: Option<u32>,
    /// Exact target group.
    pub edit_group: u32,
    /// Last fully validated SGCB readback; may have become stale on the peer.
    pub status: Option<SettingGroupStatus>,
    /// Admitted SE writes, including writes later refused/timed out.
    pub writes_admitted: usize,
    /// A Select was admitted without subsequent readback of EditSG=0.
    pub selection_possible: bool,
    /// SE writes admitted without acknowledged Confirm or verified Release.
    pub staged_possible: bool,
    /// Confirm admitted, but its commit result remains unknown.
    pub confirmation_possible: bool,
    /// Explicit Confirm acknowledgement accepted. Does not imply activation.
    pub confirmed: bool,
}
/// One exclusive edit group, one original association, one fixed editing deadline.
/// Startup checks/selects/reads back; staging, Confirm and Release are explicit.
/// Every successful request admission consumes a fresh original invoke ID. No allocation,
/// retry, activation, rollback, reconnect or Drop I/O. Selection readback is not owner
/// identity proof: authorization, edit membership and reservation expiry remain peer decisions.
pub struct CallerSettingGroupSession<'s, 'p, 'm, 'o, 'r> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    reference: CallerSettingGroupReference<'s>,
    group: u32,
    reservation: bool,
    deadline: u64,
    lifecycle: CallerSettingGroupLifecycle,
    engineering: Option<CallerSettingEngineeringBinding<'s>>,
}
impl<'s, 'p, 'm, 'o, 'r> CallerSettingGroupSession<'s, 'p, 'm, 'o, 'r> {
    /// Attach an associated idle client. Preflight packed SGCB capacity without touching it.
    /// `max_writes` bounds admitted SE requests; reservation readback is explicitly optional.
    /// # Errors
    /// Nonassociated/busy client, ended transport or queued lower transmit bytes,
    /// zero target/budget or insufficient complete mapped storage.
    #[allow(
        clippy::result_large_err,
        reason = "Return the original caller-owned client intact without allocation"
    )]
    pub fn new(
        mut client: CallerIedClient<'p, 'm, 'o, 'r>,
        reference: CallerSettingGroupReference<'s>,
        group: u32,
        reservation: bool,
        max_writes: usize,
        deadline: u64,
    ) -> Result<Self, CallerSettingGroupAttachError<'p, 'm, 'o, 'r>> {
        let admission = (|| {
            if client.mms().phase() != MmsPhase::Associated
                || client.mms().pending_count() != 0
                || max_writes == 0
            {
                return Err(CallerSettingGroupSessionError::State);
            }
            let framing = client
                .mms_mut()
                .acse_mut()
                .presentation_mut()
                .session_mut()
                .cotp_mut()
                .framing_mut();
            if framing.is_ended() || framing.pending_transmit_len() != 0 {
                return Err(CallerSettingGroupSessionError::State);
            }
            if group == 0 {
                return Err(CallerSettingGroupSessionError::Profile(
                    SettingGroupError::Range,
                ));
            }
            client
                .setting_group_layout(reference, reservation)
                .map_err(|error| {
                    CallerSettingGroupSessionError::Client(CallerIedClientError::Reference(error))
                })?;
            Ok(())
        })();
        if let Err(reason) = admission {
            return Err(CallerSettingGroupAttachError { client, reason });
        }
        let lifecycle = match CallerSettingGroupLifecycle::new(group, max_writes) {
            Ok(lifecycle) => lifecycle,
            Err(reason) => return Err(CallerSettingGroupAttachError { client, reason }),
        };
        Ok(Self {
            engineering: None,
            client,
            reference,
            group,
            reservation,
            deadline,
            lifecycle,
        })
    }
    /// Current acknowledged phase.
    pub const fn phase(&self) -> CallerSettingGroupPhase {
        self.lifecycle.recovery.phase
    }
    /// Inspect original association without parallel mutation.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        &self.client
    }
    /// Inspect pending ownership and uncertainty without guessing remote rollback.
    pub const fn recovery(&self) -> CallerSettingGroupRecovery {
        self.lifecycle.recovery
    }
    fn engineering_current(&self) -> bool {
        self.engineering
            .is_none_or(CallerSettingEngineeringBinding::is_current)
    }
    fn check_engineering<E>(&mut self) -> Result<(), CallerSettingGroupSessionError<E>> {
        if self.phase() != CallerSettingGroupPhase::Complete && !self.engineering_current() {
            self.lifecycle.recovery.phase = CallerSettingGroupPhase::Failed;
            return Err(CallerSettingGroupSessionError::Engineering);
        }
        Ok(())
    }
    /// One original injected transport turn bounded by editing/current cleanup deadline.
    /// # Errors
    /// Original transport/checkpoint failure stops this lifecycle. EOF and terminal peer
    /// events also stop unfinished sessions; no implicit cleanup or mutation replay occurs.
    /// Pending ownership is retained until explicit cancellation, except when the original
    /// typed client itself retires metadata after terminal association events.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        if self.check_engineering::<S::Error>().is_err()
            || self.phase() == CallerSettingGroupPhase::Failed
        {
            return Err(CallerMmsPollError::Protocol(
                crate::runner::TypedMmsClientError::Runner(
                    crate::runner::BorrowedMmsRunnerError::UnexpectedState,
                ),
            ));
        }
        let context = context.with_deadline(self.deadline);
        self.deadline = context.deadline_ms();
        let result = context
            .checkpoint()
            .map_err(|stop| {
                CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(stop))
            })
            .and_then(|()| self.client.poll_next(stream, context));
        match result {
            Ok(turn) => {
                let terminal = matches!(
                    turn.event,
                    Some(
                        crate::runner::BorrowedMmsEvent::AssociationRejected(_)
                            | crate::runner::BorrowedMmsEvent::Released(_)
                            | crate::runner::BorrowedMmsEvent::Aborted(_)
                    )
                );
                if terminal {
                    self.lifecycle.recovery.pending = None;
                }
                let closing = matches!(
                    turn.event,
                    Some(
                        crate::runner::BorrowedMmsEvent::ConcludeRequested
                            | crate::runner::BorrowedMmsEvent::Concluded
                            | crate::runner::BorrowedMmsEvent::ReleaseRequested(_)
                    )
                );
                if self.lifecycle.recovery.phase != CallerSettingGroupPhase::Complete
                    && (terminal
                        || closing
                        || turn.io.receive
                            == Some(openiec61850_osi::TpktReceiveStatus::EndOfStream))
                {
                    self.lifecycle.recovery.phase = CallerSettingGroupPhase::Failed;
                }
                Ok(turn)
            }
            Err(error) => {
                if self.lifecycle.recovery.phase != CallerSettingGroupPhase::Complete {
                    self.lifecycle.recovery.phase = CallerSettingGroupPhase::Failed;
                }
                Err(error)
            }
        }
    }
    fn live<E>(&mut self, now: u64) -> Result<(), CallerSettingGroupSessionError<E>> {
        self.check_engineering()?;
        if now >= self.deadline {
            self.abandon::<E>()?;
            return Err(CallerSettingGroupSessionError::Deadline);
        }
        if self.lifecycle.recovery.pending.is_some() {
            return Err(CallerSettingGroupSessionError::State);
        }
        Ok(())
    }
    fn same_domain<E>(&self, reference: &str) -> Result<(), CallerSettingGroupSessionError<E>> {
        if reference.split_once('/').map(|(domain, _)| domain)
            != self
                .reference
                .name
                .split_once('/')
                .map(|(domain, _)| domain)
        {
            return Err(CallerSettingGroupSessionError::Domain);
        }
        Ok(())
    }
    /// Read one explicit SG or SE reference/AlternateAccess on the same logical device.
    /// No staging budget is consumed; the original fixed deadline still bounds the session.
    /// The application tracks this invoke ID and its exact reference/selection provenance.
    /// # Errors
    /// Wrong phase, domain, deadline or original reference/selection/queue admission.
    pub fn begin_read<E>(
        &mut self,
        now: u64,
        reference: &str,
        class: CallerSettingValueClass,
        selection: Option<BorrowedAlternateAccess<'_>>,
    ) -> Result<u32, CallerSettingGroupSessionError<E>> {
        if self.phase() != CallerSettingGroupPhase::Editing {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.live(now)?;
        self.same_domain(reference)?;
        let id = self
            .client
            .read_selected(reference, class.constraint(), selection, self.deadline)
            .map_err(CallerSettingGroupSessionError::Client)?;
        self.lifecycle.admitted(CallerSettingGroupStep::Read, id)?;
        Ok(id)
    }
    /// Inspect the exact original one-value Read before receive storage can be reused.
    /// An optional explicitly observed selected-value schema is checked before inspection.
    /// The visitor may copy into application storage or return an owned scalar; its result
    /// cannot borrow receive bytes. No snapshot or hidden value allocation is made.
    /// ```compile_fail
    /// use core::convert::Infallible;
    /// use openiec61850_mms::{caller_ied::settings::CallerSettingGroupSession,
    ///     data::BorrowedData, runner::MmsResponseLimits};
    /// fn escape<'a>(session: &'a mut CallerSettingGroupSession<'_, '_, '_, '_, '_>) -> &'a [u8] {
    ///     session.accept_read::<Infallible, _>(1, MmsResponseLimits::default(), None,
    ///         |value| match value {
    ///             BorrowedData::OctetString(bytes) => bytes,
    ///             _ => panic!(),
    ///         }).unwrap()
    /// }
    /// ```
    /// # Errors
    /// State, deadline, negative/access/shape, optional schema or original response failure.
    pub fn accept_read<E, R>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
        schema: Option<CallerSettingValueSchema<'_>>,
        inspect: impl for<'v> FnOnce(BorrowedData<'v>) -> R,
    ) -> Result<R, CallerSettingGroupSessionError<E>> {
        self.check_engineering()?;
        self.accept_read_validated(
            now,
            limits,
            |value| schema.is_none_or(|schema| schema.accepts(value)),
            inspect,
        )
    }
    fn accept_read_validated<E, R>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
        validate: impl FnOnce(BorrowedData<'_>) -> bool,
        inspect: impl for<'v> FnOnce(BorrowedData<'v>) -> R,
    ) -> Result<R, CallerSettingGroupSessionError<E>> {
        self.check_engineering()?;
        if self.phase() != CallerSettingGroupPhase::Reading {
            return Err(CallerSettingGroupSessionError::State);
        }
        let id = self
            .lifecycle
            .recovery
            .pending
            .ok_or(CallerSettingGroupSessionError::State)?;
        if now >= self.deadline {
            self.abandon::<E>()?;
            return Err(CallerSettingGroupSessionError::Deadline);
        }
        let result = (|| {
            let response = self.client.accept_response(now, limits).map_err(|error| {
                CallerSettingGroupSessionError::Client(CallerIedClientError::Mms(error))
            })?;
            if response.invoke_id != id {
                return Err(CallerSettingGroupSessionError::Response);
            }
            let values = match response.value {
                BorrowedMmsResponseValue::Read(values) if values.iter().len() == 1 => values,
                BorrowedMmsResponseValue::Negative(_) => {
                    return Err(CallerSettingGroupSessionError::Negative);
                }
                _ => return Err(CallerSettingGroupSessionError::Response),
            };
            let value = match values.iter().next() {
                Some(BorrowedAccessResult::Success(value)) => value,
                Some(BorrowedAccessResult::Failure(code)) => {
                    return Err(CallerSettingGroupSessionError::Denied(code));
                }
                _ => return Err(CallerSettingGroupSessionError::Response),
            };
            if !validate(value) {
                return Err(CallerSettingGroupSessionError::Value);
            }
            Ok(inspect(value))
        })();
        if self.client.mms().pending_operation(id).is_none() {
            self.lifecycle.recovery.pending = None;
        }
        self.check_engineering()?;
        match result {
            Ok(value) => {
                self.lifecycle.recovery.phase = CallerSettingGroupPhase::Editing;
                Ok(value)
            }
            Err(error) => {
                self.lifecycle.recovery.phase = CallerSettingGroupPhase::Failed;
                Err(error)
            }
        }
    }
    /// Queue the next startup or post-command readback, one request per call.
    /// Editing/Confirmed require an explicit staging/Confirm/Release decision.
    /// # Errors
    /// Wrong phase, deadline or original queue rejection (no phase/flag advance on rejection).
    pub fn advance<E>(&mut self, now: u64) -> Result<u32, CallerSettingGroupSessionError<E>> {
        use CallerSettingGroupPhase as P;
        if !matches!(
            self.phase(),
            P::Checking
                | P::Selecting
                | P::VerifyingSelection
                | P::VerifyingConfirmation
                | P::VerifyingRelease
        ) {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.live(now)?;
        let id = if self.phase() == P::Selecting {
            self.client.command_setting_group(
                self.reference,
                SettingGroupCommand::SelectEdit(self.group),
                self.deadline,
            )
        } else {
            self.client
                .read_setting_group(self.reference, self.reservation, self.deadline)
        }
        .map_err(CallerSettingGroupSessionError::Client)?;
        self.lifecycle.admitted(
            if self.phase() == P::Selecting {
                CallerSettingGroupStep::Select
            } else {
                CallerSettingGroupStep::Status
            },
            id,
        )?;
        Ok(id)
    }
    /// Stage one ephemeral selected SE value on the same logical device.
    /// The peer decides which SE attributes belong to this SGCB. Local refusal consumes
    /// no write budget; successful admission does, regardless of later remote outcome.
    /// # Errors
    /// State, domain, deadline, budget, mapping/selection/value quota or queue admission.
    pub fn begin_stage<E>(
        &mut self,
        now: u64,
        reference: &str,
        selection: Option<BorrowedAlternateAccess<'_>>,
        value: BorrowedData<'_>,
    ) -> Result<u32, CallerSettingGroupSessionError<E>> {
        if self.phase() != CallerSettingGroupPhase::Editing {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.live(now)?;
        self.same_domain(reference)?;
        self.lifecycle.preflight(CallerSettingGroupStep::Stage)?;
        let id = self
            .client
            .write_selected(
                reference,
                FunctionalConstraint::SETTING_EDIT,
                selection,
                value,
                self.deadline,
            )
            .map_err(CallerSettingGroupSessionError::Client)?;
        self.lifecycle.admitted(CallerSettingGroupStep::Stage, id)?;
        Ok(id)
    }
    /// Validate an explicit observed selected-value schema before any SE Write admission.
    /// Local schema failure preserves workspace, original IDs, budget and edit state.
    /// # Errors
    /// State/deadline, schema/value/quota mismatch, or ordinary staging admission failure.
    pub fn begin_stage_checked<E>(
        &mut self,
        now: u64,
        reference: &str,
        selection: Option<BorrowedAlternateAccess<'_>>,
        value: BorrowedData<'_>,
        schema: CallerSettingValueSchema<'_>,
    ) -> Result<u32, CallerSettingGroupSessionError<E>> {
        if self.phase() != CallerSettingGroupPhase::Editing {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.live(now)?;
        if !schema.accepts(value) {
            return Err(CallerSettingGroupSessionError::Value);
        }
        self.begin_stage(now, reference, selection, value)
    }
    /// Confirm explicitly; after acknowledgement, advance to read back selection release.
    /// Never activates a group or retries a potentially committed Confirm.
    /// # Errors
    /// Wrong phase, deadline or original request admission.
    pub fn begin_confirm<E>(&mut self, now: u64) -> Result<u32, CallerSettingGroupSessionError<E>> {
        if self.phase() != CallerSettingGroupPhase::Editing {
            return Err(CallerSettingGroupSessionError::State);
        }
        self.live(now)?;
        let id = self
            .client
            .command_setting_group(
                self.reference,
                SettingGroupCommand::ConfirmEdit,
                self.deadline,
            )
            .map_err(CallerSettingGroupSessionError::Client)?;
        self.lifecycle
            .admitted(CallerSettingGroupStep::Confirm, id)?;
        Ok(id)
    }
    /// Explicitly discard/release an acknowledged selection using a new cleanup deadline.
    /// Allowed from Editing or retained-selection Confirmed, never while an ACK is pending
    /// or after an uncertain failure. No assumption that peer release silently succeeded.
    /// # Errors
    /// State, cleanup deadline or original request admission; rejection preserves old deadline.
    pub fn begin_release<E>(
        &mut self,
        now: u64,
        deadline: u64,
    ) -> Result<u32, CallerSettingGroupSessionError<E>> {
        self.check_engineering()?;
        if !matches!(
            self.phase(),
            CallerSettingGroupPhase::Editing | CallerSettingGroupPhase::Confirmed
        ) || self.lifecycle.recovery.pending.is_some()
        {
            return Err(CallerSettingGroupSessionError::State);
        }
        if now >= deadline {
            return Err(CallerSettingGroupSessionError::Deadline);
        }
        let id = self
            .client
            .command_setting_group(self.reference, SettingGroupCommand::CancelEdit, deadline)
            .map_err(CallerSettingGroupSessionError::Client)?;
        self.deadline = deadline;
        self.lifecycle
            .admitted(CallerSettingGroupStep::Release, id)?;
        Ok(id)
    }
    /// Accept one exact original response. Readback does not establish owner identity,
    /// atomic process state or continued reservation after this observation.
    /// # Errors
    /// Deadline, shape, access, negative reply, range changes or unexpected edit selection.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep complete phase admission and state commit together"
    )]
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<CallerSettingGroupPhase, CallerSettingGroupSessionError<E>> {
        use CallerSettingGroupPhase as P;
        self.check_engineering()?;
        if matches!(self.phase(), P::Reading | P::Complete | P::Failed) {
            return Err(CallerSettingGroupSessionError::State);
        }
        let id = self
            .lifecycle
            .recovery
            .pending
            .ok_or(CallerSettingGroupSessionError::State)?;
        if now >= self.deadline {
            self.abandon::<E>()?;
            return Err(CallerSettingGroupSessionError::Deadline);
        }
        let result = (|| {
            let response = self.client.accept_response(now, limits).map_err(|error| {
                CallerSettingGroupSessionError::Client(CallerIedClientError::Mms(error))
            })?;
            if response.invoke_id != id {
                return Err(CallerSettingGroupSessionError::Response);
            }
            match response.value {
                BorrowedMmsResponseValue::Negative(_) => {
                    Err(CallerSettingGroupSessionError::Negative)
                }
                BorrowedMmsResponseValue::Read(values)
                    if matches!(
                        self.lifecycle.recovery.phase,
                        P::Checking
                            | P::VerifyingSelection
                            | P::VerifyingConfirmation
                            | P::VerifyingRelease
                    ) =>
                {
                    let status = SettingGroupStatus::from_borrowed(values, self.reservation)
                        .map_err(CallerSettingGroupSessionError::Profile)?;
                    self.lifecycle.accept_status(id, status)
                }
                BorrowedMmsResponseValue::Write(values)
                    if matches!(
                        self.lifecycle.recovery.phase,
                        P::Selecting | P::Writing | P::Confirming | P::Releasing
                    ) =>
                {
                    if values.iter().len() != 1 {
                        return Err(CallerSettingGroupSessionError::Response);
                    }
                    let value = values
                        .iter()
                        .next()
                        .ok_or(CallerSettingGroupSessionError::Response)?;
                    self.lifecycle.accept_write(id, value)
                }
                _ => Err(CallerSettingGroupSessionError::Response),
            }
        })();
        if self.client.mms().pending_operation(id).is_none() {
            self.lifecycle.recovery.pending = None;
        }
        self.check_engineering()?;
        match result {
            Ok(phase) => {
                self.lifecycle.recovery.phase = phase;
                Ok(phase)
            }
            Err(error) => {
                self.lifecycle.recovery.phase = P::Failed;
                Err(error)
            }
        }
    }
    /// Route interleaved reports without altering edit state or original operation metadata.
    /// # Errors
    /// Original DATA/router admission or backpressure failure.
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
    /// Stop locally, fence the original request, preserve remote mutation uncertainty.
    /// No remote Release/Confirm/rollback is sent, and no staged bytes are replayed.
    /// # Errors
    /// Original local cancellation failure; retained pending state requires explicit recovery.
    pub fn abandon<E>(&mut self) -> Result<(), CallerSettingGroupSessionError<E>> {
        if self.phase() == CallerSettingGroupPhase::Complete {
            return Ok(());
        }
        self.lifecycle.recovery.phase = CallerSettingGroupPhase::Failed;
        if let Some(id) = self.lifecycle.recovery.pending {
            if self.client.mms().pending_operation(id).is_some() {
                self.client.mms_mut().cancel(id).map_err(|error| {
                    CallerSettingGroupSessionError::Client(CallerIedClientError::Mms(error))
                })?;
            }
            self.lifecycle.recovery.pending = None;
        }
        Ok(())
    }
    /// Recover the original association and explicit uncertainty without implicit cleanup.
    /// Reconcile/close the external transport before acting on unresolved remote edits.
    pub fn into_parts(self) -> (CallerIedClient<'p, 'm, 'o, 'r>, CallerSettingGroupRecovery) {
        (self.client, self.lifecycle.recovery)
    }
}
