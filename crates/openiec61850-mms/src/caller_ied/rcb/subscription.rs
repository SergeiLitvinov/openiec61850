//! Acknowledged RCB lifecycle on the original owned caller-memory facade.
mod metadata;
use super::{
    CallerRcbLifecycle, CallerRcbPolicy, CallerRcbReference, ReportOptions, TriggerOptions,
};
use super::{
    planned_rcb_attribute, planned_rcb_value, validate_rcb_ack, validate_rcb_configuration,
};
use crate::{
    caller_ied::{CallerIedClient, CallerIedClientError},
    runner::{CallerMmsPollError, CallerMmsPollTurn, MmsPhase, MmsResponseLimits},
};
use core::{convert::Infallible, fmt};
pub use metadata::CallerRcbReportStream;
use openiec61850_platform::{ByteStream, OperationContext};

/// Borrowed intended URCB configuration, validated completely before any mutation.
#[derive(Clone, Copy, Debug)]
pub struct CallerUrcbConfig<'a> {
    /// Required nonempty RptID, at most 129 visible ASCII bytes.
    pub report_id: &'a str,
    /// Required nonempty complete wire DatSet, same limits.
    pub data_set: &'a str,
    /// Explicit checked report optional fields.
    pub options: ReportOptions,
    /// Explicit checked trigger fields.
    pub triggers: TriggerOptions,
    /// BufTm milliseconds.
    pub buffer_time: u32,
    /// IntgPd milliseconds, including disabled zero.
    pub integrity_period: u32,
}
/// Explicit buffered startup policy; resume never writes configuration or purges history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerBrcbStart {
    /// Write configuration, optionally purging only when explicitly requested.
    Fresh {
        /// Explicit destructive PurgeBuf command before enable.
        purge: bool,
    },
    /// Verify all six configuration fields before selecting this exact EntryID.
    Resume([u8; 8]),
}
/// Borrowed buffered configuration; reservation requires peer support for ResvTms.
#[derive(Clone, Copy, Debug)]
pub struct CallerBrcbConfig<'a> {
    /// Intended six common configuration fields.
    pub common: CallerUrcbConfig<'a>,
    /// None skips optional reservation; otherwise -1 or positive seconds.
    pub reservation_seconds: Option<i16>,
    /// Explicit fresh/resume decision. EntryID acknowledgement does not prove continuity.
    pub start: CallerBrcbStart,
}
/// Existing URCB name for the shared, class-checked lifecycle implementation.
pub type CallerUrcbSubscription<'c, 'p, 'm, 'o, 'r> = CallerRcbSubscription<'c, 'p, 'm, 'o, 'r>;
/// Buffered lifecycle; construct with `new_buffered`.
pub type CallerBrcbSubscription<'c, 'p, 'm, 'o, 'r> = CallerRcbSubscription<'c, 'p, 'm, 'o, 'r>;
/// URCB-compatible phase name.
pub type CallerUrcbPhase = CallerRcbPhase;
/// Buffered phase name; common configuration phases can represent resume verification reads.
pub type CallerBrcbPhase = CallerRcbPhase;
/// URCB-compatible lifecycle error name.
pub type CallerUrcbError<E> = CallerRcbLifecycleError<E>;
/// Buffered lifecycle error name.
pub type CallerBrcbError<E> = CallerRcbLifecycleError<E>;
/// URCB-compatible rejected-attachment ownership.
pub type CallerUrcbAttachError<'p, 'm, 'o, 'r> = CallerRcbAttachError<'p, 'm, 'o, 'r>;
/// Buffered rejected-attachment ownership.
pub type CallerBrcbAttachError<'p, 'm, 'o, 'r> = CallerRcbAttachError<'p, 'm, 'o, 'r>;
/// One acknowledged step; GI acknowledgement is not report delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerRcbPhase {
    /// Check RptEna=false.
    ReadEnabled,
    /// Check Resv=false.
    ReadReserved,
    /// Write URCB Resv=true or buffered explicit ResvTms.
    Reserve,
    /// Write DatSet, or verify it during buffered resume.
    DataSet,
    /// Write RptID, or verify it during buffered resume.
    ReportId,
    /// Write OptFlds, or verify it during buffered resume.
    Options,
    /// Write TrgOps, or verify it during buffered resume.
    Triggers,
    /// Write BufTm, or verify it during buffered resume.
    BufferTime,
    /// Write IntgPd, or verify it during buffered resume.
    IntegrityPeriod,
    /// Write exact buffered resume EntryID.
    EntryId,
    /// Explicit fresh buffered PurgeBuf=true command.
    PurgeBuffer,
    /// Write RptEna=true.
    Enable,
    /// Subscription enabled; deliver reports or explicitly start GI/unsubscribe.
    Active,
    /// Explicit GI write waiting for acknowledgement.
    GeneralInterrogation,
    /// Write RptEna=false.
    Disable,
    /// Write URCB Resv=false or buffered ResvTms=0.
    Release,
    /// Disable and any acquired reservation release acknowledged.
    Complete,
    /// No further plan requests; recover the client and explicitly reconcile/close.
    Failed,
}
/// Explicit local recovery metadata; no field claims a remote rollback or continuity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerRcbRecovery {
    /// Last lifecycle state.
    pub phase: CallerRcbPhase,
    /// Reservation admission without subsequent successful release.
    pub lease_possible: bool,
    /// Any write was admitted; reconcile its remote outcome when abandoning the plan.
    pub mutation_possible: bool,
}
/// Compound lifecycle failure; mutation uncertainty is inspected separately on the session.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerRcbLifecycleError<E> {
    /// Original-source metadata preflight/readback/recovery failure.
    Metadata(super::CallerRcbMetadataError),
    /// Continuous original association/model evidence was lost; no refresh is admitted.
    Engineering,
    /// Original-bound report assembly/continuity profile failure.
    Report(super::super::report::ReportError),
    /// Original mapping/MMS admission or response failure.
    Client(CallerIedClientError<E>),
    /// Pending acknowledgement or invalid lifecycle transition.
    InvalidState,
    /// Original phase deadline expired.
    Deadline,
    /// RCB was already enabled/reserved before this plan mutated anything.
    AlreadyActive,
    /// Scalar Read/Write returned a data-access failure.
    Denied(i64),
    /// Confirmed error/reject returned for this step.
    Negative,
    /// Resume observation differs from the intended common configuration.
    ConfigurationMismatch,
    /// Invalid response scalar/operation shape.
    Response,
}
impl<E: fmt::Display> fmt::Display for CallerRcbLifecycleError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Metadata(error) => error.fmt(f),
            Self::Engineering => f.write_str("RCB engineering lease lost"),
            Self::Report(error) => error.fmt(f),
            Self::Client(error) => error.fmt(f),
            Self::InvalidState => f.write_str("RCB lifecycle state"),
            Self::Deadline => f.write_str("RCB lifecycle deadline"),
            Self::AlreadyActive => f.write_str("RCB already active/reserved"),
            Self::Denied(code) => write!(f, "RCB access failure {code}"),
            Self::Negative => f.write_str("RCB negative response"),
            Self::ConfigurationMismatch => f.write_str("RCB resume configuration mismatch"),
            Self::Response => f.write_str("RCB invalid response"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CallerRcbLifecycleError<E> {}
/// Failed attachment returns the original client without resetting association/storage/IDs.
pub struct CallerRcbAttachError<'p, 'm, 'o, 'r> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    reason: CallerRcbLifecycleError<Infallible>,
}
impl fmt::Debug for CallerRcbAttachError<'_, '_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerRcbAttachError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl<'p, 'm, 'o, 'r> CallerRcbAttachError<'p, 'm, 'o, 'r> {
    /// Inspect admission failure without losing the original client.
    pub const fn reason(&self) -> &CallerRcbLifecycleError<Infallible> {
        &self.reason
    }
    /// Recover the unchanged caller-owned client.
    pub fn into_client(self) -> CallerIedClient<'p, 'm, 'o, 'r> {
        self.client
    }
}
/// Exclusive class-specific subscription plan owning the original caller-memory IED client.
/// One request at a time, one unchanged deadline per startup/GI/cleanup phase group.
/// No allocator, transport ownership, implicit retry/GI/reconnect or Drop network I/O.
/// Drop does not release remote ownership: close the external transport explicitly
/// after dropping/recovering an unfinished/uncertain plan. Prefer acknowledged unsubscribe.
pub struct CallerRcbSubscription<'config, 'policy, 'memory, 'operations, 'reference> {
    engineering: Option<super::super::settings::CallerSettingEngineeringBinding<'config>>,
    metadata: Option<super::CallerRcbMetadataCapture>,
    client: CallerIedClient<'policy, 'memory, 'operations, 'reference>,
    reference: CallerRcbReference<'config>,
    config: CallerUrcbConfig<'config>,
    buffered: Option<CallerBrcbConfig<'config>>,
    lifecycle: CallerRcbLifecycle,
}
impl<'c, 'p, 'm, 'o, 'r> CallerRcbSubscription<'c, 'p, 'm, 'o, 'r> {
    /// Validate all intended values and require an associated client without outgoing operations.
    /// # Errors
    /// Wrong class, invalid configuration or nonexclusive/nonassociated client; owners returned.
    #[allow(
        clippy::result_large_err,
        reason = "Return original caller storage/association without allocating on rejected attachment"
    )]
    pub fn new(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        reference: CallerRcbReference<'c>,
        config: CallerUrcbConfig<'c>,
        deadline: u64,
    ) -> Result<Self, CallerRcbAttachError<'p, 'm, 'o, 'r>> {
        Self::attach(client, reference, config, None, deadline)
    }
    /// Buffered setup or resume on the original exclusive caller client.
    /// Resume compares all common fields before any mutation; no implicit purge or GI.
    /// # Errors
    /// Invalid class/configuration/reservation/workspace or busy/nonassociated client.
    #[allow(
        clippy::result_large_err,
        reason = "Return original client storage without allocation"
    )]
    pub fn new_buffered(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        reference: CallerRcbReference<'c>,
        config: CallerBrcbConfig<'c>,
        deadline: u64,
    ) -> Result<Self, CallerRcbAttachError<'p, 'm, 'o, 'r>> {
        Self::attach(client, reference, config.common, Some(config), deadline)
    }
    #[allow(
        clippy::result_large_err,
        reason = "Return original client storage without allocation"
    )]
    #[allow(
        clippy::too_many_lines,
        reason = "Complete class/configuration/workspace preflight returns the unchanged original owner on refusal"
    )]
    fn attach(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        reference: CallerRcbReference<'c>,
        config: CallerUrcbConfig<'c>,
        buffered: Option<CallerBrcbConfig<'c>>,
        deadline: u64,
    ) -> Result<Self, CallerRcbAttachError<'p, 'm, 'o, 'r>> {
        let admission = validate_rcb_configuration(
            reference,
            config,
            buffered,
            client.limits.max_identifier_length,
            client.item.len(),
        );
        let reason = if let Err(error) = admission {
            Some(CallerRcbLifecycleError::Client(
                CallerIedClientError::ReportControl(error),
            ))
        } else if client.mms().phase() != MmsPhase::Associated || client.mms().pending_count() != 0
        {
            Some(CallerRcbLifecycleError::InvalidState)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(CallerRcbAttachError { client, reason });
        }
        Ok(Self {
            engineering: None,
            metadata: None,
            client,
            reference,
            config,
            buffered,
            lifecycle: CallerRcbLifecycle::new(
                buffered.map_or(CallerRcbPolicy::Unbuffered, |b| CallerRcbPolicy::Buffered {
                    reservation: b.reservation_seconds.is_some(),
                    start: b.start,
                }),
                deadline,
            ),
        })
    }
    /// Current acknowledged lifecycle step.
    pub const fn phase(&self) -> CallerRcbPhase {
        self.lifecycle.phase
    }
    /// Pending original invoke ID, if any.
    pub const fn pending(&self) -> Option<u32> {
        match self.lifecycle.pending {
            Some(id) => Some(id),
            None => match self.metadata.as_ref() {
                Some(capture) => capture.pending(),
                None => None,
            },
        }
    }
    /// True once a reservation mutation was admitted, until explicit release acknowledgement.
    /// Failure/timeout/cancellation never assumes remote ownership disappeared.
    pub const fn lease_possible(&self) -> bool {
        self.lifecycle.lease_possible
    }
    /// At least one write admitted; failure never proves its remote outcome or rollback.
    pub const fn mutation_possible(&self) -> bool {
        self.lifecycle.mutation_possible
    }
    /// True when common configuration phases are resume verification reads.
    pub const fn verifying_configuration(&self) -> bool {
        self.lifecycle.verifying
    }
    /// Immutable original client inspection; no parallel mutation is installed.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        &self.client
    }
    /// One injected transport turn; unsolicited reports remain independent of acknowledgements.
    /// # Errors
    /// Original transport/protocol/checkpoint error; explicit cancellation/recovery required.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        if (self.engineering.is_some() || self.metadata.is_some())
            && self
                .check_source::<S::Error>(Some(context.now_ms()))
                .is_err()
        {
            return Err(CallerMmsPollError::Protocol(
                crate::runner::TypedMmsClientError::Runner(
                    crate::runner::BorrowedMmsRunnerError::UnexpectedState,
                ),
            ));
        }
        let context = if let Some(capture) = &mut self.metadata
            && !matches!(
                capture.phase(),
                super::metadata::CallerRcbMetadataPhase::Ready
                    | super::metadata::CallerRcbMetadataPhase::Failed
            ) {
            let context = context.with_deadline(capture.effective_deadline_ms());
            capture.tighten_deadline(context.deadline_ms());
            context
        } else if matches!(
            self.lifecycle.phase,
            CallerRcbPhase::Active | CallerRcbPhase::Complete | CallerRcbPhase::Failed
        ) {
            context
        } else {
            let context = context.with_deadline(self.lifecycle.deadline);
            self.lifecycle.deadline = context.deadline_ms();
            context
        };
        context.checkpoint().map_err(|stop| {
            CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(stop))
        })?;
        self.client.poll_next(stream, context)
    }
    /// Admit/deliver interleaved reports without advancing a subscription step.
    /// # Errors
    /// Original DATA/routing/queue failure; no implicit GI/snapshot completion.
    pub fn accept_reports<E>(
        &mut self,
        epoch: u64,
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
        if self.engineering.is_some() && self.check_source::<E>(None).is_err() {
            return Err(CallerIedClientError::Report(
                super::super::report::ReportError::Discontinuity,
            ));
        }
        self.client.accept_report_router(epoch, router)
    }
    /// Route interleaved reports with a fixed partial-assembly deadline on the original client.
    /// Continuous source checks precede admission; no lifecycle request ID/deadline is changed.
    /// # Errors
    /// Lost source, original DATA, clock/deadline or selected-queue admission failure.
    pub fn accept_reports_with_deadline<E>(
        &mut self,
        epoch: u64,
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
        now: u64,
        deadline: u64,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
        if self.engineering.is_some() && self.check_source::<E>(Some(now)).is_err() {
            return Err(CallerIedClientError::Report(
                super::super::report::ReportError::Discontinuity,
            ));
        }
        self.client
            .accept_report_router_with_deadline(epoch, router, now, deadline)
    }
    /// Admit the next scalar request. Nonterminal steps share the original group deadline.
    /// Lower queue rejection preserves the phase for retry before that deadline.
    /// # Errors
    /// Pending operation, expired deadline, mapping/value or original MMS admission failure.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep complete phase admission and state commit together"
    )]
    pub fn advance<E>(&mut self, now: u64) -> Result<Option<u32>, CallerRcbLifecycleError<E>> {
        self.check_source(Some(now))?;
        match self.lifecycle.preflight(now) {
            Ok(false) => return Ok(None),
            Ok(true) => {}
            Err(CallerRcbLifecycleError::Deadline) => {
                self.cancel::<E>()?;
                return Err(CallerRcbLifecycleError::Deadline);
            }
            Err(error) => return Err(error),
        }
        let reading = self.lifecycle.reading();
        let id = if reading {
            let attribute = planned_rcb_attribute(&self.lifecycle).map_err(|error| {
                CallerRcbLifecycleError::Client(CallerIedClientError::ReportControl(error))
            })?;
            self.client
                .read_report_control(self.reference, attribute, self.lifecycle.deadline)
        } else {
            let mut scratch = [0; 3];
            let value = planned_rcb_value(
                &self.lifecycle,
                self.config,
                self.buffered.as_ref(),
                &mut scratch,
            )
            .map_err(|error| {
                CallerRcbLifecycleError::Client(CallerIedClientError::ReportControl(error))
            })?;
            self.client
                .write_report_control(self.reference, value, self.lifecycle.deadline)
        }
        .map_err(CallerRcbLifecycleError::Client)?;
        self.lifecycle.admit::<E>(id, now)?;
        Ok(Some(id))
    }

    /// Consume one correlated scalar acknowledgement, advancing only after full validation.
    /// Call report admission for unsolicited DATA; do not pass it as an acknowledgement.
    /// Any response/deadline failure stops the plan and retains possible remote ownership.
    /// # Errors
    /// Missing pending step, negative/failure/wrong scalar or original response admission.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep complete phase admission and state commit together"
    )]
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<CallerRcbPhase, CallerRcbLifecycleError<E>> {
        use CallerRcbPhase as P;
        self.check_source(Some(now))?;
        if self.lifecycle.phase == P::Failed {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        let id = self
            .lifecycle
            .pending
            .ok_or(CallerRcbLifecycleError::InvalidState)?;
        if now >= self.lifecycle.deadline {
            self.cancel::<E>()?;
            return Err(CallerRcbLifecycleError::Deadline);
        }
        let outcome = (|| {
            let payload = self
                .client
                .mms()
                .runner()
                .received_payload()
                .ok_or(CallerRcbLifecycleError::Response)?;
            preflight_ack(payload, id, self.lifecycle.reading(), limits)?;
            let response = self.client.accept_response(now, limits).map_err(|error| {
                CallerRcbLifecycleError::Client(CallerIedClientError::Mms(error))
            })?;
            if response.invoke_id != id {
                return Err(CallerRcbLifecycleError::Response);
            }
            validate_rcb_ack(&self.lifecycle, self.config, response.value)
        })();
        if let Err(error) = outcome {
            self.lifecycle.fail();
            if self.client.mms().pending_operation(id).is_none() {
                self.lifecycle.retire::<E>(id)?;
            }
            return Err(error);
        }
        self.lifecycle.acknowledge::<E>(id)
    }

    /// Start explicit GI command with a new group deadline; acknowledgement is not data delivery.
    /// # Errors
    /// Subscription not Active or a step already pending.
    pub fn begin_gi(&mut self, deadline: u64) -> Result<(), CallerRcbLifecycleError<Infallible>> {
        self.check_source(None)?;
        if self
            .metadata
            .as_ref()
            .is_some_and(|capture| capture.metadata().is_none())
        {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        self.lifecycle.begin_gi(deadline)
    }
    /// Begin acknowledged disable/release, using one explicitly supplied cleanup deadline.
    /// # Errors
    /// Subscription not Active or pending; failed/uncertain plans need explicit recovery/close.
    pub fn begin_unsubscribe(
        &mut self,
        deadline: u64,
    ) -> Result<(), CallerRcbLifecycleError<Infallible>> {
        self.check_source(None)?;
        if self
            .metadata
            .as_ref()
            .is_some_and(|capture| capture.metadata().is_none())
        {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        self.lifecycle.begin_unsubscribe(deadline)?;
        if let Some(capture) = &mut self.metadata {
            capture.fail();
        }
        Ok(())
    }

    /// Retire the local operation without asserting remote mutation rollback; stop the plan.
    /// # Errors
    /// Original local cancellation admission failure; original metadata remains pending.
    pub fn cancel<E>(&mut self) -> Result<(), CallerRcbLifecycleError<E>> {
        self.lifecycle.fail();
        if let Some(capture) = &mut self.metadata {
            capture.fail();
            if let Some(id) = capture.pending() {
                if self.client.mms().pending_operation(id).is_some() {
                    self.client.mms_mut().cancel(id).map_err(|error| {
                        CallerRcbLifecycleError::Client(CallerIedClientError::Mms(error))
                    })?;
                }
                capture
                    .retire(id)
                    .map_err(CallerRcbLifecycleError::Metadata)?;
            }
        }
        if let Some(id) = self.lifecycle.pending {
            if self.client.mms().pending_operation(id).is_some() {
                self.client.mms_mut().cancel(id).map_err(|error| {
                    CallerRcbLifecycleError::Client(CallerIedClientError::Mms(error))
                })?;
            }
            self.lifecycle.retire::<E>(id)?;
        }
        Ok(())
    }
    /// Recover the original client with both mutation and reservation uncertainty.
    /// Use after failure without reservation too: acknowledged/uncertain writes are not rolled back.
    pub fn into_recovery(self) -> (CallerIedClient<'p, 'm, 'o, 'r>, CallerRcbRecovery) {
        let recovery = self.lifecycle.recovery();
        (self.client, recovery)
    }
    /// Recover the same client, lifecycle phase and possible remote ownership explicitly.
    /// Unfinished/uncertain recovery must reconcile or close the external transport;
    /// no implicit network cleanup or permission to retry mutations is implied.
    pub fn into_client(self) -> (CallerIedClient<'p, 'm, 'o, 'r>, CallerRcbPhase, bool) {
        (
            self.client,
            self.lifecycle.phase,
            self.lifecycle.lease_possible,
        )
    }
}

// Check exact original ownership and complete scalar shape before typed ID retirement.
fn preflight_ack<E>(
    payload: &[u8],
    expected: u32,
    reading: bool,
    limits: MmsResponseLimits,
) -> Result<(), CallerRcbLifecycleError<E>> {
    use crate::{
        error_pdu::{decode_confirmed_error, decode_reject},
        variable_access::{
            decode_read_response_borrowed_with_limits, decode_write_response_borrowed_with_limits,
        },
    };
    let valid = match payload.first() {
        Some(0xa2) => decode_confirmed_error(payload).is_ok_and(|p| p.invoke_id == expected),
        Some(0xa4) => decode_reject(payload).is_ok_and(|p| p.original_invoke_id == Some(expected)),
        _ if reading => decode_read_response_borrowed_with_limits(payload, limits.variables)
            .is_ok_and(|(id, values)| id == expected && values.len() == 1),
        _ => decode_write_response_borrowed_with_limits(payload, limits.variables)
            .is_ok_and(|(id, values)| id == expected && values.len() == 1),
    };
    if valid {
        Ok(())
    } else {
        Err(CallerRcbLifecycleError::Response)
    }
}
