//! Original-owner guarded metadata and report handoff over the shared pure capture.
use super::{
    CallerIedClientError, CallerMmsPollError, CallerMmsPollTurn, CallerRcbLifecycleError,
    CallerRcbPhase, CallerRcbSubscription, Infallible, MmsPhase, MmsResponseLimits, preflight_ack,
};
use crate::{
    caller_ied::{
        rcb::{
            CallerRcbMetadataCapture, CallerRcbMetadataError, CallerRcbMetadataLimits,
            CallerRcbMetadataPhase, CallerRcbReportMetadata, rcb_metadata_data_set,
        },
        report::{
            CallerReportAssembler, CallerReportBinding, CallerReportDelivery, CallerReportSnapshot,
            CallerReportStream, CallerReportTracker, ReportError,
        },
        settings::CallerSettingEngineeringBinding,
    },
    runner::{BorrowedMmsRequest, BorrowedMmsResponseValue},
};
use openiec61850_platform::{ByteStream, OperationContext};
impl<'c, 'p, 'm, 'o, 'r> CallerRcbSubscription<'c, 'p, 'm, 'o, 'r> {
    /// Bind continuous original-peer/model evidence before the first startup request.
    /// No sample alone proves quiescence. Loss is latched; refresh/new epochs require a new session.
    /// # Errors
    /// Already bound, startup admission occurred, invalid current evidence or wrong lifecycle phase.
    pub fn bind_engineering(
        &mut self,
        binding: CallerSettingEngineeringBinding<'c>,
    ) -> Result<(), CallerRcbLifecycleError<Infallible>> {
        if self.engineering.is_some()
            || self.lifecycle.phase() != CallerRcbPhase::ReadEnabled
            || self.lifecycle.pending().is_some()
            || self.metadata.is_some()
        {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        if !binding.is_current() {
            return Err(CallerRcbLifecycleError::Engineering);
        }
        self.engineering = Some(binding);
        Ok(())
    }
    pub(super) fn check_source<E>(
        &mut self,
        now: Option<u64>,
    ) -> Result<(), CallerRcbLifecycleError<E>> {
        if self.engineering.is_some() {
            if self.lifecycle.phase() == CallerRcbPhase::Failed {
                return Err(CallerRcbLifecycleError::InvalidState);
            }
            if self
                .engineering
                .is_some_and(|binding| !binding.is_current())
                || self.client.mms().phase() != MmsPhase::Associated
            {
                self.lifecycle.fail();
                if let Some(capture) = &mut self.metadata {
                    capture.fail();
                }
                return Err(CallerRcbLifecycleError::Engineering);
            }
        }
        if let (Some(now), Some(capture)) = (now, &mut self.metadata)
            && capture.phase() != CallerRcbMetadataPhase::Failed
            && let Err(error) = capture.check_deadline(now)
        {
            self.lifecycle.fail();
            return Err(CallerRcbLifecycleError::Metadata(error));
        }
        Ok(())
    }
    /// Start the four acknowledged metadata observations on the original Active subscription.
    /// Guard must have been attached before startup. Only explicit domain/item DatSet is supported.
    /// No automatic admission/recapture/refresh; Ready and Failed captures cannot be replaced.
    /// # Errors
    /// Missing original guard, pending/inactive/already captured session, invalid profile or deadline.
    pub fn begin_metadata(
        &mut self,
        now: u64,
        deadline: u64,
        limits: CallerRcbMetadataLimits,
    ) -> Result<(), CallerRcbLifecycleError<Infallible>> {
        self.check_source(Some(now))?;
        if self.engineering.is_none()
            || self.lifecycle.phase() != CallerRcbPhase::Active
            || self.lifecycle.pending().is_some()
            || self.client.mms().pending_count() != 0
            || self.metadata.is_some()
        {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        if now >= deadline {
            return Err(CallerRcbLifecycleError::Metadata(
                CallerRcbMetadataError::Deadline,
            ));
        }
        rcb_metadata_data_set(self.config, self.client.limits.max_identifier_length)
            .map_err(CallerRcbLifecycleError::Metadata)?;
        self.metadata = Some(
            CallerRcbMetadataCapture::new(limits, deadline)
                .map_err(CallerRcbLifecycleError::Metadata)?,
        );
        Ok(())
    }
    /// Immutable accounting/recovery view; detached observation alone is not current-source evidence.
    pub const fn metadata_capture(&self) -> Option<&CallerRcbMetadataCapture> {
        self.metadata.as_ref()
    }
    /// Admit one next metadata step through the unchanged original invoke sequence and group deadline.
    /// Original counter/capture phase remains unchanged on mapping/encoding/queue refusal.
    /// # Errors
    /// Inactive/pending/failed capture, lost source, deadline or original MMS admission failure.
    pub fn advance_metadata<E>(&mut self, now: u64) -> Result<u32, CallerRcbLifecycleError<E>> {
        self.check_source(Some(now))?;
        let capture = self
            .metadata
            .as_mut()
            .ok_or(CallerRcbLifecycleError::InvalidState)?;
        if self.lifecycle.phase() != CallerRcbPhase::Active {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        capture
            .preflight(now)
            .map_err(CallerRcbLifecycleError::Metadata)?;
        let deadline = capture.effective_deadline_ms();
        let id = if let Some(attribute) = capture.attribute(self.reference) {
            self.client
                .read_report_control(self.reference, attribute, deadline)
                .map_err(CallerRcbLifecycleError::Client)?
        } else {
            let name = rcb_metadata_data_set(self.config, self.client.limits.max_identifier_length)
                .map_err(CallerRcbLifecycleError::Metadata)?;
            let bounds = self.client.limits;
            self.client
                .mms_mut()
                .queue_next(
                    deadline,
                    BorrowedMmsRequest::GetNamedVariableListAttributes(name),
                    bounds,
                )
                .map_err(|error| {
                    CallerRcbLifecycleError::Client(CallerIedClientError::Mms(error))
                })?
        };
        capture
            .admit(id, now)
            .map_err(CallerRcbLifecycleError::Metadata)?;
        Ok(id)
    }
    /// Preflight a full exact-ID/service/shape/quota response before original typed retirement.
    /// Malformed/wrong-ID/extra-result/quota refusals preserve DATA/pending state; definitive peer
    /// mismatch/access denial or confirmed negative retires exactly that request and fails the source.
    /// # Errors
    /// Original operation/response admission, shared metadata failure or lost source evidence.
    pub fn accept_metadata_response<E>(
        &mut self,
        now: u64,
        mut limits: MmsResponseLimits,
    ) -> Result<CallerRcbMetadataPhase, CallerRcbLifecycleError<E>> {
        self.check_source(Some(now))?;
        let capture = self
            .metadata
            .as_ref()
            .ok_or(CallerRcbLifecycleError::InvalidState)?;
        let id = capture
            .pending()
            .ok_or(CallerRcbLifecycleError::InvalidState)?;
        if self.client.mms().pending_operation(id) != Some(capture.operation()) {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        let payload = self
            .client
            .mms()
            .runner()
            .received_payload()
            .ok_or(CallerRcbLifecycleError::Response)?;
        if matches!(payload.first(), Some(0xa2 | 0xa4)) {
            preflight_ack::<E>(payload, id, true, limits)?;
            let response = self.client.accept_response(now, limits).map_err(|error| {
                CallerRcbLifecycleError::Client(CallerIedClientError::Mms(error))
            })?;
            if !matches!(response.value, BorrowedMmsResponseValue::Negative(_)) {
                return Err(CallerRcbLifecycleError::Response);
            }
            let capture = self
                .metadata
                .as_mut()
                .ok_or(CallerRcbLifecycleError::InvalidState)?;
            capture
                .retire(id)
                .map_err(CallerRcbLifecycleError::Metadata)?;
            self.lifecycle.fail();
            return Err(CallerRcbLifecycleError::Negative);
        }
        let ack = capture
            .observe(self.reference, self.config, payload, limits.variables)
            .map_err(CallerRcbLifecycleError::Metadata)?;
        limits.variables.max_items = limits
            .variables
            .max_items
            .min(capture.limits().maximum_members)
            .max(1);
        self.check_source(Some(now))?;
        self.client
            .accept_response(now, limits)
            .map_err(|error| CallerRcbLifecycleError::Client(CallerIedClientError::Mms(error)))?;
        let capture = self
            .metadata
            .as_mut()
            .ok_or(CallerRcbLifecycleError::InvalidState)?;
        if let Err(error) = capture.acknowledge(ack) {
            self.lifecycle.fail();
            return Err(CallerRcbLifecycleError::Metadata(error));
        }
        Ok(capture.phase())
    }
    /// Complete readback only while immutable engineering evidence and original active source hold.
    /// Returning a copied observation does not authenticate a second client or prove remote isolation.
    /// # Errors
    /// Lost original source or inactive subscription/capture.
    pub fn observed_metadata<E>(
        &mut self,
    ) -> Result<CallerRcbReportMetadata, CallerRcbLifecycleError<E>> {
        self.check_source(None)?;
        if !matches!(
            self.lifecycle.phase(),
            CallerRcbPhase::Active | CallerRcbPhase::GeneralInterrogation
        ) {
            return Err(CallerRcbLifecycleError::InvalidState);
        }
        self.metadata
            .as_ref()
            .and_then(CallerRcbMetadataCapture::metadata)
            .ok_or(CallerRcbLifecycleError::InvalidState)
    }
    /// Move the original subscription into a retained report stream with checked class and exact
    /// observed RptID/DatSet/ConfRev/member count/epoch. No detached push/rebind/source replacement.
    /// Assembly/tracker must be empty; rejected attachment returns the original subscription.
    /// # Errors
    /// Missing/stale source/capture, wrong class, nonempty/insufficient caller storage or binding failure.
    #[allow(
        clippy::result_large_err,
        clippy::type_complexity,
        reason = "Preserve original association owner without allocation"
    )]
    pub fn into_report_stream<'s, 'b, 'i, 't>(
        mut self,
        assembler: CallerReportAssembler<'s, 'b, 'i>,
        tracker: CallerReportTracker<'t>,
    ) -> Result<CallerRcbReportStream<'c, 'p, 'm, 'o, 'r, 's, 'b, 'i, 't>, (Self, ReportError)>
    {
        let Ok(metadata) = self.observed_metadata::<Infallible>() else {
            return Err((self, ReportError::Discontinuity));
        };
        if assembler.class() != self.reference.class() {
            return Err((self, ReportError::Discontinuity));
        }
        let Some(engineering) = self.engineering else {
            return Err((self, ReportError::Discontinuity));
        };
        let binding = CallerReportBinding {
            report_id: self.config.report_id,
            data_set: Some(self.config.data_set),
            configuration_revision: Some(metadata.configuration_revision),
            member_count: Some(metadata.member_count),
        };
        let stream = match CallerReportStream::new(
            assembler,
            tracker,
            binding,
            engineering.expected().association_epoch,
        ) {
            Ok(stream) => stream,
            Err(error) => return Err((self, error)),
        };
        Ok(CallerRcbReportStream {
            subscription: self,
            stream,
        })
    }
}
/// Move-only retained reports and original guarded subscription. No alternate-client or raw-input
/// admission, binding replacement, allocator, implicit GI, timer or Drop network cleanup.
pub struct CallerRcbReportStream<'c, 'p, 'm, 'o, 'r, 's, 'b, 'i, 't> {
    subscription: CallerRcbSubscription<'c, 'p, 'm, 'o, 'r>,
    stream: CallerReportStream<'c, 's, 'b, 'i, 't>,
}
impl<'c, 'p, 'm, 'o, 'r, 's, 'b, 'i, 't> CallerRcbReportStream<'c, 'p, 'm, 'o, 'r, 's, 'b, 'i, 't> {
    /// Original subscription/recovery view; no mutable client or detached stream is exposed.
    pub const fn subscription(&self) -> &CallerRcbSubscription<'c, 'p, 'm, 'o, 'r> {
        &self.subscription
    }
    fn current<E>(&mut self) -> Result<(), CallerRcbLifecycleError<E>> {
        if let Err(error) = self.subscription.observed_metadata() {
            self.stream.release();
            return Err(error);
        }
        Ok(())
    }
    /// One original injected transport turn; lost evidence stops before backend callbacks.
    /// # Errors
    /// Original transport/protocol/source/deadline failure; pending IDs need explicit recovery.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        transport: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        self.subscription.poll_next(transport, context)
    }
    /// Queue one explicit GI/disable/release step, preserving original operation and deadline.
    /// # Errors
    /// Original lifecycle/source/admission failure.
    pub fn advance<E>(&mut self, now: u64) -> Result<Option<u32>, CallerRcbLifecycleError<E>> {
        self.subscription.advance(now)
    }
    /// Accept one original lifecycle acknowledgement, without treating GI as report delivery.
    /// # Errors
    /// Original scalar/negative/source/deadline failure.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<CallerRcbPhase, CallerRcbLifecycleError<E>> {
        self.subscription.accept_response(now, limits)
    }
    /// Start GI explicitly; metadata/source/epoch remain unchanged.
    /// # Errors
    /// Original lifecycle/source failure.
    pub fn begin_gi(&mut self, deadline: u64) -> Result<(), CallerRcbLifecycleError<Infallible>> {
        self.subscription.begin_gi(deadline)
    }
    /// Start acknowledged unsubscribe and immediately revoke retained report publication.
    /// # Errors
    /// Original lifecycle/source failure; no request or I/O is admitted here.
    pub fn begin_unsubscribe(
        &mut self,
        deadline: u64,
    ) -> Result<(), CallerRcbLifecycleError<Infallible>> {
        self.subscription.begin_unsubscribe(deadline)?;
        self.stream.release();
        Ok(())
    }
    /// Copy the retained unsolicited PDU from this exact original client into independent report storage.
    /// It does not consume a pending GI ID, refresh its deadline or admit a request.
    /// # Errors
    /// Lost source, absent/malformed/wrong-stream PDU, assembly quota or continuity failure.
    pub fn accept_report<E>(&mut self) -> Result<CallerReportDelivery, CallerRcbLifecycleError<E>> {
        self.current()?;
        let payload = self
            .subscription
            .client
            .mms()
            .runner()
            .received_payload()
            .ok_or(CallerRcbLifecycleError::Response)?;
        let outcome = self
            .stream
            .push_for(self.stream.epoch(), payload)
            .map_err(CallerRcbLifecycleError::Report)?;
        self.current()?;
        Ok(outcome)
    }
    /// Copy original held DATA using a fixed whole-report assembly deadline.
    /// Source checks run before and after admission; GI IDs/service deadlines are unchanged.
    /// # Errors
    /// Lost source, missing DATA, clock/deadline or shared report admission failure.
    pub fn accept_report_with_deadline<E>(
        &mut self,
        now: u64,
        deadline: u64,
    ) -> Result<CallerReportDelivery, CallerRcbLifecycleError<E>> {
        self.current()?;
        let payload = self
            .subscription
            .client
            .mms()
            .runner()
            .received_payload()
            .ok_or(CallerRcbLifecycleError::Response)?;
        let result = self
            .stream
            .push_with_deadline(self.stream.epoch(), payload, now, deadline)
            .map_err(CallerRcbLifecycleError::Report)?;
        self.current()?;
        Ok(result)
    }
    /// Current original-source partial deadline; no copied value authenticates another client.
    /// # Errors
    /// Inactive/lost source; retained report bytes are revoked.
    pub fn partial_deadline<E>(&mut self) -> Result<Option<u64>, CallerRcbLifecycleError<E>> {
        self.current()?;
        Ok(self.stream.partial_deadline())
    }
    /// Expire only the original stream's unfinished report; ready output/baseline/GI survive.
    /// No polling, requests or deadline extension occurs. Source loss revokes all report output.
    /// # Errors
    /// Lost source or local clock regression; original pending requests require explicit recovery.
    pub fn expire_partial<E>(&mut self, now: u64) -> Result<bool, CallerRcbLifecycleError<E>> {
        self.current()?;
        let expired = self
            .stream
            .expire_partial(now)
            .map_err(CallerRcbLifecycleError::Report)?;
        self.current()?;
        Ok(expired)
    }
    /// Discard only an unfinished report on the current original source, preserving continuity.
    /// # Errors
    /// Lost/inactive source; no request is implicitly cancelled or GI started.
    pub fn discard_partial<E>(&mut self) -> Result<bool, CallerRcbLifecycleError<E>> {
        self.current()?;
        Ok(self.stream.discard_partial())
    }
    /// Borrow complete report output while the original source remains current. No partial output.
    /// Holding this view prevents polling/mutating the same owner; the external lease must remain held.
    /// # Errors
    /// Source/capture revoked; previously retained publication is hidden/reset.
    pub fn complete<E>(
        &mut self,
    ) -> Result<Option<CallerReportSnapshot<'_, '_>>, CallerRcbLifecycleError<E>> {
        self.current()?;
        Ok(self.stream.complete())
    }
    /// Release retained report bytes while preserving continuity on this original current source.
    /// # Errors
    /// Lost/inactive original source. Recovery still returns all owners without I/O.
    pub fn release<E>(&mut self) -> Result<(), CallerRcbLifecycleError<E>> {
        self.current()?;
        self.stream.release();
        Ok(())
    }
    /// Explicitly cancel original pending work; no wire rollback/release/reconnect is implied.
    /// # Errors
    /// Original local cancellation failure; recovery preserves its pending operation.
    pub fn cancel<E>(&mut self) -> Result<(), CallerRcbLifecycleError<E>> {
        self.stream.release();
        self.subscription.cancel()
    }
    /// Recover the exact original subscription plus independent assembler/tracker owners, without I/O.
    pub fn into_parts(
        self,
    ) -> (
        CallerRcbSubscription<'c, 'p, 'm, 'o, 'r>,
        CallerReportAssembler<'s, 'b, 'i>,
        CallerReportTracker<'t>,
    ) {
        let (assembler, tracker) = self.stream.into_parts();
        (self.subscription, assembler, tracker)
    }
}
