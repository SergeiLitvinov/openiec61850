//! Exclusive safe caller-client binding to the shared LCB profile; no second wire engine.
use super::super::{
    CallerIedClient, CallerIedClientError, settings::CallerSettingEngineeringBinding,
};
use super::{
    CallerLcbCommand, CallerLcbConfig, CallerLcbError, CallerLcbLifecycle, CallerLcbObservations,
    CallerLcbPhase, CallerLcbProfile, CallerLcbProgress, CallerLcbReference, with_lcb_request,
};
use crate::runner::{
    BorrowedMmsEvent, BorrowedMmsResponse, BorrowedMmsResponseValue, CallerMmsPollError,
    CallerMmsPollTurn, MmsPhase, MmsResponseLimits,
};
use core::{error::Error, fmt};
use openiec61850_platform::{ByteStream, OperationContext};
/// Profile/source/acknowledgement or original MMS transport admission failure.
#[derive(Debug)]
pub enum CallerLcbSessionError<E> {
    /// Shared deterministic LCB profile error.
    Profile(CallerLcbError),
    /// Original client error; queue refusal never mutates the lifecycle.
    Client(CallerIedClientError<E>),
}
impl<E: fmt::Display> fmt::Display for CallerLcbSessionError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile(e) => e.fmt(f),
            Self::Client(e) => e.fmt(f),
        }
    }
}
impl<E: Error + 'static> Error for CallerLcbSessionError<E> {}
impl<E> From<CallerLcbError> for CallerLcbSessionError<E> {
    fn from(value: CallerLcbError) -> Self {
        Self::Profile(value)
    }
}
/// Rejected attachment returns unchanged original client memory and association.
pub struct CallerLcbAttachError<'p, 'm, 'o, 'r> {
    /// Original owner, never reconnected or closed by rejected construction.
    pub client: CallerIedClient<'p, 'm, 'o, 'r>,
    /// Complete local admission refusal.
    pub reason: CallerLcbError,
}
/// Original typed response plus copied acknowledged progress. Core access/partial ACK/negative
/// outcomes are returned here after exact retirement; malformed responses return an error instead.
pub struct CallerLcbAccepted<'a> {
    /// Original response; its values borrow retained receive storage.
    pub response: BorrowedMmsResponse<'a>,
    /// Actual acknowledged phase/masks/failure; success never implies journal delivery.
    pub progress: CallerLcbProgress,
    profile: CallerLcbProfile,
}
impl CallerLcbAccepted<'_> {
    /// Fully typed field outcomes while original DATA remains borrowed.
    #[allow(
        clippy::missing_panics_doc,
        reason = "Private invariant after complete preflight on the exclusive original client"
    )]
    pub fn observations(&self) -> Option<CallerLcbObservations<'_>> {
        if let BorrowedMmsResponseValue::Read(values) = self.response.value {
            CallerLcbObservations::new(values, self.profile).ok()
        } else {
            None
        }
    }
}
/// Shared platform observer, retained under the original caller API name.
pub use openiec61850_platform::TransmitObservation as CallerLcbTransport;
/// One exclusive original association and immutable intended configuration/source lease.
/// Every workflow begins with a complete typed observation. Configuration/enable/disable are
/// explicit commands, each followed by readback. One deadline covers the entire session.
/// There is no allocator, automatic reconnect/retry/rollback, journal query or Drop I/O.
pub struct CallerLcbSession<'c, 'p, 'm, 'o, 'r> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    reference: CallerLcbReference<'c>,
    profile: CallerLcbProfile,
    config: CallerLcbConfig<'c>,
    source: CallerSettingEngineeringBinding<'c>,
    lifecycle: CallerLcbLifecycle,
}
impl<'c, 'p, 'm, 'o, 'r> CallerLcbSession<'c, 'p, 'm, 'o, 'r> {
    /// Admit immutable explicit profile, all requested names, original idle association and
    /// continuous engineering lease. Evidence must bind this exact peer/address/association
    /// and intended DataSet/journal; a sampled counter alone is not a lease or peer version.
    /// # Errors
    /// Invalid bounds/reference/configuration, lost source or nonexclusive/nonassociated client.
    #[allow(
        clippy::result_large_err,
        reason = "Return original client storage without allocating on rejected attachment"
    )]
    pub fn new(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        reference: CallerLcbReference<'c>,
        profile: CallerLcbProfile,
        config: CallerLcbConfig<'c>,
        source: CallerSettingEngineeringBinding<'c>,
        deadline_ms: u64,
    ) -> Result<Self, CallerLcbAttachError<'p, 'm, 'o, 'r>> {
        let lifecycle = CallerLcbLifecycle::new(deadline_ms);
        let admission = with_lcb_request(
            reference,
            profile,
            config,
            &lifecycle,
            client.limits,
            |_| Ok(()),
        );
        let reason = if let Err(e) = admission {
            Some(e)
        } else if !source.is_current() {
            Some(CallerLcbError::Source)
        } else if client.mms().phase() != MmsPhase::Associated || client.mms().pending_count() != 0
        {
            Some(CallerLcbError::State)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(CallerLcbAttachError { client, reason });
        }
        Ok(Self {
            client,
            reference,
            profile,
            config,
            source,
            lifecycle,
        })
    }
    /// Actual original operation/source accounting, independent of journal continuity.
    pub const fn progress(&self) -> CallerLcbProgress {
        self.lifecycle.progress()
    }
    /// Immutable original client inspection; no parallel mutation/association replacement is supplied.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        &self.client
    }
    fn current(&mut self, now: u64) -> Result<(), CallerLcbError> {
        if !self.source.is_current() {
            self.lifecycle.fail(CallerLcbError::Source);
            return Err(CallerLcbError::Source);
        }
        if self.client.mms().phase() != MmsPhase::Associated {
            self.lifecycle.fail(CallerLcbError::Transport);
            return Err(CallerLcbError::Transport);
        }
        self.lifecycle.check(now)
    }
    /// Admit exactly one canonical original request. Queue refusal preserves phase/ID/masks.
    /// # Errors
    /// Source/deadline/phase or original typed queue refusal.
    #[allow(
        clippy::missing_panics_doc,
        reason = "Private invariant after complete preflight on the exclusive original client"
    )]
    pub fn next<E>(&mut self, now: u64) -> Result<u32, CallerLcbSessionError<E>> {
        self.current(now)?;
        self.lifecycle.preflight(now)?;
        let deadline = self.lifecycle.effective_deadline_ms();
        let limits = self.client.limits;
        let queued = with_lcb_request(
            self.reference,
            self.profile,
            self.config,
            &self.lifecycle,
            limits,
            |request| {
                Ok(self
                    .client
                    .mms_mut()
                    .queue_next::<E>(deadline, request, limits))
            },
        )?;
        let id = queued.map_err(|e| CallerLcbSessionError::Client(CallerIedClientError::Mms(e)))?;
        self.lifecycle
            .admit(id, now)
            .expect("unchanged preflighted LCB lifecycle after queue admission");
        Ok(id)
    }
    /// One original bounded byte-driver turn. Source loss prevents I/O. Stop/errors retain exact
    /// pending ownership and admitted mutation uncertainty; explicit cancellation/close follows.
    /// # Errors
    /// Source/deadline/transport/protocol failure; no retry, pump loop or reconnect is installed.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        if self.current(context.now_ms()).is_err() {
            return Err(CallerMmsPollError::Protocol(
                crate::runner::TypedMmsClientError::Runner(
                    crate::runner::BorrowedMmsRunnerError::UnexpectedState,
                ),
            ));
        }
        let context = context.with_deadline(self.lifecycle.effective_deadline_ms());
        if self.lifecycle.progress().phase != CallerLcbPhase::Complete {
            self.lifecycle.tighten_deadline(context.deadline_ms());
        }
        let mut metered = CallerLcbTransport::new(stream);
        let result = context
            .checkpoint()
            .map_err(|stop| {
                CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(stop))
            })
            .and_then(|()| self.client.poll_next(&mut metered, context));
        if metered.transmit_started() {
            self.lifecycle.note_transmit();
        }
        if let Err(error) = &result {
            let reason = match error {
                CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(
                    openiec61850_platform::OperationStop::Cancelled,
                )) => CallerLcbError::Cancelled,
                CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(
                    openiec61850_platform::OperationStop::DeadlineElapsed,
                )) => CallerLcbError::Deadline,
                _ => CallerLcbError::Transport,
            };
            self.lifecycle.fail(reason);
        } else if result.as_ref().is_ok_and(|turn| {
            matches!(
                turn.event,
                Some(
                    BorrowedMmsEvent::Aborted(_)
                        | BorrowedMmsEvent::AssociationRejected(_)
                        | BorrowedMmsEvent::Released(_)
                        | BorrowedMmsEvent::Concluded
                )
            ) || turn.io.receive == Some(openiec61850_osi::TpktReceiveStatus::EndOfStream)
        }) {
            self.lifecycle.fail(CallerLcbError::Transport);
        }
        result
    }
    /// Validate the whole original response before retirement. Optional access/unsupported
    /// metadata remain distinct; partial Write ACK and confirmed negative latch failure while
    /// returning their actual typed response. Readback success proves neither delivery nor continuity.
    /// # Errors
    /// Source/deadline, malformed/wrong-ID/count/scalar or original response admission refusal.
    #[allow(
        clippy::missing_panics_doc,
        reason = "Private invariant after complete preflight on the exclusive original client"
    )]
    pub fn accept<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<CallerLcbAccepted<'_>, CallerLcbSessionError<E>> {
        self.current(now)?;
        let id = self
            .lifecycle
            .progress()
            .pending
            .ok_or(CallerLcbError::State)?;
        let payload = self
            .client
            .mms()
            .runner()
            .received_payload()
            .ok_or(CallerLcbError::Response)?;
        let ack = if matches!(payload.first(), Some(0xa2 | 0xa4)) {
            let correlated = if payload.first() == Some(&0xa2) {
                crate::error_pdu::decode_confirmed_error(payload).is_ok_and(|r| r.invoke_id == id)
            } else {
                crate::error_pdu::decode_reject(payload)
                    .is_ok_and(|r| r.original_invoke_id == Some(id))
            };
            if !correlated {
                return Err(CallerLcbError::Response.into());
            }
            None
        } else {
            let (actual, value) = if self.lifecycle.reading() {
                let (actual, values) =
                    crate::variable_access::decode_read_response_borrowed_with_limits(
                        payload,
                        limits.variables,
                    )
                    .map_err(|_| CallerLcbError::Response)?;
                (actual, BorrowedMmsResponseValue::Read(values))
            } else {
                let (actual, values) =
                    crate::variable_access::decode_write_response_borrowed_with_limits(
                        payload,
                        limits.variables,
                    )
                    .map_err(|_| CallerLcbError::Response)?;
                (actual, BorrowedMmsResponseValue::Write(values))
            };
            Some(
                self.lifecycle
                    .preflight_ack(actual, value, self.config, self.profile)?,
            )
        };
        let response = self
            .client
            .accept_response::<E>(now, limits)
            .map_err(|e| CallerLcbSessionError::Client(CallerIedClientError::Mms(e)))?;
        if let Some(ack) = ack {
            let _ = self.lifecycle.acknowledge(ack);
        } else {
            self.lifecycle
                .retire(id, CallerLcbError::Negative)
                .expect("correlated original negative");
        }
        Ok(CallerLcbAccepted {
            response,
            progress: self.lifecycle.progress(),
            profile: self.profile,
        })
    }
    /// Explicit next action; no queue admission or I/O here, and the deadline is never refreshed.
    /// # Errors
    /// Lost source/deadline, busy/failed phase, active configuration or unverified enable.
    pub fn command(&mut self, command: CallerLcbCommand, now: u64) -> Result<(), CallerLcbError> {
        self.current(now)?;
        self.lifecycle.command(command, self.config, now)
    }
    /// Explicitly retire only the local original ID, retaining uncertain mutation accounting.
    /// This sends no remote rollback, disable or Cancel request.
    /// # Errors
    /// Original client cancellation failure leaves the original pending ownership intact.
    pub fn cancel<E>(&mut self) -> Result<(), CallerLcbSessionError<E>> {
        self.lifecycle.fail(CallerLcbError::Cancelled);
        if let Some(id) = self.lifecycle.progress().pending {
            if self.client.mms().pending_operation(id).is_some() {
                self.client
                    .mms_mut()
                    .cancel::<E>(id)
                    .map_err(|e| CallerLcbSessionError::Client(CallerIedClientError::Mms(e)))?;
            }
            self.lifecycle.retire(id, CallerLcbError::Cancelled)?;
        }
        Ok(())
    }
    /// Recover original owners and exact uncertainty without network cleanup. Reconcile/close
    /// unfinished transports explicitly; dropping a session never grants permission to replay.
    pub fn into_recovery(self) -> (CallerIedClient<'p, 'm, 'o, 'r>, CallerLcbProgress) {
        (self.client, self.lifecycle.progress())
    }
}
