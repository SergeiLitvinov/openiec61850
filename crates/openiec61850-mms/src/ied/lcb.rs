//! Exclusive owned LCB client over the shared caller lifecycle and original MMS transport.
mod asynchronous;
use super::IedClient;
use crate::{
    BitString,
    caller_ied::{
        lcb::{
            CallerLcbAttribute, CallerLcbCommand, CallerLcbConfig, CallerLcbError, CallerLcbField,
            CallerLcbLifecycle, CallerLcbPhase, CallerLcbProfile, CallerLcbProgress,
            CallerLcbReference, CallerLcbValue, LCB_FIELDS, with_lcb_request,
        },
        rcb::TriggerOptions,
        settings::CallerSettingEngineeringBinding,
    },
    client::{MmsClientError, MmsClientEvent, MmsClientState},
    data::BorrowedData,
    runner::{
        BorrowedMmsRequest, BorrowedMmsResponseValue, NegativeResponse, OwnedData, ReadResult,
    },
    variable_access::{
        BorrowedAccessResult, BorrowedAccessResults, BorrowedVariableAccess, BorrowedWriteResults,
        ReadRequest, VariableAccess, WriteRequest, WriteResult,
        information_report::OwnedInformationReport,
    },
};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
pub use asynchronous::LcbNext;
use core::{error::Error, fmt};
use openiec61850_platform::{ByteStream, OperationContext, OperationStop};

/// Copied explicit conservative MMS domain/LN/LCB address; no peer discovery or edition inference.
pub struct LcbReference {
    domain: String,
    node: String,
    name: String,
}
impl LcbReference {
    /// Check all names and complete mapped-item headroom before copying bounded text.
    /// # Errors
    /// Shared identifier/reference profile refusal.
    pub fn new(domain: &str, node: &str, name: &str) -> Result<Self, CallerLcbError> {
        CallerLcbReference::new(domain, node, name)?;
        Ok(Self {
            domain: domain.to_string(),
            node: node.to_string(),
            name: name.to_string(),
        })
    }
    fn borrowed(&self) -> Result<CallerLcbReference<'_>, CallerLcbError> {
        CallerLcbReference::new(&self.domain, &self.node, &self.name)
    }
}
/// Copied immutable intended configuration; empty references explicitly detach.
pub struct LcbConfiguration {
    data_set: String,
    log_reference: String,
    triggers: TriggerOptions,
    period: u32,
}
impl LcbConfiguration {
    /// Validate bounded text before copying. Enabling requires nonempty references and readback.
    /// # Errors
    /// Shared text/value refusal.
    pub fn new(
        data_set: &str,
        log_reference: &str,
        triggers: TriggerOptions,
        period: u32,
    ) -> Result<Self, CallerLcbError> {
        CallerLcbConfig {
            data_set,
            log_reference,
            triggers,
            period,
        }
        .validate()?;
        Ok(Self {
            data_set: data_set.to_string(),
            log_reference: log_reference.to_string(),
            triggers,
            period,
        })
    }
    fn borrowed(&self) -> CallerLcbConfig<'_> {
        CallerLcbConfig {
            data_set: &self.data_set,
            log_reference: &self.log_reference,
            triggers: self.triggers,
            period: self.period,
        }
    }
}
/// Typed lifecycle/source refusal or exact original owned MMS error.
#[derive(Debug)]
pub enum LcbError<E> {
    /// Shared profile/ACK/source/stop refusal; inspect recovery for mutation uncertainty.
    Profile(CallerLcbError),
    /// Original owned connection error, without reconnect/replay.
    Client(MmsClientError<E>),
}
impl<E: fmt::Display> fmt::Display for LcbError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile(e) => e.fmt(f),
            Self::Client(e) => e.fmt(f),
        }
    }
}
impl<E: Error + 'static> Error for LcbError<E> {}
impl<E> From<CallerLcbError> for LcbError<E> {
    fn from(e: CallerLcbError) -> Self {
        Self::Profile(e)
    }
}
/// Local attach refusal returns the original client untouched; no network operation was queued.
pub struct LcbAttachError<S: ByteStream> {
    /// Original transport/association owner.
    pub client: IedClient<S>,
    /// Complete deterministic local/source refusal.
    pub reason: CallerLcbError,
}
fn scalar(value: &OwnedData) -> Result<BorrowedData<'_>, CallerLcbError> {
    Ok(match value {
        OwnedData::Boolean(v) => BorrowedData::Boolean(*v),
        OwnedData::Unsigned(v) => BorrowedData::Unsigned(*v),
        OwnedData::VisibleString(v) => BorrowedData::VisibleString(v),
        OwnedData::OctetString(v) => BorrowedData::OctetString(v),
        OwnedData::BinaryTime(v) => BorrowedData::BinaryTime(v),
        OwnedData::BitString { unused_bits, bytes } => BorrowedData::BitString(BitString {
            unused_bits: *unused_bits,
            bytes,
        }),
        _ => return Err(CallerLcbError::Type),
    })
}
fn borrowed_results(
    values: &[ReadResult],
) -> Result<[BorrowedAccessResult<'_>; 9], CallerLcbError> {
    if values.len() > 9 {
        return Err(CallerLcbError::Response);
    }
    let mut out = [BorrowedAccessResult::Failure(0); 9];
    for (target, value) in out.iter_mut().zip(values) {
        *target = match value {
            ReadResult::Failure(code) => BorrowedAccessResult::Failure(*code),
            ReadResult::Success(value) => BorrowedAccessResult::Success(scalar(value)?),
        };
    }
    Ok(out)
}
/// Complete immutable typed observation, independent of later transport buffers.
pub struct LcbSnapshot {
    values: Vec<ReadResult>,
    profile: CallerLcbProfile,
}
impl LcbSnapshot {
    /// One checked scalar or exact optional/core access result. No journal continuity is inferred.
    #[allow(
        clippy::missing_panics_doc,
        reason = "Private immutable validated snapshot and exhaustive attribute order"
    )]
    pub fn field(&self, attribute: CallerLcbAttribute) -> CallerLcbField<'_> {
        let index = LCB_FIELDS
            .iter()
            .position(|&v| v == attribute)
            .expect("complete LCB fields");
        match self.values.get(index) {
            None => CallerLcbField::NotRequested,
            Some(ReadResult::Failure(code))
                if index >= 5 && self.profile.optional_unsupported == Some(*code) =>
            {
                CallerLcbField::Unsupported(*code)
            }
            Some(ReadResult::Failure(code)) => CallerLcbField::Access(*code),
            Some(ReadResult::Success(value)) => CallerLcbField::Value(
                CallerLcbValue::read(
                    attribute,
                    scalar(value).expect("typed scalar"),
                    self.profile,
                )
                .expect("validated snapshot"),
            ),
        }
    }
}
/// One actual correlated outcome. Check progress.failure: a delivered access/negative ACK
/// is a completed response, not successful configuration or journal delivery.
pub struct LcbAccepted {
    /// Actual lifecycle, masks and failure after original response retirement.
    pub progress: CallerLcbProgress,
    /// Complete typed Read fields, including exact access errors; absent for other responses.
    pub snapshot: Option<LcbSnapshot>,
    /// Every actual per-member Write outcome, without assuming atomic peer rollback.
    pub writes: Option<Vec<WriteResult>>,
    /// Actual correlated MMS Error/Reject; absent otherwise.
    pub negative: Option<NegativeResponse>,
}
/// One owned bounded polling turn. Reports are explicit output, never silently queued/discarded.
pub enum LcbEvent {
    /// Lower bytes/protocol advanced without completing a response.
    Progress,
    /// Original transport is not ready.
    WouldBlock,
    /// Route this separately, then continue the same original pending LCB request.
    InformationReport(OwnedInformationReport),
    /// Exact original response, not a promise of successful configuration.
    Accepted(LcbAccepted),
}
/// Exclusive owned original IED client. Uses the shared no-heap lifecycle and scalar rules.
/// The required continuous lease binds exact peer/association/model/LCB and intended references.
/// No parallel mutable client access, implicit retry, rollback, reconnect or journal query.
pub struct LcbSession<'g, S: ByteStream> {
    client: IedClient<S>,
    reference: LcbReference,
    configuration: LcbConfiguration,
    profile: CallerLcbProfile,
    source: CallerSettingEngineeringBinding<'g>,
    life: CallerLcbLifecycle,
}
impl<S: ByteStream> IedClient<S> {
    /// Attach explicit owned LCB state without I/O or request admission. Mandatory first action
    /// is a complete typed inspection. The continuous engineering lease must prevent relevant
    /// outside changes; a sampled version counter is not a lock or remote atomicity proof.
    /// # Errors
    /// Source/profile/whole-request limits, non-Ready or suspended-control owner. Returns client.
    #[allow(
        clippy::result_large_err,
        reason = "Return the original client on refused local attachment"
    )]
    pub fn into_lcb(
        self,
        reference: LcbReference,
        configuration: LcbConfiguration,
        profile: CallerLcbProfile,
        source: CallerSettingEngineeringBinding<'_>,
        deadline_ms: u64,
    ) -> Result<LcbSession<'_, S>, LcbAttachError<S>> {
        let life = CallerLcbLifecycle::new(deadline_ms);
        let admission = reference.borrowed().and_then(|r| {
            with_lcb_request(
                r,
                profile,
                configuration.borrowed(),
                &life,
                self.limits,
                |_| Ok(()),
            )
        });
        let reason = if let Err(e) = admission {
            Some(e)
        } else if !source.is_current() {
            Some(CallerLcbError::Source)
        } else if self.state() != MmsClientState::Ready || self.has_suspended_control() {
            Some(CallerLcbError::State)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(LcbAttachError {
                client: self,
                reason,
            });
        }
        Ok(LcbSession {
            client: self,
            reference,
            configuration,
            profile,
            source,
            life,
        })
    }
}
impl<S: ByteStream> LcbSession<'_, S> {
    /// Actual ACK/source accounting; IDs/times never establish history continuity.
    pub const fn progress(&self) -> CallerLcbProgress {
        self.life.progress()
    }
    /// Original owned MMS state; terminal failures expose no live transport.
    pub fn state(&self) -> MmsClientState {
        self.client.state()
    }
    /// Immutable original stream for runtime readiness registration; no ownership transfer.
    pub fn transport(&self) -> Option<&S> {
        self.client.client.transport()
    }
    fn stop(&mut self, reason: CallerLcbError) {
        self.life.fail(reason);
        self.client.disconnect();
        if let Some(id) = self.life.progress().pending {
            let _ = self.life.retire(id, reason);
        }
    }
    fn current(&mut self, now: u64) -> Result<(), CallerLcbError> {
        let result = if let Some(error) = self.life.progress().failure {
            Err(error)
        } else if !self.source.is_current() {
            Err(CallerLcbError::Source)
        } else if !matches!(
            self.client.state(),
            MmsClientState::Ready | MmsClientState::Busy
        ) {
            Err(CallerLcbError::Transport)
        } else {
            self.life.check(now)
        };
        if let Err(error) = result {
            self.stop(error);
        }
        result
    }
    /// Queue one canonical request with the original ID and whole-session deadline; no I/O.
    /// Queue refusal preserves lifecycle/ACK state; source/stop failures close the original transport.
    /// # Errors
    /// Shared source/deadline/phase or original owned queue error.
    #[allow(
        clippy::missing_panics_doc,
        reason = "Exclusive unchanged lifecycle after complete queue preflight"
    )]
    pub fn next(&mut self, now: u64) -> Result<u32, LcbError<S::Error>> {
        self.current(now)?;
        self.life.preflight(now)?;
        let deadline = self.life.progress().deadline_ms;
        let limits = self.client.limits;
        let client = &mut self.client.client;
        let result = with_lcb_request(
            self.reference.borrowed()?,
            self.profile,
            self.configuration.borrowed(),
            &self.life,
            limits,
            |q| {
                let access = match q {
                    BorrowedMmsRequest::Read(r) => r.variables,
                    BorrowedMmsRequest::Write(r) => r.variables,
                    _ => return Err(CallerLcbError::State),
                };
                let BorrowedVariableAccess::ListOfVariables(names) = access else {
                    return Err(CallerLcbError::State);
                };
                let variables =
                    VariableAccess::ListOfVariables(names.iter().map(|n| n.name).collect());
                Ok(match q {
                    BorrowedMmsRequest::Read(_) => client.read(
                        &ReadRequest {
                            specification_with_result: false,
                            variables,
                        },
                        limits,
                        deadline,
                    ),
                    BorrowedMmsRequest::Write(r) => client.write(
                        &WriteRequest {
                            variables,
                            values: r.values.iter().map(BorrowedData::to_owned).collect(),
                        },
                        limits,
                        deadline,
                    ),
                    _ => return Err(CallerLcbError::State),
                })
            },
        )?;
        let id = result.map_err(LcbError::Client)?;
        self.life
            .admit(id, now)
            .expect("unchanged preflighted lifecycle");
        Ok(id)
    }
    /// Explicit inspect/configure/enable/disable/finish. Does not queue or perform I/O.
    /// # Errors
    /// Source/stop, busy phase, active configuration or unverified/empty enable.
    pub fn command(&mut self, command: CallerLcbCommand, now: u64) -> Result<(), CallerLcbError> {
        self.current(now)?;
        self.life
            .command(command, self.configuration.borrowed(), now)
    }
    /// One bounded original-client turn. Owned MMS retires valid generic responses itself;
    /// subsequent typed refusal closes that association and retains original uncertainty.
    /// Reports do not acknowledge/retire the original LCB request. No automatic next step.
    /// # Errors
    /// Source/stop/typed failure or original transport/protocol error. Source/stop/typed/protocol errors
    /// drop the owned transport; definitive read-access ACKs may preserve Ready for explicit
    /// recovery. Malformed owned responses cannot be retried from retained DATA.
    pub fn poll(&mut self, context: OperationContext<'_>) -> Result<LcbEvent, LcbError<S::Error>> {
        if self.life.progress().pending.is_none() {
            return Err(CallerLcbError::State.into());
        }
        let now = context.now_ms();
        self.current(now)?;
        let mut transmitted = false;
        let event = self.client.client.poll_observed(
            context.with_deadline(self.life.progress().deadline_ms),
            now,
            &mut transmitted,
        );
        if transmitted {
            self.life.note_transmit();
        }
        let event = match event {
            Ok(event) => event,
            Err(error) => {
                let reason = match error {
                    MmsClientError::Stopped(OperationStop::Cancelled) => CallerLcbError::Cancelled,
                    MmsClientError::Stopped(OperationStop::DeadlineElapsed)
                    | MmsClientError::RequestTimeout(_) => CallerLcbError::Deadline,
                    MmsClientError::Protocol(_) | MmsClientError::ResultCount { .. } => {
                        CallerLcbError::Response
                    }
                    _ => CallerLcbError::Transport,
                };
                self.stop(reason);
                return Err(LcbError::Client(error));
            }
        };
        // A backend may invalidate the continuous lease while a receive completes.
        // Generic owned MMS has already accepted its envelope; never publish a typed
        // observation/ACK under stale source evidence, even on a partial I/O turn.
        self.current(context.now_ms())?;
        let result = self.accept(event);
        if let Err(LcbError::Profile(error)) = &result {
            self.stop(*error);
        }
        result
    }
    fn accept(&mut self, event: MmsClientEvent) -> Result<LcbEvent, LcbError<S::Error>> {
        let (id, value, snapshot, writes, negative) = match event {
            MmsClientEvent::Progress => return Ok(LcbEvent::Progress),
            MmsClientEvent::WouldBlock => return Ok(LcbEvent::WouldBlock),
            MmsClientEvent::InformationReport(r) => return Ok(LcbEvent::InformationReport(r)),
            MmsClientEvent::Read { invoke_id, results } => {
                let values = borrowed_results(&results)?;
                let ack = self.life.preflight_ack(
                    invoke_id,
                    BorrowedMmsResponseValue::Read(BorrowedAccessResults::from_slice(
                        &values[..results.len()],
                    )),
                    self.configuration.borrowed(),
                    self.profile,
                )?;
                (
                    invoke_id,
                    Some(ack),
                    Some(LcbSnapshot {
                        values: results,
                        profile: self.profile,
                    }),
                    None,
                    None,
                )
            }
            MmsClientEvent::Write { invoke_id, results } => {
                let ack = self.life.preflight_ack(
                    invoke_id,
                    BorrowedMmsResponseValue::Write(BorrowedWriteResults::from_slice(&results)),
                    self.configuration.borrowed(),
                    self.profile,
                )?;
                (invoke_id, Some(ack), None, Some(results), None)
            }
            MmsClientEvent::Negative { invoke_id, result } => {
                (invoke_id, None, None, None, Some(result))
            }
            _ => return Err(CallerLcbError::Response.into()),
        };
        if let Some(ack) = value {
            let _ = self.life.acknowledge(ack);
        } else {
            self.life.retire(id, CallerLcbError::Negative)?;
        }
        if self.life.progress().failure.is_some() && self.life.progress().mutation_possible {
            self.client.disconnect();
        }
        Ok(LcbEvent::Accepted(LcbAccepted {
            progress: self.life.progress(),
            snapshot,
            writes,
            negative,
        }))
    }
    /// Explicit local abandonment closes the original owned transport and retires local metadata.
    /// No disable, remote Cancel, rollback, retry or replay; uncertainty remains available.
    pub fn abandon(&mut self) {
        self.stop(CallerLcbError::Cancelled);
    }
    /// Recover the original client and accounting. Finish or an idle, nonmutating workflow
    /// can return its original Ready association, including a definitive read access refusal.
    /// Other unfinished/failed workflows close before releasing their source lease.
    pub fn into_recovery(mut self) -> (IedClient<S>, CallerLcbProgress) {
        let p = self.life.progress();
        let read_only_idle = !p.mutation_possible
            && p.pending.is_none()
            && self.client.state() == MmsClientState::Ready;
        if p.phase != CallerLcbPhase::Complete && !read_only_idle {
            self.abandon();
        }
        (self.client, self.life.progress())
    }
    /// Explicit blocking wait for one original outcome/report, with one unchanged deadline.
    /// A report leaves the original request pending; route it and call again to resume.
    /// # Errors
    /// The same admission/source/stop/owned errors as next/poll. No automatic retry or command.
    #[cfg(feature = "std")]
    pub fn next_blocking(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<LcbEvent, LcbError<S::Error>> {
        if let Err(stop) = context.checkpoint() {
            let reason = match stop {
                OperationStop::Cancelled => CallerLcbError::Cancelled,
                OperationStop::DeadlineElapsed => CallerLcbError::Deadline,
            };
            self.stop(reason);
            return Err(reason.into());
        }
        if self.life.progress().pending.is_none() {
            self.next(context.now_ms())?;
        }
        loop {
            match self.poll(context)? {
                LcbEvent::Progress => {}
                LcbEvent::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(1)),
                event => return Ok(event),
            }
        }
    }
}
