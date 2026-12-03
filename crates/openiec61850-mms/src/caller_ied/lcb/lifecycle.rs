//! One shared original-ID LCB lifecycle; bindings own transport and continuous source admission.
use super::{
    CallerLcbAttribute as A, CallerLcbConfig, CallerLcbError as E, CallerLcbField,
    CallerLcbObservations, CallerLcbProfile, LCB_FIELDS,
};
use crate::{
    BitString,
    data::{BorrowedData, BorrowedDataValues},
    runner::{BorrowedMmsRequest, BorrowedMmsResponseValue},
    variable_access::{
        BorrowedReadRequest, BorrowedVariableAccess, BorrowedVariableSpecification,
        BorrowedVariables, BorrowedWriteRequest, ObjectName, VariableAccessLimits, WriteResult,
    },
};
/// Acknowledged local phase. Commands never implicitly configure, disable, reconnect or retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerLcbPhase {
    /// Read all configured core/optional fields before any mutation.
    Inspect,
    /// A complete typed observation is available; explicit next command required.
    Ready,
    /// One four-member DatSet/LogRef/TrgOps/IntgPd Write.
    Configure,
    /// Explicit LogEna=true Write.
    Enable,
    /// Explicit LogEna=false Write.
    Disable,
    /// Full readback after configuration.
    VerifyConfiguration,
    /// Full readback after enable.
    VerifyEnable,
    /// Full readback after disable.
    VerifyDisable,
    /// Terminal failure with admitted/observed/acknowledged uncertainty retained.
    Failed,
    /// Explicitly finished from Ready; no request remains.
    Complete,
}
/// An explicit local command; all commands use the unchanged session deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerLcbCommand {
    /// Refresh typed observation on the same guarded association.
    Inspect,
    /// Configure only while observed disabled, then read back.
    Configure,
    /// Enable only after observed configuration matches immutable intent, then read back.
    Enable,
    /// Disable explicitly, then read back.
    Disable,
    /// Finish without a wire request.
    Finish,
}
/// Recoverable local accounting; zero wire_started means unobserved, not proof of no transmission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerLcbProgress {
    /// Current lifecycle.
    pub phase: CallerLcbPhase,
    /// Original pending ID, never silently replayed.
    pub pending: Option<u32>,
    /// Fixed deadline for inspection, commands and readback.
    pub deadline_ms: u64,
    /// Latest attempts admitted: bits 1 DatSet,2 LogRef,4 TrgOps,8 IntgPd,16 Enable,32 Disable.
    pub admitted: u8,
    /// Positive byte-driver progress observed while the corresponding Write was pending.
    /// This does not prove a complete PDU, peer receipt or execution.
    pub wire_started: u8,
    /// Exact Write outcomes received, including definitive per-member failures.
    pub acknowledged: u8,
    /// Exact positive per-member Write outcomes, separate from readback and delivery.
    pub succeeded: u8,
    /// Admitted latest attempts lacking exact Write outcomes; never cleared by failure/cancel.
    pub uncertain: u8,
    /// At least one state-changing request was admitted during this session.
    pub mutation_possible: bool,
    /// Valid complete Read observed current LogEna; no value while inspection/readback is pending.
    pub enabled: Option<bool>,
    /// Core values in the most recent complete observation match immutable intended configuration.
    pub configuration_verified: bool,
    /// Optional read metadata access refusal mask, bits OldEntr/NewEntr/OldEntrTm/NewEntrTm.
    pub metadata_access: u8,
    /// Optional exact caller-selected unsupported code mask.
    pub metadata_unsupported: u8,
    /// Exact optional error codes in metadata attribute order; zero where neither mask is set.
    pub metadata_errors: [i64; 4],
    /// First latched semantic/source/stop failure, never an inferred rollback.
    pub failure: Option<E>,
}
/// Non-transferable original response admission. Fields are private to prevent forged progress.
#[derive(Clone, Copy, Debug)]
pub struct CallerLcbAck {
    id: u32,
    serial: u64,
    phase: CallerLcbPhase,
    enabled: Option<bool>,
    matches: bool,
    succeeded: u8,
    access: u8,
    unsupported: u8,
    codes: [i64; 4],
    failure: Option<E>,
}
/// Pure acknowledged state shared by safe Rust and native bindings; allocates and performs no I/O.
pub struct CallerLcbLifecycle {
    progress: CallerLcbProgress,
    effective_deadline_ms: u64,
    serial: u64,
    last_now: Option<u64>,
}
impl CallerLcbLifecycle {
    /// Start with mandatory typed source observation and an immutable whole-session deadline.
    pub const fn new(deadline_ms: u64) -> Self {
        Self {
            effective_deadline_ms: deadline_ms,
            serial: 0,
            last_now: None,
            progress: CallerLcbProgress {
                phase: CallerLcbPhase::Inspect,
                pending: None,
                deadline_ms,
                admitted: 0,
                wire_started: 0,
                acknowledged: 0,
                succeeded: 0,
                uncertain: 0,
                mutation_possible: false,
                enabled: None,
                configuration_verified: false,
                metadata_access: 0,
                metadata_unsupported: 0,
                metadata_errors: [0; 4],
                failure: None,
            },
        }
    }
    /// Copied state. Opaque journal metadata never establishes history continuity.
    pub const fn progress(&self) -> CallerLcbProgress {
        self.progress
    }
    pub(super) const fn effective_deadline_ms(&self) -> u64 {
        self.effective_deadline_ms
    }
    pub(super) fn tighten_deadline(&mut self, deadline_ms: u64) {
        self.effective_deadline_ms = self.effective_deadline_ms.min(deadline_ms);
    }
    /// Current request is Read rather than Write.
    pub const fn reading(&self) -> bool {
        matches!(
            self.progress.phase,
            CallerLcbPhase::Inspect
                | CallerLcbPhase::VerifyConfiguration
                | CallerLcbPhase::VerifyEnable
                | CallerLcbPhase::VerifyDisable
        )
    }
    /// Latest planned mutation mask, zero for observations/idle states.
    pub const fn write_mask(&self) -> u8 {
        match self.progress.phase {
            CallerLcbPhase::Configure => 15,
            CallerLcbPhase::Enable => 16,
            CallerLcbPhase::Disable => 32,
            _ => 0,
        }
    }
    /// Validate whole-workflow deadline before any transport or new request.
    /// # Errors
    /// Deadline reached or already failed; pending identity and mutation accounting survive.
    pub fn check(&mut self, now: u64) -> Result<(), E> {
        if self.progress.phase == CallerLcbPhase::Failed {
            return Err(self.progress.failure.unwrap_or(E::State));
        }
        if self.last_now.is_some_and(|last| now < last) {
            self.fail(E::Clock);
            return Err(E::Clock);
        }
        if self.progress.phase != CallerLcbPhase::Complete && now >= self.effective_deadline_ms {
            self.fail(E::Deadline);
            return Err(E::Deadline);
        }
        self.last_now = Some(now);
        Ok(())
    }
    /// Preflight request admission before queue encoding; failure does not admit an ID.
    /// # Errors
    /// Deadline, pending, inactive or exhausted internal acknowledgement serial.
    pub fn preflight(&mut self, now: u64) -> Result<(), E> {
        self.check(now)?;
        if self.progress.pending.is_some()
            || self.serial == u64::MAX
            || matches!(
                self.progress.phase,
                CallerLcbPhase::Ready | CallerLcbPhase::Complete
            )
        {
            return Err(E::State);
        }
        Ok(())
    }
    /// Record only a successfully queued original request. No bytes sent or ACK is inferred.
    /// # Errors
    /// The same preflight conditions; bindings must preflight before transport queue mutation.
    pub fn admit(&mut self, id: u32, now: u64) -> Result<(), E> {
        self.preflight(now)?;
        self.serial += 1;
        self.progress.pending = Some(id);
        let mask = self.write_mask();
        if mask != 0 {
            self.progress.admitted |= mask;
            self.progress.acknowledged &= !mask;
            self.progress.succeeded &= !mask;
            self.progress.wire_started &= !mask;
            self.progress.mutation_possible = true;
            self.progress.uncertain = self.progress.admitted & !self.progress.acknowledged;
        }
        Ok(())
    }
    /// Record actual positive driver transmission while an original Write is pending.
    pub fn note_transmit(&mut self) {
        if self.progress.pending.is_some() {
            self.progress.wire_started |= self.write_mask();
        }
    }
    /// Start an explicit command only from complete observation, with no pending request.
    /// # Errors
    /// Busy/failed/expired source, configure while enabled, or enable before verified nonempty configuration.
    pub fn command(
        &mut self,
        command: CallerLcbCommand,
        config: CallerLcbConfig<'_>,
        now: u64,
    ) -> Result<(), E> {
        self.check(now)?;
        config.validate()?;
        if self.progress.phase != CallerLcbPhase::Ready || self.progress.pending.is_some() {
            return Err(E::State);
        }
        let phase = match command {
            CallerLcbCommand::Inspect => CallerLcbPhase::Inspect,
            CallerLcbCommand::Configure => {
                if self.progress.enabled != Some(false) {
                    return Err(E::Enabled);
                }
                CallerLcbPhase::Configure
            }
            CallerLcbCommand::Enable => {
                if self.progress.enabled != Some(false) {
                    return Err(E::Enabled);
                }
                if !self.progress.configuration_verified
                    || config.data_set.is_empty()
                    || config.log_reference.is_empty()
                {
                    return Err(E::Mismatch);
                }
                CallerLcbPhase::Enable
            }
            CallerLcbCommand::Disable => CallerLcbPhase::Disable,
            CallerLcbCommand::Finish => CallerLcbPhase::Complete,
        };
        self.progress.phase = phase;
        if phase != CallerLcbPhase::Complete {
            self.progress.enabled = None;
            self.progress.configuration_verified = false;
        }
        Ok(())
    }
    /// Validate exact service/count/values and every optional field before original ID retirement.
    /// Definite access failures produce an admission to retire; malformed packets produce none.
    /// # Errors
    /// Wrong ID/phase/count/type/value or nonpositive/nonnegative response outside this contract.
    #[allow(
        clippy::too_many_lines,
        reason = "Preflight every field before any original response retirement"
    )]
    pub fn preflight_ack(
        &self,
        id: u32,
        response: BorrowedMmsResponseValue<'_>,
        config: CallerLcbConfig<'_>,
        profile: CallerLcbProfile,
    ) -> Result<CallerLcbAck, E> {
        if self.progress.pending != Some(id)
            || matches!(
                self.progress.phase,
                CallerLcbPhase::Failed | CallerLcbPhase::Complete | CallerLcbPhase::Ready
            )
        {
            return Err(E::State);
        }
        let mut ack = CallerLcbAck {
            id,
            serial: self.serial,
            phase: self.progress.phase,
            enabled: None,
            matches: true,
            succeeded: 0,
            access: 0,
            unsupported: 0,
            codes: [0; 4],
            failure: None,
        };
        if self.reading() {
            let BorrowedMmsResponseValue::Read(values) = response else {
                return Err(E::Response);
            };
            let observed = CallerLcbObservations::new(values, profile)?;
            for (index, attribute) in LCB_FIELDS
                .into_iter()
                .enumerate()
                .take(profile.field_count())
            {
                match observed.field(attribute) {
                    CallerLcbField::Access(code) | CallerLcbField::Unsupported(code)
                        if index < 5 =>
                    {
                        ack.failure.get_or_insert(E::Access { attribute, code });
                        ack.matches = false;
                    }
                    CallerLcbField::Access(code) => {
                        ack.access |= 1 << (index - 5);
                        ack.codes[index - 5] = code;
                    }
                    CallerLcbField::Unsupported(code) => {
                        ack.unsupported |= 1 << (index - 5);
                        ack.codes[index - 5] = code;
                    }
                    CallerLcbField::Value(value) => match (attribute, value.data()) {
                        (A::Enabled, BorrowedData::Boolean(enabled)) => ack.enabled = Some(enabled),
                        (A::DataSet, BorrowedData::VisibleString(value)) => {
                            ack.matches &= value == config.data_set.as_bytes();
                        }
                        (A::LogReference, BorrowedData::VisibleString(value)) => {
                            ack.matches &= value == config.log_reference.as_bytes();
                        }
                        (A::Triggers, BorrowedData::BitString(value)) => {
                            ack.matches &= value.bytes == [config.triggers.wire_byte()];
                        }
                        (A::Period, BorrowedData::Unsigned(value)) => {
                            ack.matches &= value == u64::from(config.period);
                        }
                        _ => {}
                    },
                    CallerLcbField::NotRequested => return Err(E::Response),
                }
            }
            let verify = match self.progress.phase {
                CallerLcbPhase::VerifyConfiguration => ack.matches && ack.enabled == Some(false),
                CallerLcbPhase::VerifyEnable => ack.matches && ack.enabled == Some(true),
                CallerLcbPhase::VerifyDisable => ack.enabled == Some(false),
                _ => true,
            };
            if !verify {
                ack.failure.get_or_insert(E::Mismatch);
            }
        } else {
            let BorrowedMmsResponseValue::Write(results) = response else {
                return Err(E::Response);
            };
            let attributes = if self.progress.phase == CallerLcbPhase::Configure {
                &LCB_FIELDS[1..5]
            } else {
                &LCB_FIELDS[..1]
            };
            if results.len() != attributes.len() {
                return Err(E::Response);
            }
            for (i, (attribute, result)) in attributes.iter().zip(results.iter()).enumerate() {
                let mask = if attributes.len() == 4 {
                    1 << i
                } else {
                    self.write_mask()
                };
                match result {
                    WriteResult::Success => ack.succeeded |= mask,
                    WriteResult::Failure(code) => {
                        ack.failure.get_or_insert(E::Access {
                            attribute: *attribute,
                            code,
                        });
                    }
                }
            }
        }
        Ok(ack)
    }
    /// Commit only after original typed response retirement. A stale/replayed admission cannot advance state.
    /// # Errors
    /// Changed original phase/serial/ID, preserving all state.
    pub fn acknowledge(&mut self, ack: CallerLcbAck) -> Result<(), E> {
        if ack.id != self.progress.pending.ok_or(E::State)?
            || ack.serial != self.serial
            || ack.phase != self.progress.phase
        {
            return Err(E::State);
        }
        let mask = self.write_mask();
        self.progress.pending = None;
        if mask != 0 {
            self.progress.acknowledged |= mask;
            self.progress.succeeded = (self.progress.succeeded & !mask) | ack.succeeded;
            self.progress.uncertain = self.progress.admitted & !self.progress.acknowledged;
        }
        if mask == 0 {
            self.progress.metadata_access = ack.access;
            self.progress.metadata_unsupported = ack.unsupported;
            self.progress.metadata_errors = ack.codes;
        }
        if let Some(error) = ack.failure {
            self.fail(error);
            return Err(error);
        }
        self.progress.phase = match self.progress.phase {
            CallerLcbPhase::Configure => CallerLcbPhase::VerifyConfiguration,
            CallerLcbPhase::Enable => CallerLcbPhase::VerifyEnable,
            CallerLcbPhase::Disable => CallerLcbPhase::VerifyDisable,
            _ => {
                self.progress.enabled = ack.enabled;
                self.progress.configuration_verified = ack.matches;
                CallerLcbPhase::Ready
            }
        };
        Ok(())
    }
    /// Latch failure; no ACK, rollback, release, continuity or retirement is fabricated.
    pub fn fail(&mut self, error: E) {
        self.progress.failure.get_or_insert(error);
        self.progress.phase = CallerLcbPhase::Failed;
        self.progress.enabled = None;
        self.progress.configuration_verified = false;
    }
    /// Record exact original local cancellation/negative retirement after the binding retires that ID.
    /// # Errors
    /// Wrong original pending ID, preserving progress.
    pub fn retire(&mut self, id: u32, error: E) -> Result<(), E> {
        if self.progress.pending != Some(id) {
            return Err(E::State);
        }
        self.progress.pending = None;
        self.fail(error);
        Ok(())
    }
}
/// Synchronously lend one canonical complete request to an existing transport queue.
/// Fixed small name storage remains on the stack; no descriptor survives the closure.
/// # Errors
/// Profile/reference/value/whole-item quota error before queueing, or original queue refusal.
#[allow(
    clippy::too_many_arguments,
    reason = "Immutable profile, original lifecycle and queue callback"
)]
pub fn with_lcb_request<T>(
    reference: super::CallerLcbReference<'_>,
    profile: CallerLcbProfile,
    config: CallerLcbConfig<'_>,
    lifecycle: &CallerLcbLifecycle,
    limits: VariableAccessLimits,
    call: impl FnOnce(BorrowedMmsRequest<'_>) -> Result<T, E>,
) -> Result<T, E> {
    profile.validate()?;
    config.validate()?;
    let reading = lifecycle.reading();
    let count = if reading {
        profile.field_count()
    } else if lifecycle.progress.phase == CallerLcbPhase::Configure {
        4
    } else if lifecycle.write_mask() != 0 {
        1
    } else {
        return Err(E::State);
    };
    if count > limits.max_items {
        return Err(E::Profile);
    }
    let mut items = [[0; 64]; 9];
    let mut variables = [BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b""),
        alternate_access: None,
    }; 9];
    let attributes = if reading {
        &LCB_FIELDS[..count]
    } else if count == 4 {
        &LCB_FIELDS[1..5]
    } else {
        &LCB_FIELDS[..1]
    };
    for ((out, item), &attribute) in variables.iter_mut().zip(items.iter_mut()).zip(attributes) {
        out.name = reference.attribute_into(attribute, limits.max_identifier_length, item)?;
    }
    let access =
        BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&variables[..count]));
    if reading {
        return call(BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: false,
            variables: access,
        }));
    }
    let trigger = [config.triggers.wire_byte()];
    let values = if count == 4 {
        [
            BorrowedData::VisibleString(config.data_set.as_bytes()),
            BorrowedData::VisibleString(config.log_reference.as_bytes()),
            BorrowedData::BitString(BitString {
                unused_bits: 2,
                bytes: &trigger,
            }),
            BorrowedData::Unsigned(u64::from(config.period)),
        ]
    } else {
        [BorrowedData::Boolean(lifecycle.progress.phase == CallerLcbPhase::Enable); 4]
    };
    call(BorrowedMmsRequest::Write(BorrowedWriteRequest {
        variables: access,
        values: BorrowedDataValues::from_slice(&values[..count]),
    }))
}
