//! Caller-owned report stream clock with commit-gated change and integrity/GI admission.
//! Local declared scheduling policy; full server RCB ownership/history remains separate.
use super::{
    CallerMmsEventTrigger, CallerMmsModel, CallerMmsSnapshotPublication,
    CallerMmsSnapshotReportError, CallerMmsSnapshotReportPlan,
};
use crate::caller_ied::{
    rcb::TriggerOptions,
    report::{CallerIedReportHeader, CallerReportOutboxBatch, ReportClass},
};
mod buffer;
mod changes;
mod named_history;
mod provenance;
mod runtime;
pub use named_history::*;
pub use provenance::{CallerMmsReportProvenance, CallerMmsReportProvenanceError};
pub(in crate::server) use runtime::RebindingCandidate;
mod work;
pub use buffer::{
    CallerMmsBufferedPublication, CallerMmsBufferedReportPlan, CallerMmsReportChangeBuffer,
    CallerMmsReportChangeError, CallerMmsReportChangeSlot,
};
pub use changes::{CallerMmsPreparedReportChange, CallerMmsReportChangeStaging};
pub use runtime::{
    CallerMmsHistoryGroupError, CallerMmsPreparedBufferedHistory, CallerMmsPreparedBufferedReport,
    CallerMmsPreparedReportControl, CallerMmsReportAssociation, CallerMmsReportCommand,
    CallerMmsReportEventStaging, CallerMmsReportEventTarget, CallerMmsReportRuntime,
    CallerMmsReportRuntimeAttachError, CallerMmsReportRuntimeError, CallerMmsReportRuntimeWork,
    commit_caller_buffered_history_group,
};
pub use work::CallerMmsReportWork;

/// Explicit sampling/counter profile for one application-bound report stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsReportSampleConfig {
    /// Eight-bit URCB or sixteen-bit BRCB sequence width; no history semantics are inferred.
    pub class: ReportClass,
    /// Shared validated trigger bits for change admission and integrity/GI sampling.
    pub triggers: TriggerOptions,
    /// Optional positive monotonic interval, in the caller's time units.
    pub integrity_period: Option<u64>,
}
/// Clock/configuration, logical snapshot or atomic outbox refusal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsReportSampleError {
    /// Zero interval or a starting sequence outside the configured width.
    Configuration,
    /// A monotonic timestamp precedes an already observed timestamp.
    ClockRegression,
    /// The next integrity deadline cannot be represented.
    TimeOverflow,
    /// Explicit GI requested while sampling is disabled.
    Disabled,
    /// Explicit GI requested without the shared GI enable bit.
    GeneralInterrogationDisabled,
    /// Segments do not describe exactly one complete snapshot for this prepared turn.
    Plan(&'static str),
    /// Shared model/projection/producer/atomic outbox refusal.
    Snapshot(CallerMmsSnapshotReportError),
    /// Candidate event projection/model/journal/outbox refusal.
    Changes(super::CallerMmsCandidateReportError),
    /// Caller-owned change buffer refusal.
    Buffer(CallerMmsReportChangeError),
}
impl core::fmt::Display for CallerMmsReportSampleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Configuration => f.write_str("invalid report sampling configuration"),
            Self::ClockRegression => f.write_str("report sampling clock regressed"),
            Self::TimeOverflow => f.write_str("report integrity deadline overflow"),
            Self::Disabled => f.write_str("report sampling is disabled"),
            Self::GeneralInterrogationDisabled => f.write_str("report GI trigger is disabled"),
            Self::Plan(reason) => write!(f, "report snapshot plan: {reason}"),
            Self::Snapshot(e) => e.fmt(f),
            Self::Changes(e) => e.fmt(f),
            Self::Buffer(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsReportSampleError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Snapshot(e) => Some(e),
            Self::Changes(e) => Some(e),
            Self::Buffer(e) => Some(e),
            _ => None,
        }
    }
}
/// No-allocation polling clock/counter for changes and periodic/GI snapshots.
/// The application binds one object to its original RCB/destination/configuration.
/// This does not reserve an RCB, authorize a destination, retain BRCB history or send I/O.
/// Disable clears GI; integrity continues only while local BR buffering is active.
/// External model/queues/history remain untouched.
/// Enable/disable do not reset the explicitly seeded sequence; create a new clock for a
/// new stream epoch. Successful whole logical snapshots advance once, including segmentation.
#[derive(Clone, Debug)]
pub struct CallerMmsReportSampleClock {
    config: CallerMmsReportSampleConfig,
    options_override: Option<crate::caller_ied::rcb::ReportOptions>,
    enabled: bool,
    buffering: bool,
    sequence: u16,
    last_now: Option<u64>,
    integrity_at: Option<u64>,
    gi_at: Option<u64>,
    next_work: usize,
}
impl CallerMmsReportSampleClock {
    fn advance_sequence(&mut self) {
        self.sequence = match self.config.class {
            ReportClass::Unbuffered => self.sequence.wrapping_add(1) & 0xff,
            ReportClass::Buffered => self.sequence.wrapping_add(1),
        };
    }
    /// Exclusively prepare a change-event publication using the same counter as integrity/GI.
    /// None means disabled or no enabled change/update triggers. This observes a valid clock
    /// without consuming GI/periodic causes. Dropping does not advance the logical sequence.
    /// # Errors
    /// Regressing clock; errors preserve all state.
    pub fn prepare_changes(
        &mut self,
        now: u64,
    ) -> Result<Option<CallerMmsPreparedReportChange<'_>>, CallerMmsReportSampleError> {
        self.validate_time(now)?;
        self.last_now = Some(now);
        Ok(
            (self.is_sampling() && self.config.triggers.wire_byte() & 0x70 != 0)
                .then_some(CallerMmsPreparedReportChange { clock: self, now }),
        )
    }
    /// Create disabled, with no clock observation or inferred initial counter.
    /// # Errors
    /// Zero integrity period or an unbuffered initial sequence above 255.
    pub const fn new(
        config: CallerMmsReportSampleConfig,
        sequence: u16,
    ) -> Result<Self, CallerMmsReportSampleError> {
        if matches!(config.integrity_period, Some(0))
            || (matches!(config.class, ReportClass::Unbuffered) && sequence > 255)
        {
            return Err(CallerMmsReportSampleError::Configuration);
        }
        Ok(Self {
            config,
            options_override: None,
            enabled: false,
            buffering: false,
            sequence,
            last_now: None,
            integrity_at: None,
            gi_at: None,
            next_work: 0,
        })
    }
    /// Immutable configured class/triggers/interval.
    pub const fn config(&self) -> CallerMmsReportSampleConfig {
        self.config
    }
    /// Persisted configured OptFlds, or None when the application template supplies them.
    pub const fn report_options(&self) -> Option<crate::caller_ied::rcb::ReportOptions> {
        self.options_override
    }
    fn validate_options(
        &self,
        header: CallerIedReportHeader<'_>,
    ) -> Result<(), CallerMmsReportSampleError> {
        if self
            .options_override
            .is_some_and(|options| options.wire_bytes() != header.options)
        {
            Err(CallerMmsReportSampleError::Plan(
                "original configured OptFlds",
            ))
        } else {
            Ok(())
        }
    }
    /// Remote reporting flag (RptEna); independent of local persistent BR buffering.
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }
    /// Local persistent BRCB capture, independent of remote RptEna and ownership.
    pub const fn is_buffering(&self) -> bool {
        self.buffering
    }
    const fn is_sampling(&self) -> bool {
        self.enabled || self.buffering
    }
    /// Sequence used for the next successful logical snapshot.
    pub const fn sequence(&self) -> u16 {
        self.sequence
    }
    /// Earliest periodic deadline or explicit GI request time, including local BR buffering.
    pub fn wake_at(&self) -> Option<u64> {
        match (self.integrity_at, self.gi_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
    fn validate_time(&self, now: u64) -> Result<(), CallerMmsReportSampleError> {
        if self.last_now.is_some_and(|previous| now < previous) {
            Err(CallerMmsReportSampleError::ClockRegression)
        } else {
            Ok(())
        }
    }
    fn integrity_deadline(&self, now: u64) -> Result<Option<u64>, CallerMmsReportSampleError> {
        self.config
            .integrity_period
            .filter(|_| self.config.triggers.wire_byte() & 8 != 0)
            .map(|period| {
                now.checked_add(period)
                    .ok_or(CallerMmsReportSampleError::TimeOverflow)
            })
            .transpose()
    }
    /// Start the periodic interval. Repeated enable observes time without postponing a deadline.
    /// # Errors
    /// Regressing clock or an unrepresentable initial deadline; errors preserve all state.
    pub fn enable(&mut self, now: u64) -> Result<(), CallerMmsReportSampleError> {
        self.validate_time(now)?;
        if !self.is_sampling() {
            self.integrity_at = self.integrity_deadline(now)?;
        }
        self.enabled = true;
        self.last_now = Some(now);
        Ok(())
    }
    /// Clear remote reporting and GI. Local BR buffering retains integrity/fairness;
    /// otherwise stop periodic sampling. External packets/history are untouched.
    /// # Errors
    /// Regressing clock; errors preserve all state.
    pub fn disable(&mut self, now: u64) -> Result<(), CallerMmsReportSampleError> {
        self.validate_time(now)?;
        self.enabled = false;
        if !self.buffering {
            self.integrity_at = None;
            self.next_work = 0;
        }
        self.gi_at = None;
        self.last_now = Some(now);
        Ok(())
    }
    /// Coalesce explicit GI requests until one whole snapshot is admitted successfully.
    /// Does not shift a periodic deadline or reset the sequence.
    /// # Errors
    /// Regressing clock, disabled sampling or disabled GI; errors preserve all state.
    pub fn request_general_interrogation(
        &mut self,
        now: u64,
    ) -> Result<(), CallerMmsReportSampleError> {
        self.validate_time(now)?;
        if !self.enabled {
            return Err(CallerMmsReportSampleError::Disabled);
        }
        if self.config.triggers.wire_byte() & 4 == 0 {
            return Err(CallerMmsReportSampleError::GeneralInterrogationDisabled);
        }
        if self.gi_at.is_none() {
            self.gi_at = Some(now);
        }
        self.last_now = Some(now);
        Ok(())
    }
    /// Prepare at most one due cause, prioritizing due integrity before pending GI.
    /// A valid observation is retained even if the prepared turn is dropped or publication
    /// later refuses. Dropping preserves causes/deadlines/counters, permitting explicit retry.
    /// Integrity reschedules from the successful prepared observation, without catch-up loops.
    /// # Errors
    /// Regressing clock or an unrepresentable subsequent deadline; errors preserve all state.
    pub fn prepare(
        &mut self,
        now: u64,
    ) -> Result<Option<CallerMmsPreparedReportSample<'_>>, CallerMmsReportSampleError> {
        self.validate_time(now)?;
        let due = if self.is_sampling() && self.integrity_at.is_some_and(|at| now >= at) {
            Some((
                CallerMmsEventTrigger::Integrity,
                self.integrity_deadline(now)?,
            ))
        } else if self.enabled && self.gi_at.is_some() {
            Some((CallerMmsEventTrigger::GeneralInterrogation, None))
        } else {
            None
        };
        self.last_now = Some(now);
        Ok(
            due.map(|(cause, next_integrity)| CallerMmsPreparedReportSample {
                clock: self,
                cause,
                next_integrity,
                now,
            }),
        )
    }
}
/// Exclusive sampling turn. Only successful complete snapshot admission consumes its cause.
#[must_use = "publish a whole snapshot, or drop to retain the due cause and sequence"]
#[derive(Debug)]
pub struct CallerMmsPreparedReportSample<'a> {
    clock: &'a mut CallerMmsReportSampleClock,
    cause: CallerMmsEventTrigger,
    next_integrity: Option<u64>,
    now: u64,
}
impl CallerMmsPreparedReportSample<'_> {
    /// Project a complete original-model GI/integrity dataset into retained history, then consume
    /// this exact cause/counter. All members are sampled under one immutable model borrow;
    /// original projection, generated report and history engines perform admission.
    /// Plan queue timing is unused. No allocator, member array, outbox or I/O is involved.
    /// # Errors
    /// Incomplete/out-of-order dataset or shared projection/history refusal. Original pending
    /// GI/deadline/counter/history survive failure; scratch and valid time observations may change.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep original model/history, projection limits and caller scratch explicit"
    )]
    pub fn capture_model_history(
        self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        history: &mut super::CallerBrcbReportRuntime<'_, '_>,
        plan: CallerMmsSnapshotReportPlan<'_>,
        time: &[u8; 6],
        projection: super::CallerMmsReadLimits,
        values: &mut [super::CallerMmsWriteBuffer<'_>],
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], CallerMmsReportSampleError> {
        self.capture_model_history_provenanced(
            model, history, plan, *time, projection, values, inclusion, None,
        )
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep original sampling/model/history and caller scratch with sealed provenance explicit"
    )]
    pub(in crate::server) fn capture_model_history_provenanced(
        self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        history: &mut super::CallerBrcbReportRuntime<'_, '_>,
        mut plan: CallerMmsSnapshotReportPlan<'_>,
        time: [u8; 6],
        projection: super::CallerMmsReadLimits,
        values: &mut [super::CallerMmsWriteBuffer<'_>],
        inclusion: &mut [u8],
        provenance: Option<CallerMmsReportProvenance>,
    ) -> Result<[u8; 8], CallerMmsReportSampleError> {
        if plan.members.len() != plan.header.member_count
            || plan.members.iter().enumerate().any(|(i, m)| m.index != i)
        {
            return Err(CallerMmsReportSampleError::Plan(
                "complete history snapshot",
            ));
        }
        plan.header = self.header(plan.header);
        plan.reason = self.reason();
        let entry = model
            .capture_snapshot_history_provenanced(
                history, plan, time, projection, values, inclusion, provenance,
            )
            .map_err(CallerMmsReportSampleError::Snapshot)?;
        match self.cause {
            CallerMmsEventTrigger::Integrity => self.clock.integrity_at = self.next_integrity,
            _ => self.clock.gi_at = None,
        }
        self.clock.advance_sequence();
        Ok(entry)
    }
    /// Retain a complete explicitly supplied original-model GI/integrity snapshot before
    /// consuming its cause/counter. Callers must obtain all values under one model borrow.
    /// Failed history admission preserves the original pending cause and sampling deadline.
    /// # Errors
    /// Incomplete/out-of-order snapshot, wrong reasons or original bounded-history admission.
    pub fn capture_history(
        self,
        history: &mut super::CallerBrcbReportRuntime<'_, '_>,
        template: CallerIedReportHeader<'_>,
        time: &[u8; 6],
        members: &[crate::caller_ied::report::CallerReportMember<'_>],
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], super::CallerBrcbHistoryError> {
        let header = self.header(template);
        if members.len() != header.member_count
            || members
                .iter()
                .enumerate()
                .any(|(i, m)| m.index != i || m.reason != Some(self.reason()))
        {
            return Err(super::CallerBrcbHistoryError::Members);
        }
        let entry = history.append(header, time, members, inclusion)?;
        match self.cause {
            CallerMmsEventTrigger::Integrity => self.clock.integrity_at = self.next_integrity,
            _ => self.clock.gi_at = None,
        }
        self.clock.advance_sequence();
        Ok(entry)
    }
    /// Exactly Integrity or GeneralInterrogation.
    pub const fn cause(&self) -> CallerMmsEventTrigger {
        self.cause
    }
    /// Shared wire reason, eight for integrity or four for GI.
    pub const fn reason(&self) -> u8 {
        match self.cause {
            CallerMmsEventTrigger::Integrity => 8,
            _ => 4,
        }
    }
    /// Original monotonic observation; use this as the publication context's now.
    pub const fn now(&self) -> u64 {
        self.now
    }
    /// Apply the bound class/current logical sequence to an explicit metadata template.
    /// Applies configured OptFlds when present; other identity/time/data-set/segment metadata
    /// remains explicit and no destination ownership is inferred.
    pub fn header<'a>(&self, mut template: CallerIedReportHeader<'a>) -> CallerIedReportHeader<'a> {
        template.class = self.clock.config.class;
        template.sequence = Some(self.clock.sequence);
        if let Some(options) = self.clock.options_override {
            template.options = options.wire_bytes();
        }
        template
    }
    /// Freeze a complete (possibly segmented) current-model snapshot, admit all packets,
    /// then advance the logical sequence/selected cause exactly once. Errors preserve
    /// the due cause, deadline and sequence plus retained model/queue bytes and serials.
    /// Scratch/spare bytes and valid clock observations may change. No I/O/remote ACK implied.
    /// All segments must share identity/options/time/dataset/counters and cover each data-set
    /// position exactly once in ascending order; reasons must match this prepared cause.
    /// # Errors
    /// Wrong observation/complete-snapshot plans or any shared projection/producer/queue refusal.
    /// # Panics
    /// Only if the validated nonempty-plan batch unexpectedly has no receipt.
    pub fn publish_snapshot_reports(
        self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        publication: CallerMmsSnapshotPublication<'_, '_, '_, '_, '_, '_>,
    ) -> Result<CallerReportOutboxBatch, CallerMmsReportSampleError> {
        for plan in publication.plans {
            self.clock.validate_options(plan.header)?;
        }
        if publication.now != self.now {
            return Err(CallerMmsReportSampleError::Plan("original sampling time"));
        }
        validate_plans(
            publication.plans,
            self.clock.config.class,
            self.clock.sequence,
            self.reason(),
        )?;
        let receipt = model
            .publish_snapshot_reports(publication)
            .map_err(CallerMmsReportSampleError::Snapshot)?
            .expect("nonempty complete snapshot plans");
        match self.cause {
            CallerMmsEventTrigger::Integrity => self.clock.integrity_at = self.next_integrity,
            _ => self.clock.gi_at = None,
        }
        self.clock.advance_sequence();
        Ok(receipt)
    }
}
fn validate_plans(
    plans: &[CallerMmsSnapshotReportPlan<'_>],
    class: ReportClass,
    sequence: u16,
    reason: u8,
) -> Result<(), CallerMmsReportSampleError> {
    let first = plans
        .first()
        .ok_or(CallerMmsReportSampleError::Plan("missing snapshot"))?;
    let base = first.header;
    let mut member_index = 0;
    for (index, plan) in plans.iter().enumerate() {
        let h = plan.header;
        if h.class != class || h.sequence != Some(sequence) || plan.reason != reason {
            return Err(CallerMmsReportSampleError::Plan(
                "original class/sequence/cause",
            ));
        }
        validate_segment_header(base, h, index, plans.len())?;
        if plan.not_before != first.not_before || plan.deadline != first.deadline {
            return Err(CallerMmsReportSampleError::Plan(
                "inconsistent logical snapshot metadata",
            ));
        }
        if plans.len() > 1 && plan.members.is_empty() {
            return Err(CallerMmsReportSampleError::Plan("empty segment"));
        }
        for member in plan.members {
            if member.index != member_index {
                return Err(CallerMmsReportSampleError::Plan(
                    "incomplete/overlapping snapshot members",
                ));
            }
            member_index = member_index
                .checked_add(1)
                .ok_or(CallerMmsReportSampleError::Plan("member count overflow"))?;
        }
    }
    if member_index != base.member_count {
        return Err(CallerMmsReportSampleError::Plan("incomplete snapshot"));
    }
    Ok(())
}
fn validate_segment_header(
    base: CallerIedReportHeader<'_>,
    h: CallerIedReportHeader<'_>,
    index: usize,
    count: usize,
) -> Result<(), CallerMmsReportSampleError> {
    if h.report_id != base.report_id
        || h.options != base.options
        || h.timestamp != base.timestamp
        || h.data_set != base.data_set
        || h.buffer_overflow != base.buffer_overflow
        || h.entry_id != base.entry_id
        || h.configuration_revision != base.configuration_revision
        || h.member_count != base.member_count
        || h.class != base.class
        || h.sequence != base.sequence
    {
        return Err(CallerMmsReportSampleError::Plan(
            "inconsistent logical report metadata",
        ));
    }
    if base.options[1] & 0x40 != 0 {
        let expected = u16::try_from(index)
            .map_err(|_| CallerMmsReportSampleError::Plan("segment number overflow"))?;
        if h.subsequence != Some(expected) || h.more_segments != (index + 1 < count) {
            return Err(CallerMmsReportSampleError::Plan(
                "original segment order/tail",
            ));
        }
    } else if count != 1 || h.subsequence.is_some() || h.more_segments {
        return Err(CallerMmsReportSampleError::Plan("segmentation disabled"));
    }
    Ok(())
}
