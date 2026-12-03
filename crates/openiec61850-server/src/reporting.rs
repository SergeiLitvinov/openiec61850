//! Buffered and unbuffered report scheduling core.
//!
//! Standard baseline: IEC 61850-7-2:2010+A1:2020 CSV, Edition 2.1, and IEC
//! 61850-8-1:2011+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

use alloc::collections::{BTreeSet, VecDeque};
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Shared;
use alloc::string::String;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc as Shared;
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use openiec61850_mms::data::{Data, DataError, DataLimits, decode_data_with_limits, encode_data};

mod persistence;
pub use persistence::CheckpointError;
mod prepared;
pub(crate) use prepared::PreparedPoll;

/// Report-control-block buffering mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportClass {
    /// Events are discarded while reporting is disabled.
    Unbuffered,
    /// Events remain queued while reporting is disabled, subject to configured limits.
    Buffered,
}

/// Reason that a data-set member was included in a report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InclusionReason {
    /// Data-change trigger.
    DataChange,
    /// Quality-change trigger.
    QualityChange,
    /// Data-update trigger.
    DataUpdate,
    /// Data and quality changed in the same member update.
    DataAndQualityChange,
    /// Data changed and the declaration requests update notification.
    DataChangeAndUpdate,
    /// Quality changed and the declaration requests update notification.
    QualityChangeAndUpdate,
    /// Data/quality change and update triggers apply to the same member.
    DataQualityChangeAndUpdate,
    /// Periodic integrity snapshot.
    Integrity,
    /// General-interrogation snapshot.
    GeneralInterrogation,
}

impl InclusionReason {
    /// Wire reason-for-inclusion bits; combined change reasons preserve every trigger.
    pub const fn wire_bits(self) -> u8 {
        match self {
            Self::DataChange => 0x40,
            Self::QualityChange => 0x20,
            Self::DataUpdate => 0x10,
            Self::DataAndQualityChange => 0x60,
            Self::DataChangeAndUpdate => 0x50,
            Self::QualityChangeAndUpdate => 0x30,
            Self::DataQualityChangeAndUpdate => 0x70,
            Self::Integrity => 0x08,
            Self::GeneralInterrogation => 0x04,
        }
    }
    pub(crate) const fn from_change_bits(bits: u8) -> Option<Self> {
        match bits {
            0x40 => Some(Self::DataChange),
            0x20 => Some(Self::QualityChange),
            0x10 => Some(Self::DataUpdate),
            0x60 => Some(Self::DataAndQualityChange),
            0x50 => Some(Self::DataChangeAndUpdate),
            0x30 => Some(Self::QualityChangeAndUpdate),
            0x70 => Some(Self::DataQualityChangeAndUpdate),
            _ => None,
        }
    }
}

/// Enabled report triggers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TriggerOptions(u8);

impl TriggerOptions {
    const DATA_CHANGE: u8 = 1 << 0;
    const QUALITY_CHANGE: u8 = 1 << 1;
    const DATA_UPDATE: u8 = 1 << 2;
    const INTEGRITY: u8 = 1 << 3;
    const GENERAL_INTERROGATION: u8 = 1 << 4;

    /// Creates an empty trigger set.
    #[must_use]
    pub const fn none() -> Self {
        Self(0)
    }

    /// Creates a set containing every supported trigger.
    #[must_use]
    pub const fn all() -> Self {
        Self(
            Self::DATA_CHANGE
                | Self::QUALITY_CHANGE
                | Self::DATA_UPDATE
                | Self::INTEGRITY
                | Self::GENERAL_INTERROGATION,
        )
    }

    /// Creates a trigger set from inclusion reasons.
    pub fn from_reasons(reasons: impl IntoIterator<Item = InclusionReason>) -> Self {
        let mut options = Self::none();
        for reason in reasons {
            options.0 |= Self::mask(reason);
        }
        options
    }

    /// Returns whether a trigger is enabled.
    #[must_use]
    pub const fn includes(self, reason: InclusionReason) -> bool {
        self.0 & Self::mask(reason) == Self::mask(reason)
    }

    /// Returns the five trigger bits in data-change through general-interrogation order.
    #[must_use]
    pub const fn encoded_bits(self) -> u8 {
        self.0 << 3
    }

    /// Decodes the five trigger bits from a one-octet MMS BIT STRING payload.
    #[must_use]
    pub const fn from_encoded_bits(value: u8) -> Option<Self> {
        if value.trailing_zeros() >= 3 {
            Some(Self(value >> 3))
        } else {
            None
        }
    }

    const fn mask(reason: InclusionReason) -> u8 {
        match reason {
            InclusionReason::DataChange => Self::DATA_CHANGE,
            InclusionReason::QualityChange => Self::QUALITY_CHANGE,
            InclusionReason::DataUpdate => Self::DATA_UPDATE,
            InclusionReason::DataAndQualityChange => Self::DATA_CHANGE | Self::QUALITY_CHANGE,
            InclusionReason::DataChangeAndUpdate => Self::DATA_CHANGE | Self::DATA_UPDATE,
            InclusionReason::QualityChangeAndUpdate => Self::QUALITY_CHANGE | Self::DATA_UPDATE,
            InclusionReason::DataQualityChangeAndUpdate => {
                Self::DATA_CHANGE | Self::QUALITY_CHANGE | Self::DATA_UPDATE
            }
            InclusionReason::Integrity => Self::INTEGRITY,
            InclusionReason::GeneralInterrogation => Self::GENERAL_INTERROGATION,
        }
    }
}

/// Static report-control-block configuration.
#[derive(Clone, Eq, PartialEq)]
pub struct ReportConfig {
    /// Report identifier.
    pub report_id: String,
    /// Data-set object reference.
    pub data_set: String,
    /// Buffered or unbuffered behavior.
    pub class: ReportClass,
    /// Configuration revision exposed with emitted reports.
    pub configuration_revision: u32,
    /// Coalescing delay in caller-defined monotonic time units.
    pub buffer_time: u64,
    /// Optional periodic integrity interval in the same time units.
    pub integrity_period: Option<u64>,
    /// Enabled triggers.
    pub triggers: TriggerOptions,
}

impl fmt::Debug for ReportConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReportConfig")
            .field("class", &self.class)
            .field("configuration_revision", &self.configuration_revision)
            .field("buffer_time", &self.buffer_time)
            .field("integrity_period", &self.integrity_period)
            .field("triggers", &self.triggers)
            .finish_non_exhaustive()
    }
}

/// Resource limits for one report-control-block engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportLimits {
    /// Maximum data-set member count.
    pub max_members: usize,
    /// Maximum report/data-set/member reference length.
    pub max_reference_length: usize,
    /// Maximum encoded MMS Data bytes stored for one member.
    pub max_value_size: usize,
    /// Maximum queued inclusion events.
    pub max_pending_events: usize,
    /// Maximum total queued encoded value bytes.
    pub max_pending_bytes: usize,
    /// Maximum member values emitted in one report segment.
    pub max_report_entries: usize,
    /// Maximum encoded durable checkpoint size.
    pub max_checkpoint_size: usize,
}

impl Default for ReportLimits {
    fn default() -> Self {
        Self {
            max_members: 4096,
            max_reference_length: 1024,
            max_value_size: 1024 * 1024,
            max_pending_events: 16_384,
            max_pending_bytes: 16 * 1024 * 1024,
            max_report_entries: 1024,
            max_checkpoint_size: 64 * 1024 * 1024,
        }
    }
}

/// One member value included in an emitted report.
#[derive(Clone, Eq, PartialEq)]
pub struct ReportEntry {
    /// Zero-based position in the configured data set.
    pub member_index: usize,
    /// Data-set member reference.
    pub member_reference: String,
    /// Validated, complete MMS Data encoding.
    pub encoded_value: Vec<u8>,
    /// Inclusion reason.
    pub reason: InclusionReason,
    /// Caller-defined monotonic event timestamp.
    pub recorded_at: u64,
}

impl fmt::Debug for ReportEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReportEntry")
            .field("member_index", &self.member_index)
            .field("reason", &self.reason)
            .field("encoded_len", &self.encoded_value.len())
            .finish_non_exhaustive()
    }
}

/// One ready report segment.
#[derive(Clone, Eq, PartialEq)]
pub struct Report {
    /// Configured report identifier.
    pub report_id: String,
    /// Configured data-set reference.
    pub data_set: String,
    /// Configuration revision.
    pub configuration_revision: u32,
    /// Wrapping report sequence number.
    pub sequence_number: u16,
    /// Monotonic entry identifier for buffered reports.
    pub entry_id: Option<u64>,
    /// Segment index when this logical report spans multiple reports.
    pub subsequence_number: Option<u16>,
    /// Whether buffered entries were evicted since the previous emitted report.
    pub buffer_overflow: bool,
    /// Whether another segment is immediately available.
    pub more_segments: bool,
    /// Included member values.
    pub entries: Vec<ReportEntry>,
}

impl fmt::Debug for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Report")
            .field("configuration_revision", &self.configuration_revision)
            .field("sequence_number", &self.sequence_number)
            .field("subsequence_number", &self.subsequence_number)
            .field("buffer_overflow", &self.buffer_overflow)
            .field("more_segments", &self.more_segments)
            .field("included_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Reporting configuration, data, or state failure.
#[derive(Clone, Eq, PartialEq)]
pub enum ReportError {
    /// A non-empty required reference is missing or exceeds its limit.
    InvalidReference,
    /// Data-set members are duplicated.
    DuplicateMember(String),
    /// A limit is zero or inconsistent with another limit.
    InvalidLimits,
    /// Data-set member position is outside the configured set.
    UnknownMember(usize),
    /// Trigger is disabled by the report-control configuration.
    TriggerDisabled(InclusionReason),
    /// Reporting must be enabled for this operation.
    NotEnabled,
    /// A segmented report must be drained before reconfiguration.
    SegmentActive,
    /// Pending events or bytes exceed unbuffered capacity.
    QueueLimit,
    /// Monotonic scheduling arithmetic overflowed.
    TimeOverflow,
    /// MMS Data validation failed.
    Data(DataError),
}

impl fmt::Debug for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReference => f.write_str("InvalidReference"),
            Self::DuplicateMember(_) => f.write_str("DuplicateMember(..)"),
            Self::InvalidLimits => f.write_str("InvalidLimits"),
            Self::UnknownMember(index) => f.debug_tuple("UnknownMember").field(index).finish(),
            Self::TriggerDisabled(reason) => {
                f.debug_tuple("TriggerDisabled").field(reason).finish()
            }
            Self::NotEnabled => f.write_str("NotEnabled"),
            Self::SegmentActive => f.write_str("SegmentActive"),
            Self::QueueLimit => f.write_str("QueueLimit"),
            Self::TimeOverflow => f.write_str("TimeOverflow"),
            Self::Data(error) => f.debug_tuple("Data").field(error).finish(),
        }
    }
}

impl fmt::Display for ReportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReference => formatter.write_str("invalid report object reference"),
            Self::DuplicateMember(_) => formatter.write_str("duplicate report member"),
            Self::InvalidLimits => formatter.write_str("invalid report resource limits"),
            Self::UnknownMember(index) => write!(formatter, "unknown report member {index}"),
            Self::TriggerDisabled(reason) => {
                write!(formatter, "report trigger {reason:?} disabled")
            }
            Self::NotEnabled => formatter.write_str("reporting is not enabled"),
            Self::SegmentActive => formatter.write_str("segmented report emission is active"),
            Self::QueueLimit => formatter.write_str("report pending queue limit exceeded"),
            Self::TimeOverflow => formatter.write_str("report schedule time overflow"),
            Self::Data(error) => error.fmt(formatter),
        }
    }
}

impl Error for ReportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Data(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DataError> for ReportError {
    fn from(error: DataError) -> Self {
        Self::Data(error)
    }
}

#[derive(Clone, Debug)]
struct PendingEvent {
    ordinal: u64,
    member_index: usize,
    encoded_value: Shared<[u8]>,
    reason: InclusionReason,
    recorded_at: u64,
}

#[derive(Clone, Copy, Debug)]
struct ActiveReport {
    remaining: usize,
    sequence_number: u16,
    entry_id: Option<u64>,
    subsequence_number: u16,
    segmented: bool,
    overflow: bool,
}

/// Stateful reporting core for one report control block.
#[derive(Clone)]
pub struct ReportEngine {
    config: ReportConfig,
    limits: ReportLimits,
    members: Vec<String>,
    current_values: Vec<Option<Vec<u8>>>,
    enabled: bool,
    pending: VecDeque<PendingEvent>,
    pending_bytes: usize,
    next_emit: Option<u64>,
    next_integrity: Option<u64>,
    active_report: Option<ActiveReport>,
    sequence_number: u16,
    next_entry_id: u64,
    overflow: bool,
    next_event_ordinal: u64,
    prepared: Option<prepared::Admission>,
}

impl fmt::Debug for ReportEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReportEngine")
            .field("config", &self.config)
            .field("enabled", &self.enabled)
            .field("member_count", &self.members.len())
            .field("pending_count", &self.pending.len())
            .field("pending_bytes", &self.pending_bytes)
            .field("sequence_number", &self.sequence_number)
            .field("overflow", &self.overflow)
            .finish_non_exhaustive()
    }
}

impl ReportEngine {
    #[cfg(all(test, feature = "std"))]
    pub(crate) fn profile_pending(&self) -> usize {
        self.pending.len()
    }
    /// Validates configuration and creates a disabled reporting engine.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] for invalid limits, references, or duplicate members.
    pub fn new(
        config: ReportConfig,
        members: Vec<String>,
        limits: ReportLimits,
    ) -> Result<Self, ReportError> {
        Self::new_members(config, members, limits, false)
    }

    // Hosted selected views use inclusion indexes as identity. Labels may repeat when
    // different AlternateAccess selections refer to the same source declaration.
    pub(crate) fn new_indexed(
        config: ReportConfig,
        members: Vec<String>,
        limits: ReportLimits,
    ) -> Result<Self, ReportError> {
        Self::new_members(config, members, limits, true)
    }

    fn new_members(
        config: ReportConfig,
        members: Vec<String>,
        limits: ReportLimits,
        indexed: bool,
    ) -> Result<Self, ReportError> {
        if limits.max_members == 0
            || limits.max_reference_length == 0
            || limits.max_value_size == 0
            || limits.max_pending_events == 0
            || limits.max_pending_bytes == 0
            || limits.max_report_entries == 0
            || limits.max_checkpoint_size == 0
            || members.len() > limits.max_members
        {
            return Err(ReportError::InvalidLimits);
        }
        for reference in [&config.report_id, &config.data_set] {
            if reference.is_empty() || reference.len() > limits.max_reference_length {
                return Err(ReportError::InvalidReference);
            }
        }
        let mut unique = BTreeSet::new();
        for member in &members {
            if member.is_empty() || member.len() > limits.max_reference_length {
                return Err(ReportError::InvalidReference);
            }
            if !indexed && !unique.insert(member.clone()) {
                return Err(ReportError::DuplicateMember(member.clone()));
            }
        }
        if config.integrity_period == Some(0) {
            return Err(ReportError::InvalidLimits);
        }
        let member_count = members.len();
        Ok(Self {
            config,
            limits,
            members,
            current_values: vec![None; member_count],
            enabled: false,
            pending: VecDeque::new(),
            pending_bytes: 0,
            next_emit: None,
            next_integrity: None,
            active_report: None,
            sequence_number: 0,
            next_entry_id: 1,
            overflow: false,
            next_event_ordinal: 1,
            prepared: None,
        })
    }

    /// Refresh a current value without creating an event. Used to seed GI/integrity snapshots
    /// even when data-change triggering is disabled.
    /// # Errors
    /// Unknown member, invalid encoding or configured value bound.
    pub fn set_current_encoded(
        &mut self,
        member_index: usize,
        encoded: &[u8],
    ) -> Result<(), ReportError> {
        if member_index >= self.members.len() {
            return Err(ReportError::UnknownMember(member_index));
        }
        decode_data_with_limits(
            encoded,
            DataLimits {
                max_encoded_size: self.limits.max_value_size,
                max_value_octets: self.limits.max_value_size,
                ..DataLimits::default()
            },
        )?;
        let retained = self
            .current_values
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != member_index)
            .try_fold(encoded.len(), |total, (_, value)| {
                total.checked_add(value.as_ref().map_or(0, Vec::len))
            })
            .filter(|total| *total <= self.limits.max_pending_bytes)
            .ok_or(ReportError::QueueLimit)?;
        let _ = retained;
        self.current_values[member_index] = Some(encoded.to_vec());
        Ok(())
    }

    /// Returns whether report emission is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns the immutable report-control configuration.
    #[must_use]
    pub const fn config(&self) -> &ReportConfig {
        &self.config
    }

    pub(crate) fn engineering_removable(&self, discard_history: bool) -> bool {
        !self.enabled
            && self.active_report.is_none()
            && self.prepared.is_none()
            && (discard_history || self.pending.is_empty())
    }

    /// Returns the configured resource limits, independent of current queue occupancy.
    #[must_use]
    pub const fn limits(&self) -> ReportLimits {
        self.limits
    }

    /// Returns the sequence number reserved for the next logical report.
    #[must_use]
    pub const fn next_sequence_number(&self) -> u16 {
        self.sequence_number
    }

    /// Returns whether buffered events have been lost since the last logical report began.
    #[must_use]
    pub const fn has_buffer_overflow(&self) -> bool {
        self.overflow
    }

    /// Discards all queued events when no segmented report is being emitted.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError::NotEnabled`] when a report segment is currently active.
    pub fn purge_pending(&mut self) -> Result<(), ReportError> {
        if self.active_report.is_some() || self.prepared.is_some() {
            return Err(ReportError::NotEnabled);
        }
        self.pending.clear();
        self.pending_bytes = 0;
        self.next_emit = None;
        self.overflow = false;
        Ok(())
    }

    pub(crate) fn set_report_id(&mut self, report_id: String) -> Result<(), ReportError> {
        if report_id.is_empty() || report_id.len() > self.limits.max_reference_length {
            return Err(ReportError::InvalidReference);
        }
        self.config.report_id = report_id;
        Ok(())
    }

    pub(crate) const fn set_buffer_time(&mut self, buffer_time: u64) {
        self.config.buffer_time = buffer_time;
    }

    pub(crate) const fn set_trigger_options(&mut self, triggers: TriggerOptions) {
        self.config.triggers = triggers;
    }

    pub(crate) const fn set_integrity_period(&mut self, integrity_period: Option<u64>) {
        self.config.integrity_period = integrity_period;
    }

    pub(crate) fn rebind_data_set(
        &mut self,
        data_set: String,
        members: Vec<String>,
    ) -> Result<(), ReportError> {
        self.rebind_members(data_set, members, false)
    }
    pub(crate) fn matches_data_set(&self, reference: &str, members: &[String]) -> bool {
        self.config.data_set == reference && self.members == members
    }

    pub(crate) fn rebind_indexed_data_set(
        &mut self,
        data_set: String,
        members: Vec<String>,
    ) -> Result<(), ReportError> {
        self.rebind_members(data_set, members, true)
    }

    fn rebind_members(
        &mut self,
        data_set: String,
        members: Vec<String>,
        indexed: bool,
    ) -> Result<(), ReportError> {
        if self.active_report.is_some() || self.prepared.is_some() {
            return Err(ReportError::SegmentActive);
        }
        if data_set.is_empty()
            || data_set.len() > self.limits.max_reference_length
            || members.len() > self.limits.max_members
        {
            return Err(ReportError::InvalidReference);
        }
        let mut unique = BTreeSet::new();
        for member in &members {
            if member.is_empty()
                || member.len() > self.limits.max_reference_length
                || (!indexed && !unique.insert(member))
            {
                return Err(ReportError::InvalidReference);
            }
        }
        self.config.data_set = data_set;
        self.config.configuration_revision = self.config.configuration_revision.wrapping_add(1);
        self.members = members;
        self.current_values = vec![None; self.members.len()];
        self.pending.clear();
        self.pending_bytes = 0;
        self.next_emit = None;
        self.overflow = false;
        Ok(())
    }

    /// Enables reporting and starts the integrity schedule.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError::TimeOverflow`] when the integrity deadline cannot be represented.
    pub fn enable(&mut self, now: u64) -> Result<(), ReportError> {
        let next_integrity = self.integrity_deadline(now)?;
        self.enabled = true;
        self.next_integrity = next_integrity;
        Ok(())
    }

    /// Disables report emission. Unbuffered pending events are discarded.
    pub fn disable(&mut self) {
        self.cancel_preparation();
        self.enabled = false;
        self.next_integrity = None;
        if self.config.class == ReportClass::Unbuffered {
            self.pending.clear();
            self.pending_bytes = 0;
            self.next_emit = None;
            self.active_report = None;
            self.overflow = false;
        }
    }

    /// Records a typed MMS Data member update.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] for invalid data, member, trigger, time, or queue limits.
    pub fn record_data(
        &mut self,
        member_index: usize,
        value: &Data<'_>,
        reason: InclusionReason,
        now: u64,
    ) -> Result<(), ReportError> {
        let mut encoded = Vec::new();
        encode_data(value, &mut encoded)?;
        self.record_encoded(member_index, &encoded, reason, now)
    }

    /// Records a complete encoded MMS Data member update.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] for invalid data, member, trigger, time, or queue limits.
    pub fn record_encoded(
        &mut self,
        member_index: usize,
        encoded_value: &[u8],
        reason: InclusionReason,
        now: u64,
    ) -> Result<(), ReportError> {
        if member_index >= self.members.len() {
            return Err(ReportError::UnknownMember(member_index));
        }
        if !self.config.triggers.includes(reason) {
            return Err(ReportError::TriggerDisabled(reason));
        }
        let data_limits = DataLimits {
            max_encoded_size: self.limits.max_value_size,
            max_value_octets: self.limits.max_value_size,
            ..DataLimits::default()
        };
        decode_data_with_limits(encoded_value, data_limits)?;
        let owned = Shared::<[u8]>::from(encoded_value);
        self.set_current_encoded(member_index, encoded_value)?;
        if !self.enabled && self.config.class == ReportClass::Unbuffered {
            return Ok(());
        }
        self.enqueue(
            PendingEvent {
                ordinal: 0, // Assigned only when the event enters the bounded queue.
                member_index,
                encoded_value: owned,
                reason,
                recorded_at: now,
            },
            now,
        )
    }

    /// Queues a snapshot of all known member values for general interrogation.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] unless enabled or when trigger/queue/time limits fail.
    pub fn general_interrogation(&mut self, now: u64) -> Result<(), ReportError> {
        if !self.enabled {
            return Err(ReportError::NotEnabled);
        }
        if !self
            .config
            .triggers
            .includes(InclusionReason::GeneralInterrogation)
        {
            return Err(ReportError::TriggerDisabled(
                InclusionReason::GeneralInterrogation,
            ));
        }
        self.queue_snapshot(InclusionReason::GeneralInterrogation, now)
    }

    /// Emits the next due report segment, if any.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] when an integrity snapshot cannot be queued or rescheduled.
    pub fn poll(&mut self, now: u64) -> Result<Option<Report>, ReportError> {
        let mut plan = self.prepare_poll(now, self.limits.max_report_entries)?;
        let report = plan.report.take();
        self.stage_prepared(plan);
        self.admit_prepared();
        Ok(report)
    }

    /// Emit at most the requested number of entries without changing the configured limit.
    /// Callers may use a cloned engine to retry encoding under a negotiated byte bound.
    /// # Errors
    /// Zero limit or the same scheduling/queue failures as poll.
    pub fn poll_with_entry_limit(
        &mut self,
        now: u64,
        maximum: usize,
    ) -> Result<Option<Report>, ReportError> {
        if maximum == 0 {
            return Err(ReportError::InvalidLimits);
        }
        let original = self.limits.max_report_entries;
        self.limits.max_report_entries = original.min(maximum);
        let result = self.poll(now);
        self.limits.max_report_entries = original;
        result
    }
    fn integrity_deadline(&self, now: u64) -> Result<Option<u64>, ReportError> {
        self.config
            .integrity_period
            .filter(|_| self.config.triggers.includes(InclusionReason::Integrity))
            .map(|period| now.checked_add(period).ok_or(ReportError::TimeOverflow))
            .transpose()
    }

    fn queue_snapshot(&mut self, reason: InclusionReason, now: u64) -> Result<(), ReportError> {
        let snapshot = self
            .current_values
            .iter()
            .enumerate()
            .filter_map(|(member_index, value)| {
                value.as_ref().map(|value| PendingEvent {
                    ordinal: 0,
                    member_index,
                    encoded_value: Shared::from(value.as_slice()),
                    reason,
                    recorded_at: now,
                })
            })
            .collect::<Vec<_>>();
        if self.config.class == ReportClass::Unbuffered {
            let bytes = snapshot.iter().try_fold(0_usize, |sum, event| {
                sum.checked_add(event.encoded_value.len())
            });
            if self.pending.len().saturating_add(snapshot.len()) > self.limits.max_pending_events
                || self
                    .pending_bytes
                    .saturating_add(bytes.unwrap_or(usize::MAX))
                    > self.limits.max_pending_bytes
            {
                return Err(ReportError::QueueLimit);
            }
        }
        for event in snapshot {
            self.enqueue(event, now)?;
        }
        Ok(())
    }

    fn enqueue(&mut self, mut event: PendingEvent, now: u64) -> Result<(), ReportError> {
        let next_ordinal = self
            .next_event_ordinal
            .checked_add(1)
            .ok_or(ReportError::QueueLimit)?;
        if event.encoded_value.len() > self.limits.max_pending_bytes {
            return Err(ReportError::QueueLimit);
        }
        let next_emit = match self.next_emit {
            Some(deadline) => Some(deadline),
            None => Some(
                now.checked_add(self.config.buffer_time)
                    .ok_or(ReportError::TimeOverflow)?,
            ),
        };
        if self.config.class == ReportClass::Unbuffered
            && (self.pending.len() >= self.limits.max_pending_events
                || self.pending_bytes.saturating_add(event.encoded_value.len())
                    > self.limits.max_pending_bytes)
        {
            return Err(ReportError::QueueLimit);
        }
        while self.pending.len() >= self.limits.max_pending_events
            || self.pending_bytes.saturating_add(event.encoded_value.len())
                > self.limits.max_pending_bytes
        {
            if self.active_report.is_some() || self.prepared.is_some_and(|p| p.protect_segments) {
                self.note_overflow();
                return Ok(());
            }
            let evicted = self.pending.pop_front().ok_or(ReportError::QueueLimit)?;
            self.pending_bytes = self
                .pending_bytes
                .checked_sub(evicted.encoded_value.len())
                .ok_or(ReportError::QueueLimit)?;
            self.note_overflow();
        }
        self.pending_bytes = self
            .pending_bytes
            .checked_add(event.encoded_value.len())
            .ok_or(ReportError::QueueLimit)?;
        event.ordinal = self.next_event_ordinal;
        self.next_event_ordinal = next_ordinal;
        self.pending.push_back(event);
        self.next_emit = next_emit;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn triggers() -> TriggerOptions {
        TriggerOptions::all()
    }

    fn engine(class: ReportClass, limits: ReportLimits) -> ReportEngine {
        ReportEngine::new(
            ReportConfig {
                report_id: "IEDLD0/LLN0.RP.R1".into(),
                data_set: "IEDLD0/LLN0$DS".into(),
                class,
                configuration_revision: 3,
                buffer_time: 10,
                integrity_period: Some(100),
                triggers: triggers(),
            },
            vec!["LD0/LLN0.Mod.stVal".into(), "LD0/LLN0.Beh.stVal".into()],
            limits,
        )
        .expect("engine")
    }

    #[test]
    fn unbuffered_report_waits_for_buffer_time() {
        let mut engine = engine(ReportClass::Unbuffered, ReportLimits::default());
        engine.enable(0).expect("enable");
        engine
            .record_data(0, &Data::Integer(1), InclusionReason::DataChange, 5)
            .expect("record");
        let debug = std::format!("{engine:#?}");
        assert!(debug.contains("pending_count: 1"));
        for field in [
            "IEDLD0",
            "LD0/LLN0.Mod",
            "current_values:",
            "encoded_value:",
        ] {
            assert!(!debug.contains(field), "{debug}");
        }
        assert_eq!(engine.poll(14), Ok(None));
        let report = engine.poll(15).expect("poll").expect("report");
        assert_eq!(report.sequence_number, 0);
        assert_eq!(report.entry_id, None);
        assert_eq!(report.subsequence_number, None);
        assert_eq!(report.entries.len(), 1);
    }

    #[test]
    fn buffered_queue_survives_disable_and_signals_overflow() {
        let limits = ReportLimits {
            max_pending_events: 1,
            ..ReportLimits::default()
        };
        let mut engine = engine(ReportClass::Buffered, limits);
        engine
            .record_data(0, &Data::Integer(1), InclusionReason::DataChange, 0)
            .expect("first");
        engine
            .record_data(1, &Data::Integer(2), InclusionReason::DataChange, 1)
            .expect("second");
        engine.enable(2).expect("enable");
        let report = engine.poll(10).expect("poll").expect("report");
        assert!(report.buffer_overflow);
        assert_eq!(report.entry_id, Some(1));
        assert_eq!(report.entries[0].member_index, 1);
    }

    #[test]
    fn segments_general_interrogation_snapshot() {
        let limits = ReportLimits {
            max_report_entries: 1,
            ..ReportLimits::default()
        };
        let mut engine = engine(ReportClass::Unbuffered, limits);
        engine.enable(0).expect("enable");
        engine
            .record_data(0, &Data::Boolean(true), InclusionReason::DataChange, 0)
            .expect("record 0");
        engine
            .record_data(1, &Data::Boolean(false), InclusionReason::DataChange, 0)
            .expect("record 1");
        let _ = engine.poll(10).expect("discard first segment");
        let _ = engine.poll(10).expect("discard second segment");
        engine.general_interrogation(20).expect("GI");
        let first = engine.poll(30).expect("poll").expect("first");
        engine
            .record_data(0, &Data::Boolean(false), InclusionReason::DataChange, 30)
            .expect("next logical report");
        let second = engine.poll(30).expect("poll").expect("second");
        assert!(first.more_segments);
        assert!(!second.more_segments);
        assert_eq!(first.sequence_number, second.sequence_number);
        assert_eq!(first.subsequence_number, Some(0));
        assert_eq!(second.subsequence_number, Some(1));
        assert!(
            first
                .entries
                .iter()
                .chain(&second.entries)
                .all(|entry| entry.reason == InclusionReason::GeneralInterrogation)
        );
        assert_eq!(engine.poll(39).expect("poll"), None);
        let third = engine.poll(40).expect("poll").expect("third");
        assert_ne!(third.sequence_number, second.sequence_number);
        assert_eq!(third.subsequence_number, None);
    }

    #[test]
    fn disabled_unbuffered_report_tracks_value_without_queueing_event() {
        let mut engine = engine(ReportClass::Unbuffered, ReportLimits::default());
        engine
            .record_data(0, &Data::Unsigned(7), InclusionReason::DataUpdate, 0)
            .expect("record");
        engine.enable(10).expect("enable");
        assert_eq!(engine.poll(100).expect("poll"), None);
        engine.general_interrogation(101).expect("GI");
        assert!(engine.poll(111).expect("poll").is_some());
    }
}
