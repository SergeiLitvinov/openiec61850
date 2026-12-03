//! Fixed caller-owned immutable report packets awaiting local transport admission.
use super::{
    CallerIedReport, CallerIedReportEncodeLimits, CallerIedReportHeader, CallerReportMember,
    ReportClass, ReportError, encode_ied_report_into, ied_report_size,
};
use crate::{
    runner::{BorrowedMmsRunner, BorrowedMmsRunnerError},
    variable_access::{
        VariableAccessError, information_report::decode_information_report_borrowed,
    },
};
use core::{convert::Infallible, fmt};
pub(crate) mod batch;
pub use batch::{CallerReportOutboxBatch, CallerReportOutboxEntry, CallerReportOutboxPayload};
mod scheduler;
pub use scheduler::{
    CallerReportOutboxSchedule, CallerReportOutboxScheduleError, CallerReportOutboxScheduler,
};

/// Application epoch and never-wrapping local serial, independent of IEC EntryID/SqNum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerReportOutboxToken {
    /// Application-supplied instance/route epoch; change it before reusing serials.
    pub epoch: u64,
    /// Nonzero local packet identity.
    pub serial: u64,
}
/// One independent writable packet buffer; metadata is private and bytes are not scrubbed.
pub struct CallerReportOutboxSlot<'memory> {
    bytes: &'memory mut [u8],
    length: usize,
    token: Option<CallerReportOutboxToken>,
    class: ReportClass,
    not_before: u64,
    deadline: u64,
}

impl core::fmt::Debug for CallerReportOutboxSlot<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerReportOutboxSlot")
            .field("length", &self.length)
            .field("capacity", &self.bytes.len())
            .field("token", &self.token)
            .field("class", &self.class)
            .field("not_before", &self.not_before)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}
impl<'memory> CallerReportOutboxSlot<'memory> {
    /// Start logically empty without changing application bytes.
    pub const fn new(bytes: &'memory mut [u8]) -> Self {
        Self {
            bytes,
            length: 0,
            token: None,
            class: ReportClass::Unbuffered,
            not_before: 0,
            deadline: 0,
        }
    }
    /// Reclaim packet buffer; any used bytes are observations, not resumable metadata.
    pub fn into_storage(self) -> (&'memory mut [u8], usize) {
        (self.bytes, self.length)
    }
}
/// Packet/count/aggregate and original report grammar limits.
#[derive(Clone, Copy, Debug)]
pub struct CallerReportOutboxLimits {
    /// Nonzero active slot bound, no larger than the supplied slot count.
    pub maximum_reports: usize,
    /// Nonzero complete packet bound; every supplied slot must fit it.
    pub maximum_report_bytes: usize,
    /// Nonzero aggregate retained complete-packet bytes.
    pub maximum_total_bytes: usize,
    /// Data-set, MMS/result and Data quotas, also applied to encoded packet adoption.
    pub encoding: CallerIedReportEncodeLimits,
}
/// One immutable head view. It cannot coexist with a mutable queue operation.
#[derive(Clone, Copy)]
pub struct CallerReportOutboxHead<'a> {
    /// Original local identity; not an IEC or network acknowledgement token.
    pub token: CallerReportOutboxToken,
    /// Original declared sequence-width profile.
    pub class: ReportClass,
    /// Earliest application monotonic send time; FIFO ordering is explicit.
    pub not_before: u64,
    /// Original absolute local admission deadline; expiry does not discard the packet.
    pub deadline: u64,
    /// Frozen validated complete report PDU.
    pub encoded: &'a [u8],
}

impl core::fmt::Debug for CallerReportOutboxHead<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerReportOutboxHead")
            .field("token", &self.token)
            .field("class", &self.class)
            .field("not_before", &self.not_before)
            .field("deadline", &self.deadline)
            .field("encoded_len", &self.encoded.len())
            .finish_non_exhaustive()
    }
}
/// Successful local admission observation; no remote delivery is implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerReportOutboxDelivery {
    /// No retained report.
    Empty,
    /// FIFO head is not due; later entries are not bypassed.
    NotDue {
        /// Original head identity.
        token: CallerReportOutboxToken,
        /// Earliest send time.
        not_before: u64,
    },
    /// Lower queue copied the complete original packet; the outbox slot is released once.
    Accepted {
        /// Original admitted identity.
        token: CallerReportOutboxToken,
        /// Complete PDU bytes admitted.
        bytes: usize,
    },
}
/// Refusal preserving queued packet bytes, tokens, slots and original deadlines.
/// A validated nonregressing clock observation can advance even when admission is refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerReportOutboxError {
    /// Invalid limits/storage, nonempty initial slots, short batch workspace or zero first serial.
    Storage,
    /// A batch must contain at least one complete report.
    EmptyBatch,
    /// Count, complete packet or aggregate byte quota.
    Capacity,
    /// Local serial exhausted; no wrap or identity reuse occurs.
    TokenExhausted,
    /// Supplied clock moved backwards after a successful queue observation.
    ClockRegression,
    /// Deadline is already reached or not strictly after not-before time.
    Deadline,
    /// Empty queue or identity differs from the retained head.
    Token,
    /// Shared complete MMS/Data/producer validation.
    Codec(VariableAccessError),
    /// Shared semantic segment validation for already encoded input.
    Report(ReportError),
}
impl fmt::Display for CallerReportOutboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => e.fmt(f),
            Self::Report(e) => e.fmt(f),
            Self::Storage => f.write_str("invalid empty report outbox storage/limits"),
            Self::EmptyBatch => f.write_str("empty report outbox batch"),
            Self::Capacity => f.write_str("report outbox capacity exceeded"),
            Self::TokenExhausted => f.write_str("report outbox serial exhausted"),
            Self::ClockRegression => f.write_str("report outbox clock regressed"),
            Self::Deadline => f.write_str("report outbox admission deadline"),
            Self::Token => f.write_str("report outbox head identity mismatch"),
        }
    }
}
impl core::error::Error for CallerReportOutboxError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            Self::Report(e) => Some(e),
            _ => None,
        }
    }
}
/// Queue or lower admission failure. Neither automatically discards or re-encodes the head.
#[derive(Debug)]
pub enum CallerReportOutboxSendError {
    /// Local clock/deadline refusal.
    Queue(CallerReportOutboxError),
    /// Existing composed runner admission refusal; this operation performs no I/O.
    Runner(BorrowedMmsRunnerError<Infallible>),
}
impl fmt::Display for CallerReportOutboxSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Queue(e) => e.fmt(f),
            Self::Runner(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerReportOutboxSendError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Queue(e) => e,
            Self::Runner(e) => e,
        })
    }
}
/// Fixed FIFO of complete original report PDUs, independent of RCB/history/model ownership.
/// Construction/admission/sending allocate nothing. No trigger detection, RCB counter update,
/// automatic segmentation, eviction, wire replay or destination authentication is installed.
pub struct CallerReportOutbox<'slots, 'memory> {
    slots: &'slots mut [CallerReportOutboxSlot<'memory>],
    limits: CallerReportOutboxLimits,
    head: usize,
    count: usize,
    retained_bytes: usize,
    epoch: u64,
    next_serial: u64,
    last_now: Option<u64>,
}
impl<'slots, 'memory> CallerReportOutbox<'slots, 'memory> {
    /// Adopt empty slots. Use a fresh epoch/serial range when replacing a queue to avoid stale ACKs.
    /// Capacity/grammar limits are independent; no input bytes or metadata change on error.
    /// # Errors
    /// Invalid limits/first serial, nonempty slots or inadequate declared slot capacity.
    pub fn new(
        slots: &'slots mut [CallerReportOutboxSlot<'memory>],
        limits: CallerReportOutboxLimits,
        epoch: u64,
        first_serial: u64,
    ) -> Result<Self, CallerReportOutboxError> {
        if limits.maximum_reports == 0
            || limits.maximum_reports > slots.len()
            || limits.maximum_report_bytes == 0
            || limits.maximum_total_bytes == 0
            || first_serial == 0
            || slots.iter().any(|s| {
                s.length != 0 || s.token.is_some() || s.bytes.len() < limits.maximum_report_bytes
            })
        {
            return Err(CallerReportOutboxError::Storage);
        }
        Ok(Self {
            slots,
            limits,
            head: 0,
            count: 0,
            retained_bytes: 0,
            epoch,
            next_serial: first_serial,
            last_now: None,
        })
    }
    /// Retained complete packets.
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Whether no reports await local transport admission.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Retained complete PDU bytes across active slots.
    pub const fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }
    fn clock(&self, now: u64) -> Result<(), CallerReportOutboxError> {
        if self.last_now.is_some_and(|last| now < last) {
            return Err(CallerReportOutboxError::ClockRegression);
        }
        Ok(())
    }
    fn observe(&mut self, now: u64) -> Result<(), CallerReportOutboxError> {
        self.clock(now)?;
        self.last_now = Some(now);
        Ok(())
    }
    fn admission(
        &self,
        bytes: usize,
        now: u64,
        not_before: u64,
        deadline: u64,
    ) -> Result<usize, CallerReportOutboxError> {
        self.clock(now)?;
        if now >= deadline || not_before >= deadline {
            return Err(CallerReportOutboxError::Deadline);
        }
        if self.next_serial == 0 {
            return Err(CallerReportOutboxError::TokenExhausted);
        }
        if self.count == self.limits.maximum_reports
            || bytes > self.limits.maximum_report_bytes
            || self
                .retained_bytes
                .checked_add(bytes)
                .is_none_or(|n| n > self.limits.maximum_total_bytes)
        {
            return Err(CallerReportOutboxError::Capacity);
        }
        Ok((self.head + self.count) % self.limits.maximum_reports)
    }
    fn commit(
        &mut self,
        index: usize,
        length: usize,
        class: ReportClass,
        now: u64,
        not_before: u64,
        deadline: u64,
    ) -> CallerReportOutboxToken {
        let token = CallerReportOutboxToken {
            epoch: self.epoch,
            serial: self.next_serial,
        };
        let slot = &mut self.slots[index];
        slot.length = length;
        slot.token = Some(token);
        slot.class = class;
        slot.not_before = not_before;
        slot.deadline = deadline;
        self.retained_bytes += length;
        self.count += 1;
        self.next_serial = self.next_serial.checked_add(1).unwrap_or(0);
        self.last_now = Some(now);
        token
    }
    /// Produce and freeze one complete segment with shared codecs. Existing slots and counters
    /// remain unchanged on error; caller inclusion workspace may change. Validated clock
    /// observations are retained even on quota refusal. No RCB state is inferred.
    /// # Errors
    /// Invalid producer data, capacity, clock/deadline or exhausted local identity.
    pub fn enqueue(
        &mut self,
        header: CallerIedReportHeader<'_>,
        members: &[CallerReportMember<'_>],
        inclusion: &mut [u8],
        now: u64,
        not_before: u64,
        deadline: u64,
    ) -> Result<CallerReportOutboxToken, CallerReportOutboxError> {
        let length = ied_report_size(header, members, inclusion, self.limits.encoding)
            .map_err(CallerReportOutboxError::Codec)?;
        self.observe(now)?;
        let index = self.admission(length, now, not_before, deadline)?;
        encode_ied_report_into(
            header,
            members,
            inclusion,
            self.limits.encoding,
            &mut self.slots[index].bytes[..length],
        )
        .map_err(CallerReportOutboxError::Codec)?;
        Ok(self.commit(index, length, header.class, now, not_before, deadline))
    }
    /// Adopt a validated immutable encoded segment by copying; source pointers are not retained.
    /// Uses shared MMS and IEC parsers with the explicit class, never a guessed width/profile.
    /// Validated clock observations are retained even on admission refusal.
    /// # Errors
    /// Invalid complete segment, capacity, clock/deadline or exhausted local identity.
    pub fn enqueue_encoded(
        &mut self,
        bytes: &[u8],
        class: ReportClass,
        now: u64,
        not_before: u64,
        deadline: u64,
    ) -> Result<CallerReportOutboxToken, CallerReportOutboxError> {
        let report = decode_information_report_borrowed(bytes, self.limits.encoding.report)
            .map_err(CallerReportOutboxError::Codec)?;
        CallerIedReport::decode(report, class, self.limits.encoding.maximum_members)
            .map_err(CallerReportOutboxError::Report)?;
        self.observe(now)?;
        let index = self.admission(bytes.len(), now, not_before, deadline)?;
        self.slots[index].bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(self.commit(index, bytes.len(), class, now, not_before, deadline))
    }
    /// Original immutable FIFO head, including its exact local deadline and identity.
    /// # Panics
    /// Only if private active-slot invariants are violated; exported methods maintain them.
    pub fn front(&self) -> Option<CallerReportOutboxHead<'_>> {
        if self.count == 0 {
            return None;
        }
        let s = &self.slots[self.head];
        Some(CallerReportOutboxHead {
            token: s.token.expect("active outbox token"),
            class: s.class,
            not_before: s.not_before,
            deadline: s.deadline,
            encoded: &s.bytes[..s.length],
        })
    }
    /// Explicitly retire the exact original head after application-controlled lower admission,
    /// or discard it as an administrative decision. No remote ACK/history/overflow is inferred.
    /// # Errors
    /// Empty queue, stale epoch/serial or non-head identity; all state remains unchanged.
    pub fn retire(
        &mut self,
        token: CallerReportOutboxToken,
    ) -> Result<(), CallerReportOutboxError> {
        if self.front().is_none_or(|head| head.token != token) {
            return Err(CallerReportOutboxError::Token);
        }
        let slot = &mut self.slots[self.head];
        self.retained_bytes -= slot.length;
        slot.length = 0;
        slot.token = None;
        self.count -= 1;
        self.head = (self.head + 1) % self.limits.maximum_reports;
        Ok(())
    }
    /// Try local composed-runner queue admission only. No I/O or callback runs. Expiry/regression
    /// and every lower refusal retain the original bytes/token/deadline for explicit recovery.
    /// Acceptance retires exactly once; later connection loss is a remote-outcome uncertainty,
    /// not permission to replay. FIFO order can intentionally hold later packets behind a future head.
    /// # Errors
    /// Clock/deadline failure or inactive/pending/oversized/full lower queue admission.
    /// Clock observations are retained on refusal, so an expired packet cannot be revived by
    /// subsequently supplying an earlier time. No packet/token/deadline is otherwise changed.
    /// # Panics
    /// Only if private head invariants change during callback-free lower admission.
    pub fn try_send(
        &mut self,
        runner: &mut BorrowedMmsRunner<'_, '_>,
        now: u64,
    ) -> Result<CallerReportOutboxDelivery, CallerReportOutboxSendError> {
        self.observe(now)
            .map_err(CallerReportOutboxSendError::Queue)?;
        let Some(head) = self.front() else {
            self.last_now = Some(now);
            return Ok(CallerReportOutboxDelivery::Empty);
        };
        if now >= head.deadline {
            return Err(CallerReportOutboxSendError::Queue(
                CallerReportOutboxError::Deadline,
            ));
        }
        if now < head.not_before {
            let result = CallerReportOutboxDelivery::NotDue {
                token: head.token,
                not_before: head.not_before,
            };
            self.last_now = Some(now);
            return Ok(result);
        }
        let (token, bytes) = (head.token, head.encoded.len());
        runner
            .queue_data::<Infallible>(head.encoded)
            .map_err(CallerReportOutboxSendError::Runner)?;
        self.retire(token)
            .expect("original head admitted without callbacks");
        self.last_now = Some(now);
        Ok(CallerReportOutboxDelivery::Accepted { token, bytes })
    }
    /// Recover all original slot owners without scrubbing bytes, wire cleanup or resumable state.
    pub fn into_slots(self) -> &'slots mut [CallerReportOutboxSlot<'memory>] {
        self.slots
    }
}
