//! Atomic local publication of complete producer packets, with caller-owned workspaces.
use super::{
    CallerIedReport, CallerIedReportEncodeLimits, CallerIedReportHeader, CallerReportMember,
    CallerReportOutbox, CallerReportOutboxError, CallerReportOutboxToken, ReportClass,
    decode_information_report_borrowed, encode_ied_report_into, ied_report_size,
};

/// One complete segment, either produced through shared codecs or copied after validation.
/// Borrowed inputs need live only until `enqueue_batch` returns.
#[derive(Clone, Copy)]
pub enum CallerReportOutboxPayload<'a> {
    /// Explicit producer metadata and sparse members; segmentation is application-controlled.
    Produce {
        /// Original segment metadata, including its explicit class.
        header: CallerIedReportHeader<'a>,
        /// Strictly increasing sparse member indices.
        members: &'a [CallerReportMember<'a>],
    },
    /// A complete original MMS report; class is never inferred from its sequence value.
    Encoded {
        /// Complete report PDU, copied without retaining its source.
        bytes: &'a [u8],
        /// Explicit configured sequence-width profile.
        class: ReportClass,
    },
}

impl core::fmt::Debug for CallerReportOutboxPayload<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Produce { header, members } => f
                .debug_struct("Produce")
                .field("header", header)
                .field("included_count", &members.len())
                .finish_non_exhaustive(),
            Self::Encoded { class, bytes } => f
                .debug_struct("Encoded")
                .field("class", class)
                .field("encoded_len", &bytes.len())
                .finish_non_exhaustive(),
        }
    }
}
impl CallerReportOutboxPayload<'_> {
    fn size(
        self,
        inclusion: &mut [u8],
        limits: CallerIedReportEncodeLimits,
    ) -> Result<usize, CallerReportOutboxError> {
        match self {
            Self::Produce { header, members } => {
                ied_report_size(header, members, inclusion, limits)
                    .map_err(CallerReportOutboxError::Codec)
            }
            Self::Encoded { bytes, class } => {
                let report = decode_information_report_borrowed(bytes, limits.report)
                    .map_err(CallerReportOutboxError::Codec)?;
                CallerIedReport::decode(report, class, limits.maximum_members)
                    .map_err(CallerReportOutboxError::Report)?;
                Ok(bytes.len())
            }
        }
    }
    const fn class(self) -> ReportClass {
        match self {
            Self::Produce { header, .. } => header.class,
            Self::Encoded { class, .. } => class,
        }
    }
    fn write(
        self,
        inclusion: &mut [u8],
        limits: CallerIedReportEncodeLimits,
        output: &mut [u8],
    ) -> Result<(), CallerReportOutboxError> {
        match self {
            Self::Produce { header, members } => {
                encode_ied_report_into(header, members, inclusion, limits, output)
                    .map_err(CallerReportOutboxError::Codec)?;
            }
            Self::Encoded { bytes, .. } => output.copy_from_slice(bytes),
        }
        Ok(())
    }
}

/// One independently timed complete segment in a single local publication transaction.
#[derive(Clone, Copy, Debug)]
pub struct CallerReportOutboxEntry<'a> {
    /// Original packet or explicit producer inputs.
    pub payload: CallerReportOutboxPayload<'a>,
    /// Earliest application monotonic send time.
    pub not_before: u64,
    /// Original absolute local admission deadline, strictly after not-before and now.
    pub deadline: u64,
}

/// One fully committed FIFO batch. Identities are consecutive within the same epoch.
/// This receipt concerns local publication only, with no model/history/remote ACK implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerReportOutboxBatch {
    /// First committed packet identity.
    pub first: CallerReportOutboxToken,
    /// Last committed packet identity, inclusive.
    pub last: CallerReportOutboxToken,
    /// Complete packets committed together.
    pub reports: usize,
    /// Total complete PDU bytes committed together.
    pub bytes: usize,
}

impl CallerReportOutbox<'_, '_> {
    /// Validate, stage and publish a whole FIFO batch without allocation or callbacks.
    /// Mixed URCB/BRCB and produced/encoded packets use the same shared grammar quotas.
    /// No subset becomes visible on error, and existing packets, serials and deadlines stay
    /// unchanged. A validated nonregressing clock observation is retained on admission refusal.
    ///
    /// `lengths` must have at least `entries.len()` elements; its prefix and `inclusion` are
    /// scratch and may change on error. Inclusion storage need only fit the largest produced
    /// data set. Neither workspace is retained. Spare slot bytes may change during staging,
    /// but no spare slot metadata is published until every packet is ready.
    ///
    /// Entries stay in supplied order, even across future not-before times; this operation
    /// neither validates cross-segment continuity nor invents RCB counters, event/history
    /// transactions, segmentation or destination provenance. The application owns those.
    /// # Errors
    /// Empty batch, short length workspace, invalid packet/profile, deadline/clock,
    /// packet/count/aggregate quota or insufficient consecutive local serials.
    pub fn enqueue_batch(
        &mut self,
        entries: &[CallerReportOutboxEntry<'_>],
        inclusion: &mut [u8],
        lengths: &mut [usize],
        now: u64,
    ) -> Result<CallerReportOutboxBatch, CallerReportOutboxError> {
        self.enqueue_source(&SliceEntries(entries), inclusion, lengths, now)
    }
    pub(crate) fn enqueue_source(
        &mut self,
        entries: &impl ReportBatchSource,
        inclusion: &mut [u8],
        lengths: &mut [usize],
        now: u64,
    ) -> Result<CallerReportOutboxBatch, CallerReportOutboxError> {
        let count = entries.count();
        if count == 0 {
            return Err(CallerReportOutboxError::EmptyBatch);
        }
        let sizes = lengths
            .get_mut(..count)
            .ok_or(CallerReportOutboxError::Storage)?;
        // Complete input validation precedes clock observation, as with single admission.
        let mut bytes = 0usize;
        for (index, length) in sizes.iter_mut().enumerate() {
            let entry = entries.entry(index);
            *length = entry.payload.size(inclusion, self.limits.encoding)?;
            bytes = bytes
                .checked_add(*length)
                .ok_or(CallerReportOutboxError::Capacity)?;
        }
        self.observe(now)?;
        if (0..count).any(|index| {
            let e = entries.entry(index);
            now >= e.deadline || e.not_before >= e.deadline
        }) {
            return Err(CallerReportOutboxError::Deadline);
        }
        let increment =
            u64::try_from(count - 1).map_err(|_| CallerReportOutboxError::TokenExhausted)?;
        let last_serial = self
            .next_serial
            .checked_add(increment)
            .filter(|_| self.next_serial != 0)
            .ok_or(CallerReportOutboxError::TokenExhausted)?;
        if count > self.limits.maximum_reports - self.count
            || sizes.iter().any(|&n| n > self.limits.maximum_report_bytes)
            || self
                .retained_bytes
                .checked_add(bytes)
                .is_none_or(|n| n > self.limits.maximum_total_bytes)
        {
            return Err(CallerReportOutboxError::Capacity);
        }
        let first = CallerReportOutboxToken {
            epoch: self.epoch,
            serial: self.next_serial,
        };
        // Only unoccupied slots are touched; all fallible production precedes publication.
        for (offset, &length) in sizes.iter().enumerate() {
            let entry = entries.entry(offset);
            let index = (self.head + self.count + offset) % self.limits.maximum_reports;
            entry.payload.write(
                inclusion,
                self.limits.encoding,
                &mut self.slots[index].bytes[..length],
            )?;
        }
        for (offset, &length) in sizes.iter().enumerate() {
            let entry = entries.entry(offset);
            let index = (self.head + self.count) % self.limits.maximum_reports;
            self.commit(
                index,
                length,
                entry.payload.class(),
                now,
                entry.not_before,
                entry.deadline,
            );
        }
        Ok(CallerReportOutboxBatch {
            first,
            last: CallerReportOutboxToken {
                epoch: self.epoch,
                serial: last_serial,
            },
            reports: count,
            bytes,
        })
    }
}
/// Library-only immutable descriptors; never an application callback between queue passes.
pub(crate) trait ReportBatchSource {
    fn count(&self) -> usize;
    fn entry(&self, index: usize) -> CallerReportOutboxEntry<'_>;
}
struct SliceEntries<'a>(&'a [CallerReportOutboxEntry<'a>]);
impl ReportBatchSource for SliceEntries<'_> {
    fn count(&self) -> usize {
        self.0.len()
    }
    fn entry(&self, index: usize) -> CallerReportOutboxEntry<'_> {
        self.0[index]
    }
}
