//! Candidate plans share the existing projection, producer and atomic outbox engines.
use super::{CallerMmsPreparedWrite, CallerMmsPublicationError};
use crate::{
    caller_ied::report::{
        CallerIedReportEncodeLimits, CallerIedReportHeader, CallerReportOutbox,
        CallerReportOutboxBatch, CallerReportOutboxEntry, CallerReportOutboxPayload,
        encode::{GeneratedReportMembers, encode_generated_report_into},
        outbox::batch::ReportBatchSource,
    },
    data::{DataLimits, decode_data_borrowed_with_limits},
    journal::CallerJournalStore,
    server::{
        CallerMmsJournalRecord, CallerMmsLoggedWriteError, CallerMmsModel, CallerMmsModelError,
        CallerMmsReadLimits, CallerMmsWriteBuffer,
    },
    variable_access::{BorrowedAccessResult, BorrowedAlternateAccess, VariableAccessError},
};
/// Explicit data-set mapping to a complete final prepared Write candidate.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsReportMemberMapping<'a> {
    /// Sparse data-set index; increasing and unique within a segment.
    pub index: usize,
    /// Original Write member position, including repeated-parent positions.
    pub source: usize,
    /// Projection from the final parent; None means its complete value.
    pub selection: Option<BorrowedAlternateAccess<'a>>,
    /// Explicit reference when enabled by OptFlds.
    pub reference: Option<&'a str>,
    /// Explicit reason bits; trigger detection remains external.
    pub reason: Option<u8>,
}
/// One application-selected segment with candidate-derived values and original timing.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsCandidateReportPlan<'a> {
    /// Explicit class, identity, counters, OptFlds and segmentation metadata.
    pub header: CallerIedReportHeader<'a>,
    /// Ordered sparse candidate mappings.
    pub members: &'a [CallerMmsReportMemberMapping<'a>],
    /// Earliest local send time.
    pub not_before: u64,
    /// Original absolute admission deadline.
    pub deadline: u64,
}
/// Complete caller-owned context for derived report publication on a protected Write.
pub struct CallerMmsCandidatePublication<'work, 'slots, 'queue, 'plan, 'value, 'packet> {
    /// Original destination's exclusive outbox.
    pub outbox: &'work mut CallerReportOutbox<'slots, 'queue>,
    /// Explicit candidate mappings, metadata and timing; empty means no trigger.
    pub plans: &'work [CallerMmsCandidateReportPlan<'plan>],
    /// Per-mapped-value projection limits.
    pub projection: CallerMmsReadLimits,
    /// Common IEC/MMS producer limits.
    pub encoding: CallerIedReportEncodeLimits,
    /// Reusable projected-value slots, fitting the largest segment mapping.
    pub values: &'work mut [CallerMmsWriteBuffer<'value>],
    /// One complete packet scratch slot per plan.
    pub packets: &'work mut [CallerMmsWriteBuffer<'packet>],
    /// Complete data-set inclusion bitmap scratch.
    pub inclusion: &'work mut [u8],
    /// One measured length per plan.
    pub lengths: &'work mut [usize],
    /// Injected monotonic batch admission time.
    pub now: u64,
}
/// Projection, common producer or whole local publication refusal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsCandidateReportError {
    /// Short value/packet/length workspace.
    Workspace {
        /// Required element count.
        required: usize,
    },
    /// Missing original Write position.
    Source {
        /// Position in the segment mapping.
        member: usize,
        /// Rejected Write index.
        source: usize,
    },
    /// Shared selected-value refusal.
    Projection {
        /// Position in the segment mapping.
        member: usize,
        /// Original projection error.
        error: CallerMmsModelError,
    },
    /// Shared complete report producer refusal.
    Codec(VariableAccessError),
    /// Atomic journal/outbox admission refusal.
    Publication(CallerMmsPublicationError),
}
impl core::fmt::Display for CallerMmsCandidateReportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Workspace { required } => {
                write!(f, "candidate report requires {required} workspace slots")
            }
            Self::Source { member, source } => {
                write!(f, "report member {member}: unknown Write source {source}")
            }
            Self::Projection { member, error } => write!(f, "report member {member}: {error}"),
            Self::Codec(e) => e.fmt(f),
            Self::Publication(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsCandidateReportError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Projection { error, .. } => Some(error),
            Self::Codec(e) => Some(e),
            Self::Publication(e) => Some(e),
            _ => None,
        }
    }
}
#[derive(Debug)]
struct ProjectedMembers<'a, 'memory> {
    mapping: &'a [CallerMmsReportMemberMapping<'a>],
    values: &'a [CallerMmsWriteBuffer<'memory>],
    data: DataLimits,
}
impl GeneratedReportMembers for ProjectedMembers<'_, '_> {
    fn count(&self) -> usize {
        self.mapping.len()
    }
    fn index(&self, n: usize) -> usize {
        self.mapping[n].index
    }
    fn reference(&self, n: usize) -> Option<&str> {
        self.mapping[n].reference
    }
    fn reason(&self, n: usize) -> Option<&u8> {
        self.mapping[n].reason.as_ref()
    }
    fn value(&self, n: usize) -> BorrowedAccessResult<'_> {
        BorrowedAccessResult::Success(
            decode_data_borrowed_with_limits(
                self.values[n]
                    .prepared()
                    .expect("fully encoded candidate projection"),
                self.data,
            )
            .expect("validated immutable candidate projection"),
        )
    }
}
struct Packets<'a, 'memory> {
    plans: &'a [CallerMmsCandidateReportPlan<'a>],
    packets: &'a [CallerMmsWriteBuffer<'memory>],
}
impl ReportBatchSource for Packets<'_, '_> {
    fn count(&self) -> usize {
        self.plans.len()
    }
    fn entry(&self, n: usize) -> CallerReportOutboxEntry<'_> {
        CallerReportOutboxEntry {
            payload: CallerReportOutboxPayload::Encoded {
                bytes: self.packets[n]
                    .prepared()
                    .expect("fully encoded candidate report"),
                class: self.plans[n].header.class,
            },
            not_before: self.plans[n].not_before,
            deadline: self.plans[n].deadline,
        }
    }
}
impl CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_> {
    /// Project final prepared candidates and encode one report with the shared producer.
    /// Value scratch needs one slot per mapping; the bitmap fits the complete data set.
    /// Projection work/Data budgets apply per mapped value. Errors preserve the entire output
    /// PDU; scratch may change. Success preserves unused output/scratch tails. No allocator,
    /// application callback, temporary member array or second codec is used.
    /// # Errors
    /// Short workspace, absent source, projection/schema/work/Data or report grammar/PDU refusal.
    /// # Panics
    /// Only if private immutable projection/producer invariants are violated.
    #[allow(
        clippy::too_many_arguments,
        reason = "Independent projection/producer limits and caller value/bitmap/output regions remain explicit"
    )]
    pub fn encode_candidate_report_into(
        &self,
        plan: CallerMmsCandidateReportPlan<'_>,
        projection: CallerMmsReadLimits,
        encoding: CallerIedReportEncodeLimits,
        values: &mut [CallerMmsWriteBuffer<'_>],
        inclusion: &mut [u8],
        output: &mut [u8],
    ) -> Result<usize, CallerMmsCandidateReportError> {
        if values.len() < plan.members.len() {
            return Err(CallerMmsCandidateReportError::Workspace {
                required: plan.members.len(),
            });
        }
        for (member, m) in plan.members.iter().enumerate() {
            if m.source >= self.len() {
                return Err(CallerMmsCandidateReportError::Source {
                    member,
                    source: m.source,
                });
            }
        }
        for (member, (m, value)) in plan.members.iter().zip(values.iter_mut()).enumerate() {
            value.length = 0;
            value.length = self
                .encode_candidate_projection_into(m.source, m.selection, projection, value.bytes)
                .map_err(|error| CallerMmsCandidateReportError::Projection { member, error })?;
        }
        let members = ProjectedMembers {
            mapping: plan.members,
            values: &values[..plan.members.len()],
            data: projection.data,
        };
        encode_generated_report_into(plan.header, &members, inclusion, encoding, output)
            .map_err(CallerMmsCandidateReportError::Codec)
    }
    /// Encode all explicit event segments into caller packet scratch, reusing value slots.
    /// Late failure may change earlier scratch packets but publishes/queues nothing. Adopt
    /// packets only after whole-batch success. Source pointers are not retained. Mapping,
    /// RCB counters, segmentation/provenance and trigger policy remain explicit.
    /// # Errors
    /// Short packet/value/bitmap workspace or any projection/producer refusal.
    /// # Panics
    /// Only if private immutable projection/producer invariants are violated.
    pub fn encode_candidate_reports(
        &self,
        plans: &[CallerMmsCandidateReportPlan<'_>],
        projection: CallerMmsReadLimits,
        encoding: CallerIedReportEncodeLimits,
        values: &mut [CallerMmsWriteBuffer<'_>],
        packets: &mut [CallerMmsWriteBuffer<'_>],
        inclusion: &mut [u8],
    ) -> Result<usize, CallerMmsCandidateReportError> {
        if packets.len() < plans.len() {
            return Err(CallerMmsCandidateReportError::Workspace {
                required: plans.len(),
            });
        }
        for (plan, packet) in plans.iter().zip(packets.iter_mut()) {
            packet.length = 0;
            packet.length = self.encode_candidate_report_into(
                *plan,
                projection,
                encoding,
                values,
                inclusion,
                packet.bytes,
            )?;
        }
        Ok(plans.len())
    }
    /// Derive all planned report values from final candidates, then atomically publish the
    /// model, journal snapshot and complete outbox batch. No pre-encoded application packet
    /// is accepted on this path. Every Result error preserves retained participants/serials;
    /// scratch/spare bytes and valid queue clock observations can change. Empty plans commit
    /// model/journal without observing the outbox clock. No I/O or callback runs at commit.
    /// # Errors
    /// Any report projection/encoding, journal admission or whole outbox batch refusal.
    /// # Panics
    /// Only if private immutable prepared/commit invariants are violated.
    #[allow(
        clippy::too_many_arguments,
        reason = "Three stores and explicit caller packet/value/length workspaces participate without allocation"
    )]
    pub fn publish_logged_candidate_reports(
        self,
        journal: &mut CallerJournalStore<'_, '_, '_>,
        record: CallerMmsJournalRecord<'_>,
        outbox: &mut CallerReportOutbox<'_, '_>,
        plans: &[CallerMmsCandidateReportPlan<'_>],
        projection: CallerMmsReadLimits,
        encoding: CallerIedReportEncodeLimits,
        values: &mut [CallerMmsWriteBuffer<'_>],
        packets: &mut [CallerMmsWriteBuffer<'_>],
        inclusion: &mut [u8],
        lengths: &mut [usize],
        now: u64,
    ) -> Result<Option<CallerReportOutboxBatch>, CallerMmsCandidateReportError> {
        self.publish_candidate_reports(
            CallerMmsCandidatePublication {
                outbox,
                plans,
                projection,
                encoding,
                values,
                packets,
                inclusion,
                lengths,
                now,
            },
            Some((journal, record)),
        )
    }
    /// Publish a prepared model and candidate report batch with an optional journal snapshot.
    /// The caller can use independent RCB and LCB event selections: None means the journal
    /// is not observed at all, and empty plans leave the outbox and its clock untouched.
    /// All selected participants are admitted before any retained commit. A journal refusal
    /// preserves reports/model; an outbox refusal preserves journal/model. Scratch/spare bytes
    /// and valid outbox clock observations may change. No callback, allocation or I/O at commit.
    /// This is explicit local coordination, not automatic LCB retention or RCB lifecycle policy.
    /// # Errors
    /// Any report projection/encoding, selected journal admission or outbox batch refusal.
    /// # Panics
    /// Only if private immutable prepared/commit invariants are violated.
    pub fn publish_candidate_reports(
        self,
        reports: CallerMmsCandidatePublication<'_, '_, '_, '_, '_, '_>,
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<Option<CallerReportOutboxBatch>, CallerMmsCandidateReportError> {
        let CallerMmsCandidatePublication {
            outbox,
            plans,
            projection,
            encoding,
            values,
            packets,
            inclusion,
            lengths,
            now,
        } = reports;
        self.encode_candidate_reports(plans, projection, encoding, values, packets, inclusion)?;
        let pending = if let Some((journal, record)) = journal {
            CallerMmsModel::validate_record(self.variables, record).map_err(|e| {
                CallerMmsCandidateReportError::Publication(CallerMmsPublicationError::Journal(e))
            })?;
            let pairs = record
                .tags
                .iter()
                .zip(self.scratch.iter())
                .map(|(tag, value)| (*tag, value.prepared().expect("prepared parent")));
            Some(
                journal
                    .prepare_values(record.entry_id, record.time, &pairs, record.time_key)
                    .map_err(|e| {
                        CallerMmsCandidateReportError::Publication(
                            CallerMmsPublicationError::Journal(CallerMmsLoggedWriteError::Journal(
                                e,
                            )),
                        )
                    })?,
            )
        } else {
            None
        };
        let receipt = if plans.is_empty() {
            None
        } else {
            Some(
                outbox
                    .enqueue_source(&Packets { plans, packets }, &mut [], lengths, now)
                    .map_err(|e| {
                        CallerMmsCandidateReportError::Publication(
                            CallerMmsPublicationError::Reports(e),
                        )
                    })?,
            )
        };
        if let Some(pending) = pending {
            pending.commit();
        }
        self.commit();
        Ok(receipt)
    }
}
