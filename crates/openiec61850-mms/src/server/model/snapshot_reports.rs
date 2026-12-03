//! Immutable live-model snapshots share the projection/producer/atomic outbox engines.
use super::{CallerMmsModel, CallerMmsModelError, CallerMmsReadLimits, CallerMmsWriteBuffer};
use crate::{
    caller_ied::report::{
        CallerIedReportEncodeLimits, CallerIedReportHeader, CallerReportOutbox,
        CallerReportOutboxBatch, CallerReportOutboxEntry, CallerReportOutboxError,
        CallerReportOutboxPayload,
        encode::{GeneratedReportMembers, encode_generated_report_into},
        outbox::batch::ReportBatchSource,
    },
    data::{DataLimits, decode_data_borrowed_with_limits},
    variable_access::{BorrowedAccessResult, BorrowedVariableSpecification, VariableAccessError},
};
/// One explicit data-set member projected directly from a retained model.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsSnapshotMember<'a> {
    /// Sparse data-set position; the shared producer validates order and bounds.
    pub index: usize,
    /// Original scoped name and optional AlternateAccess selection.
    pub variable: BorrowedVariableSpecification<'a>,
    /// Explicit reference required when enabled by OptFlds.
    pub reference: Option<&'a str>,
}
/// One complete segment of a local model snapshot, without a model mutation.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsSnapshotReportPlan<'a> {
    /// Explicit identity/class/counters/OptFlds/segmentation metadata.
    pub header: CallerIedReportHeader<'a>,
    /// Ordered projected members; sparse segments remain supported.
    pub members: &'a [CallerMmsSnapshotMember<'a>],
    /// Common inclusion reason, validated by the existing IEC report producer.
    pub reason: u8,
    /// Earliest local admission time.
    pub not_before: u64,
    /// Original absolute local admission deadline.
    pub deadline: u64,
}
/// Complete temporary context for atomic retained-model snapshot publication.
pub struct CallerMmsSnapshotPublication<'work, 'slots, 'queue, 'plan, 'value, 'packet> {
    /// Original application's exclusively borrowed destination outbox.
    pub outbox: &'work mut CallerReportOutbox<'slots, 'queue>,
    /// Complete explicit snapshot segments.
    pub plans: &'work [CallerMmsSnapshotReportPlan<'plan>],
    /// Per-projected-value Read/Data/output/work profile.
    pub projection: CallerMmsReadLimits,
    /// Existing IEC/MMS producer limits.
    pub encoding: CallerIedReportEncodeLimits,
    /// Reusable value slots, fitting the largest segment.
    pub values: &'work mut [CallerMmsWriteBuffer<'value>],
    /// One complete packet scratch slot per plan.
    pub packets: &'work mut [CallerMmsWriteBuffer<'packet>],
    /// Full data-set inclusion bitmap scratch.
    pub inclusion: &'work mut [u8],
    /// One measured packet length per plan.
    pub lengths: &'work mut [usize],
    /// Injected monotonic batch admission time.
    pub now: u64,
}
/// Refusal before any snapshot packet becomes visible in the outbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsSnapshotReportError {
    /// Missing reusable value or packet scratch slots.
    Workspace {
        /// Required slots for the refused workspace.
        required: usize,
    },
    /// Original shared model projection failure at a segment member position.
    Projection {
        /// Position within the segment.
        member: usize,
        /// Original model/projection refusal.
        error: CallerMmsModelError,
    },
    /// Shared complete segment producer refusal.
    Codec(VariableAccessError),
    /// Atomic batch grammar, time, serial or storage refusal.
    Reports(CallerReportOutboxError),
    /// Complete logical retained-history admission; original records remain unchanged.
    History(crate::server::CallerBrcbHistoryError),
}
impl core::fmt::Display for CallerMmsSnapshotReportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Workspace { required } => {
                write!(f, "model snapshot needs {required} workspace slots")
            }
            Self::Projection { member, error } => write!(f, "snapshot member {member}: {error}"),
            Self::Codec(e) => e.fmt(f),
            Self::Reports(e) => e.fmt(f),
            Self::History(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsSnapshotReportError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Projection { error, .. } => Some(error),
            Self::Codec(e) => Some(e),
            Self::Reports(e) => Some(e),
            Self::History(e) => Some(e),
            Self::Workspace { .. } => None,
        }
    }
}
#[derive(Debug)]
struct Projected<'a, 'memory> {
    plan: CallerMmsSnapshotReportPlan<'a>,
    values: &'a [CallerMmsWriteBuffer<'memory>],
    data: DataLimits,
}
impl GeneratedReportMembers for Projected<'_, '_> {
    fn count(&self) -> usize {
        self.plan.members.len()
    }
    fn index(&self, n: usize) -> usize {
        self.plan.members[n].index
    }
    fn reference(&self, n: usize) -> Option<&str> {
        self.plan.members[n].reference
    }
    fn reason(&self, _: usize) -> Option<&u8> {
        Some(&self.plan.reason)
    }
    fn value(&self, n: usize) -> BorrowedAccessResult<'_> {
        BorrowedAccessResult::Success(
            decode_data_borrowed_with_limits(
                self.values[n]
                    .prepared()
                    .expect("fully staged snapshot projection"),
                self.data,
            )
            .expect("validated immutable snapshot projection"),
        )
    }
}
struct Packets<'a, 'memory> {
    plans: &'a [CallerMmsSnapshotReportPlan<'a>],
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
                    .expect("fully staged snapshot packet"),
                class: self.plans[n].header.class,
            },
            not_before: self.plans[n].not_before,
            deadline: self.plans[n].deadline,
        }
    }
}
impl CallerMmsModel<'_, '_, '_, '_> {
    /// Capture consecutive MMS Data values in member order using the original projections.
    /// Returns the complete required length. If output is short, it remains untouched.
    /// On success with sufficient capacity, the unused output tail is preserved.
    /// # Errors
    /// Workspace, member projection or aggregate byte budget refusal preserves output.
    pub fn snapshot_data_into(
        &self,
        members: &[CallerMmsSnapshotMember<'_>],
        projection: CallerMmsReadLimits,
        values: &mut [CallerMmsWriteBuffer<'_>],
        output: &mut [u8],
    ) -> Result<usize, CallerMmsSnapshotReportError> {
        self.stage_snapshot_values(members, projection, values)?;
        let values = &values[..members.len()];
        let required = values
            .iter()
            .try_fold(0usize, |total, value| {
                total.checked_add(value.prepared()?.len())
            })
            .filter(|&length| length <= projection.max_response_bytes)
            .ok_or(CallerMmsSnapshotReportError::Codec(
                VariableAccessError::ResourceLimitExceeded {
                    resource: "snapshot Data bytes",
                    limit: projection.max_response_bytes,
                },
            ))?;
        if output.len() >= required {
            let mut position = 0;
            for value in values.iter().filter_map(CallerMmsWriteBuffer::prepared) {
                let end = position + value.len();
                output[position..end].copy_from_slice(value);
                position = end;
            }
        }
        Ok(required)
    }

    fn stage_snapshot_values(
        &self,
        members: &[CallerMmsSnapshotMember<'_>],
        projection: CallerMmsReadLimits,
        values: &mut [CallerMmsWriteBuffer<'_>],
    ) -> Result<(), CallerMmsSnapshotReportError> {
        if values.len() < members.len() {
            return Err(CallerMmsSnapshotReportError::Workspace {
                required: members.len(),
            });
        }
        for (member, (binding, value)) in members.iter().zip(values.iter_mut()).enumerate() {
            value
                .stage(|bytes| {
                    self.encode_member_projection_into(binding.variable, projection, bytes)
                })
                .map_err(|error| CallerMmsSnapshotReportError::Projection { member, error })?;
        }
        Ok(())
    }
    /// Capture an immutable original-model snapshot as one complete logical history record,
    /// using the shared projection and generated-member producer. Plan queue timing is unused:
    /// wire segmentation/admission occurs later, from retained values. No heap or member array.
    /// # Errors
    /// Projection/work/byte quotas, value/inclusion scratch, engineering or history capacity.
    /// Refusal preserves model/history; temporary value and inclusion scratch may change.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep original model/history and explicit quotas/workspaces separately owned"
    )]
    pub fn capture_snapshot_history(
        &self,
        history: &mut crate::server::CallerBrcbReportRuntime<'_, '_>,
        plan: CallerMmsSnapshotReportPlan<'_>,
        time: &[u8; 6],
        projection: CallerMmsReadLimits,
        values: &mut [CallerMmsWriteBuffer<'_>],
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], CallerMmsSnapshotReportError> {
        self.capture_snapshot_history_provenanced(
            history, plan, *time, projection, values, inclusion, None,
        )
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Preserve original snapshot/history and sealed source provenance without implicit ownership"
    )]
    pub(in crate::server) fn capture_snapshot_history_provenanced(
        &self,
        history: &mut crate::server::CallerBrcbReportRuntime<'_, '_>,
        plan: CallerMmsSnapshotReportPlan<'_>,
        time: [u8; 6],
        projection: CallerMmsReadLimits,
        values: &mut [CallerMmsWriteBuffer<'_>],
        inclusion: &mut [u8],
        provenance: Option<crate::server::CallerMmsReportProvenance>,
    ) -> Result<[u8; 8], CallerMmsSnapshotReportError> {
        self.stage_snapshot_values(plan.members, projection, values)?;
        history
            .append_generated_provenanced(
                plan.header,
                time,
                &Projected {
                    plan,
                    values: &values[..plan.members.len()],
                    data: projection.data,
                },
                inclusion,
                provenance,
            )
            .map_err(CallerMmsSnapshotReportError::History)
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Original snapshot, history and independent staging buffers remain explicit"
    )]
    pub(in crate::server) fn prepare_snapshot_history<'turn, 'slots, 'memory, 'packet>(
        &self,
        history: &'turn mut crate::server::CallerBrcbReportRuntime<'slots, 'memory>,
        plan: CallerMmsSnapshotReportPlan<'_>,
        time: [u8; 6],
        projection: CallerMmsReadLimits,
        values: &mut [CallerMmsWriteBuffer<'_>],
        inclusion: &mut [u8],
        provenance: Option<crate::server::CallerMmsReportProvenance>,
        packet: &'packet mut [u8],
    ) -> Result<
        crate::server::brcb_history::PreparedAppend<'turn, 'slots, 'memory, 'packet>,
        CallerMmsSnapshotReportError,
    > {
        self.stage_snapshot_values(plan.members, projection, values)?;
        history
            .prepare_append_generated(
                plan.header,
                time,
                &Projected {
                    plan,
                    values: &values[..plan.members.len()],
                    data: projection.data,
                },
                inclusion,
                provenance,
                packet,
            )
            .map_err(CallerMmsSnapshotReportError::History)
    }
    /// Project retained model members and encode one complete report without staging a Write.
    /// Uses the common Read projection and sealed IEC/MMS producer. Errors preserve the entire
    /// output PDU; scratch may change. No allocation, policy callback or I/O is performed.
    /// # Errors
    /// Short value/bitmap/output workspace, model projection or shared producer refusal.
    /// # Panics
    /// Only if private immutable staged-value invariants are violated.
    pub fn encode_snapshot_report_into(
        &self,
        plan: CallerMmsSnapshotReportPlan<'_>,
        projection: CallerMmsReadLimits,
        encoding: CallerIedReportEncodeLimits,
        values: &mut [CallerMmsWriteBuffer<'_>],
        inclusion: &mut [u8],
        output: &mut [u8],
    ) -> Result<usize, CallerMmsSnapshotReportError> {
        self.stage_snapshot_values(plan.members, projection, values)?;
        encode_generated_report_into(
            plan.header,
            &Projected {
                plan,
                values: &values[..plan.members.len()],
                data: projection.data,
            },
            inclusion,
            encoding,
            output,
        )
        .map_err(CallerMmsSnapshotReportError::Codec)
    }
    /// Freeze and atomically enqueue all retained-model snapshot segments without a Write.
    /// The immutable model borrow covers every projection and packet admission. Late refusal
    /// preserves retained model/outbox bytes and serials; temporary/spare buffers and valid
    /// queue clock observations may change. Empty plans do not observe the outbox clock.
    /// Destination authorization, RCB ownership/history and segmentation remain explicit.
    /// # Errors
    /// Any projection/producer, packet/value workspace or atomic outbox batch refusal.
    /// # Panics
    /// Only if private immutable staging invariants are violated.
    pub fn publish_snapshot_reports(
        &self,
        publication: CallerMmsSnapshotPublication<'_, '_, '_, '_, '_, '_>,
    ) -> Result<Option<CallerReportOutboxBatch>, CallerMmsSnapshotReportError> {
        let CallerMmsSnapshotPublication {
            outbox,
            plans,
            projection,
            encoding,
            values,
            packets,
            inclusion,
            lengths,
            now,
        } = publication;
        if packets.len() < plans.len() {
            return Err(CallerMmsSnapshotReportError::Workspace {
                required: plans.len(),
            });
        }
        for (plan, packet) in plans.iter().zip(packets.iter_mut()) {
            packet.stage(|bytes| {
                self.encode_snapshot_report_into(
                    *plan, projection, encoding, values, inclusion, bytes,
                )
            })?;
        }
        if plans.is_empty() {
            return Ok(None);
        }
        outbox
            .enqueue_source(&Packets { plans, packets }, &mut [], lengths, now)
            .map(Some)
            .map_err(CallerMmsSnapshotReportError::Reports)
    }
}
