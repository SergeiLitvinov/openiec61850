//! Physical batches can originate only in the original guarded stream callback.
use super::super::{SclMulticastDelivery, SclMulticastStreamError};
use super::{
    ByteStream, EthernetPort, IedClient, OperationStop, SclMulticastStream,
    SclMulticastStreamState, SclPhysicalBinding, SclPhysicalState, Vec,
};
use openiec61850_mms::{
    data::BorrowedData,
    iec_values::measurement::{self, Assessment},
    variable_access::information_report::OwnedInformationReport,
};
use openiec61850_platform::OperationContext;
/// Exact transport metadata, independent of selected value UTC/Quality.
#[derive(Clone, Copy, Debug)]
pub struct SclPhysicalMetadata {
    /// 1 GOOSE,2 SV.
    pub kind: u32,
    /// Explicit caller ingress classification; not proof of interface authenticity.
    pub ingress: super::SclPhysicalIngress,
    /// Original stNum or smpCnt.
    pub count: u32,
    /// Original GOOSE sqNum,zero for SV.
    pub sequence_number: u32,
    /// Exact original admitted ConfRev, not a new MMS observation.
    pub configuration_revision: u32,
    /// Original GOOSE TAL,zero for SV.
    pub time_allowed_to_live_ms: u32,
    /// bit0 simulation,bit1 commissioning.
    pub flags: u32,
    /// GOOSE event timestamp or optional SV RefrTm; never substituted for a value Timestamp.
    pub packet_time: Option<[u8; 8]>,
    /// Independent original SV synchronization, absent for GOOSE.
    pub sample_sync: Option<u8>,
}
/// Complete atomic delivery. Every assessment/definition has explicit caller mapping origin.
pub enum SclPhysicalDelivery<'a> {
    /// Guarded live callback evidence; retained copies require a fresh receipt state check and
    /// never acquire authority for unrelated historical PCAP frames or future associations.
    Measurements {
        /// Original packet metadata.
        metadata: SclPhysicalMetadata,
        /// One complete result per frozen definition, including negative assessment states.
        assessments: Vec<Assessment>,
        /// Cloneable original owner/schema/association receipt; definitions remain historical.
        receipt: &'a SclPhysicalBinding,
    },
    /// GOOSE expiry revokes this binding; raw stream can be explicitly rebound after recovery.
    Expired,
    /// Original bounded MMS report; backpressure preserves the existing stream's pending report.
    InformationReport(&'a OwnedInformationReport),
}
/// Common original-stream and physical-boundary failures.
#[derive(Debug)]
pub enum SclPhysicalPollError<M, P> {
    /// Original guarded stream error, with its own transport/type category.
    Stream(SclMulticastStreamError<M, P>),
    /// No physical callback or further I/O is admitted under this state.
    State(SclPhysicalState),
    /// Common cancellation/deadline prevented complete physical publication.
    Stopped(OperationStop),
    /// Aggregate batch work/byte/row bound, before I/O/publication.
    Limit,
    /// Frozen mapping no longer describes the received selected rows; no partial callback.
    Projection,
}
impl SclPhysicalBinding {
    /// Check original owners, poll the same stream, and stage a complete physical assessment batch.
    /// Only actual guarded deliveries are accepted; no raw/historical-values admission API exists.
    /// Physical metadata remains explicit-only; source identity does not verify CDC/units/phase.
    /// User callback refusal preserves subscriber counters. Cancellation/limits/refusal publish
    /// no prefix; an already admitted callback may finish during concurrent owner retirement.
    /// # Errors
    /// Owner/schema/association, common stop/quota, original stream or scalar projection refusal.
    #[allow(
        clippy::too_many_lines,
        reason = "one guarded transaction stages every row before the sole user measurement callback"
    )]
    pub fn poll<S: ByteStream, P: EthernetPort>(
        &self,
        stream: &mut SclMulticastStream<P>,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        mut deliver: impl FnMut(SclPhysicalDelivery<'_>) -> bool,
    ) -> Result<bool, SclPhysicalPollError<S::Error, P::Error>> {
        let state = self.state(stream, client);
        if state != SclPhysicalState::Active {
            return Err(SclPhysicalPollError::State(state));
        }
        context
            .checkpoint()
            .map_err(SclPhysicalPollError::Stopped)?;
        let definitions = self.definitions();
        let limits = self.bound.mapping.limits;
        let bytes = definitions
            .len()
            .saturating_mul(core::mem::size_of::<Assessment>());
        if definitions.len() > limits.max_measurements
            || bytes > limits.max_bytes
            || bytes.saturating_add(definitions.len().saturating_mul(256)) > limits.max_work_units
        {
            return Err(SclPhysicalPollError::Limit);
        }
        let mut failure = None;
        let result = stream.poll(client, context, |delivery| {
            if !self.owners_current() {
                failure = Some(SclPhysicalPollError::State(self.owner_state()));
                return false;
            }
            let (metadata, values) = match delivery {
                SclMulticastDelivery::InformationReport(report) => {
                    return deliver(SclPhysicalDelivery::InformationReport(report));
                }
                SclMulticastDelivery::Expired => {
                    self.revoke();
                    return deliver(SclPhysicalDelivery::Expired);
                }
                SclMulticastDelivery::Goose { pdu, values, .. } => (
                    SclPhysicalMetadata {
                        kind: 1,
                        ingress: self.bound.ingress,
                        count: pdu.state_number,
                        sequence_number: pdu.sequence_number,
                        configuration_revision: pdu.configuration_revision,
                        time_allowed_to_live_ms: pdu.time_allowed_to_live_ms,
                        flags: u32::from(pdu.simulation)
                            | (u32::from(pdu.needs_commissioning) << 1),
                        packet_time: Some(*pdu.timestamp),
                        sample_sync: None,
                    },
                    Values::Goose(values),
                ),
                SclMulticastDelivery::Sample { asdu, values, .. } => (
                    SclPhysicalMetadata {
                        kind: 2,
                        ingress: self.bound.ingress,
                        count: u32::from(asdu.sample_count),
                        sequence_number: 0,
                        configuration_revision: asdu.configuration_revision,
                        time_allowed_to_live_ms: 0,
                        flags: 0,
                        packet_time: asdu.reference_time.copied(),
                        sample_sync: Some(asdu.synchronization.code()),
                    },
                    Values::Sample(values),
                ),
            };
            let mut assessments = Vec::with_capacity(definitions.len());
            for definition in definitions {
                if let Err(stop) = context.checkpoint() {
                    failure = Some(SclPhysicalPollError::Stopped(stop));
                    return false;
                }
                let Some(value) = values.get(definition.value.row) else {
                    failure = Some(SclPhysicalPollError::Projection);
                    return false;
                };
                let quality = definition.quality.and_then(|role| values.get(role.row));
                let utc = definition.utc.and_then(|role| values.get(role.row));
                if (definition.quality.is_some() && quality.is_none())
                    || (definition.utc.is_some() && utc.is_none())
                {
                    failure = Some(SclPhysicalPollError::Projection);
                    return false;
                }
                let Ok(assessment) = measurement::assess(
                    measurement::Input {
                        value,
                        quality,
                        utc,
                        sample_sync: metadata.sample_sync,
                    },
                    definition.mapping,
                    definition.policy,
                ) else {
                    failure = Some(SclPhysicalPollError::Projection);
                    return false;
                };
                assessments.push(assessment);
            }
            if let Err(stop) = context.checkpoint() {
                failure = Some(SclPhysicalPollError::Stopped(stop));
                return false;
            }
            if !self.owners_current() {
                failure = Some(SclPhysicalPollError::State(self.owner_state()));
                return false;
            }
            deliver(SclPhysicalDelivery::Measurements {
                metadata,
                assessments,
                receipt: self,
            })
        });
        if let Some(failure) = failure {
            return Err(failure);
        }
        match result {
            Ok(progress) => Ok(progress),
            Err(error) => {
                if !matches!(
                    &error,
                    SclMulticastStreamError::Stopped(_) | SclMulticastStreamError::Runtime(_)
                ) || stream.state(client) == SclMulticastStreamState::Invalidated
                {
                    self.revoke();
                }
                Err(SclPhysicalPollError::Stream(error))
            }
        }
    }
    fn owner_state(&self) -> SclPhysicalState {
        if self.bound.mapping.retired.get() {
            SclPhysicalState::MappingRetired
        } else if self.bound.mapping.source.retired.get() {
            SclPhysicalState::SourceRetired
        } else {
            SclPhysicalState::Revoked
        }
    }
}
enum Values<'a> {
    Goose(Vec<BorrowedData<'a>>),
    Sample(Vec<openiec61850_mms::runner::OwnedData>),
}
impl Values<'_> {
    fn get(&self, index: usize) -> Option<BorrowedData<'_>> {
        match self {
            Self::Goose(values) => values.get(index).copied(),
            Self::Sample(values) => values
                .get(index)
                .map(openiec61850_mms::runner::OwnedData::borrow_data),
        }
    }
}
