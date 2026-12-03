//! Read-only provenance retained only by a successfully observed projection.
use crate::{
    client::MmsClientState,
    ied::{
        ClientIdentity, IedClient,
        scl_inputs::{SclReportInputs, SclReportReference},
    },
};
use alloc::{boxed::Box, string::String};
use openiec61850_platform::ByteStream;

/// Original client and expected source whose ConfRev/membership bracketed all type reads.
/// This is historical observation, not a remote lock or freshness guarantee.
/// Only report_binding() records actual RCB.DatSet/RptID observations; ordinary schema
/// observation does not infer them from expected identities.
pub struct InputProjectionAdmission {
    identity: ClientIdentity<()>,
    association: ClientIdentity<()>,
    reference: SclReportReference,
    data_set: String,
    revision: u32,
    binding: Option<Box<ObservedReportBinding>>,
}
/// Decoded actual RCB.DatSet/RptID from a completed comparison. When retained in a projection
/// admission, both preflights bracketed all member type reads; a standalone preflight records
/// only its own reads. Neither grants an atomic remote engineering snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedReportBinding {
    data_set: String,
    report_id: String,
}
impl ObservedReportBinding {
    pub(crate) fn new(data_set: String, report_id: String) -> Self {
        Self {
            data_set,
            report_id,
        }
    }
    /// Exact decoded current RCB.DatSet value from the completed observation.
    pub fn data_set(&self) -> &str {
        &self.data_set
    }
    /// Exact decoded current RCB.RptID value from the completed observation.
    pub fn report_id(&self) -> &str {
        &self.report_id
    }
}
impl InputProjectionAdmission {
    pub(crate) fn new(
        identity: ClientIdentity<()>,
        association: ClientIdentity<()>,
        plan: &SclReportInputs,
        binding: Option<ObservedReportBinding>,
    ) -> Self {
        Self {
            identity,
            association,
            reference: plan.reference().clone(),
            data_set: plan.data_set().into(),
            revision: plan.configuration_revision(),
            binding: binding.map(Box::new),
        }
    }
    /// Exact resolved RCB address, including the explicitly selected indexed instance.
    pub fn reference(&self) -> &SclReportReference {
        &self.reference
    }
    /// Expected DataSet whose complete ordered membership was observed before and after types.
    pub fn data_set(&self) -> &str {
        &self.data_set
    }
    /// ConfRev matched in every bracketing observation.
    pub fn configuration_revision(&self) -> u32 {
        self.revision
    }
    /// Some only for the explicit live report-binding observation mode.
    pub fn report_binding(&self) -> Option<&ObservedReportBinding> {
        self.binding.as_deref()
    }
    /// Whether the original IedClient still owns a Ready association. No I/O or freshness check.
    /// Replacing the low-level MMS client through mms_mut invalidates this admission.
    /// A new/reconnected IedClient always requires a new observation, even for the same address.
    pub fn matches_client<S: ByteStream>(&self, client: &IedClient<S>) -> bool {
        ClientIdentity::ptr_eq(&self.identity, &client.control_identity)
            && ClientIdentity::ptr_eq(&self.association, &client.client.identity)
            && client.state() == MmsClientState::Ready
    }
}
