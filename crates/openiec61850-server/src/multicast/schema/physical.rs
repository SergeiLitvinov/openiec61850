//! Explicit-only physical mapping over the original frozen SCL and guarded schema stream.
use super::{
    Prepared, Retired, SclMulticastSchemaSource, SclMulticastStream, SclMulticastStreamState,
    Shared,
};
use alloc::vec::Vec;
use openiec61850_mms::{
    iec_values::measurement::{Mapping, Policy},
    ied::IedClient,
};
use openiec61850_platform::{ByteStream, EthernetPort, OperationStop};
use openiec61850_scl::{
    SourceSpan,
    engineering::{EngineeringError, EngineeringWork},
};
mod parameters;
mod paths;
pub use paths::{SclPhysicalPathParameter, SclPhysicalPathProvenance};
mod poll;
mod provenance;
pub use parameters::{
    SclPhysicalParameter, SclPhysicalParameterField, SclPhysicalParameterProvenance,
};
pub use poll::{SclPhysicalDelivery, SclPhysicalMetadata, SclPhysicalPollError};

/// Opaque selected ExtRef identity bound to its actual immutable SCL owner.
#[derive(Clone)]
pub struct SclPhysicalRole {
    source: Shared<Prepared>,
    row: usize,
}
/// Explicit roles and caller metadata. Source nodes prove declaration identity, not physical meaning.
#[derive(Clone)]
pub struct SclPhysicalSpec {
    /// Explicit numeric source; scalar or explicitly selected path-array element.
    pub value: SclPhysicalRole,
    /// Explicit Quality source, or unavailable. No adjacent-field inference.
    pub quality: Option<SclPhysicalRole>,
    /// Explicit value Timestamp source, or unavailable. Never defaults to packet event time.
    pub utc: Option<SclPhysicalRole>,
    /// Explicit caller unit/base/scale/offset/direction, never an inferred normative CDC mapping.
    pub mapping: Mapping,
    /// Separate explicit Quality/UTC/sample-sync applicability.
    pub policy: Policy,
}
/// Original declaration evidence. IDs are local to mapping.document(), not a reparsed source.
#[derive(Clone, Copy, Debug)]
pub struct SclPhysicalRoleProvenance {
    /// Original selected ExtRef node and source span.
    pub ext_ref: usize,
    /// Original ExtRef complete range.
    pub ext_ref_span: SourceSpan,
    /// Original publisher FCDA node.
    pub fcda: usize,
    /// Original FCDA complete range.
    pub fcda_span: SourceSpan,
    /// Original source LN/LN0.
    pub logical_node: usize,
    /// Original terminal DA/BDA declaration.
    pub declaration: usize,
    /// Original terminal declaration complete range.
    pub declaration_span: SourceSpan,
    /// Original DA declaring inherited FC.
    pub fc_source: usize,
    /// Original referenced template, when applicable.
    pub referenced_type: Option<usize>,
    /// Original DataSet index.
    pub data_set: usize,
    /// Original ordered publisher member index.
    pub member: usize,
    /// Original selected array cardinality, zero for scalar.
    pub array_count: u32,
    /// Explicit selected terminal array index, if any.
    pub array_index: Option<u32>,
    pub(super) row: usize,
}
/// One frozen caller-origin measurement definition with original SCL evidence for each role.
#[derive(Clone, Copy, Debug)]
pub struct SclPhysicalDefinition {
    /// Exact original numeric-role declaration evidence.
    pub value: SclPhysicalRoleProvenance,
    /// Exact original Quality declaration evidence when selected.
    pub quality: Option<SclPhysicalRoleProvenance>,
    /// Exact original Timestamp declaration evidence when selected.
    pub utc: Option<SclPhysicalRoleProvenance>,
    /// Caller metadata with explicitly recorded SCL overrides available through parameters().
    pub mapping: Mapping,
    /// Frozen explicit applicability rules.
    pub policy: Policy,
}
/// Mapping retention and per-delivery assessment bounds. Parser/type passes have their existing
/// default bounded profiles and share the caller work budget during preparation.
#[derive(Clone, Copy, Debug)]
pub struct SclPhysicalLimits {
    /// Maximum frozen measurement rows, nonzero.
    pub max_measurements: usize,
    /// Logical mapping/provenance staging and batch byte bound; shared source/allocator spare excluded.
    pub max_bytes: usize,
    /// Conservative per-batch scalar/row/copy work admission, nonzero; no hard realtime claim.
    pub max_work_units: usize,
}
impl Default for SclPhysicalLimits {
    fn default() -> Self {
        Self {
            max_measurements: 1024,
            max_bytes: 16 * 1024 * 1024,
            max_work_units: 16 * 1024 * 1024,
        }
    }
}
/// Typed whole-operation refusal. No partial mapping/binding is returned.
#[derive(Debug)]
pub enum SclPhysicalError {
    /// Invalid caller configuration/role ID.
    Argument(&'static str),
    /// Role belongs to a distinct source owner, even with identical XML.
    ForeignRole,
    /// Source/mapping/binding already retired.
    Retired,
    /// Local retention/row/work bound.
    Limit,
    /// Unsupported role representation or unselected array scope.
    Unsupported(usize),
    /// One declaration was assigned incompatible value/q/t roles.
    Conflict(usize),
    /// Existing shared SCL original/type/path refusal, including cancellation/quota.
    Engineering(EngineeringError),
    /// Caller operation stopped.
    Stopped(OperationStop),
}
impl core::fmt::Display for SclPhysicalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "physical mapping: {self:?}")
    }
}
impl core::error::Error for SclPhysicalError {}
impl From<EngineeringError> for SclPhysicalError {
    fn from(value: EngineeringError) -> Self {
        Self::Engineering(value)
    }
}
struct Map {
    source: Shared<Prepared>,
    definitions: Vec<SclPhysicalDefinition>,
    parameters: Vec<SclPhysicalParameterProvenance>,
    parameter_paths: Vec<SclPhysicalPathProvenance>,
    retired: Retired,
    limits: SclPhysicalLimits,
}
/// Sole mapping owner. Drop/retire irrevocably revokes all its bindings; historical metadata survives.
pub struct SclPhysicalMapping {
    data: Shared<Map>,
}
/// Explicit caller classification; it is not authentication of a physical interface.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SclPhysicalIngress {
    /// No origin assertion: physical binding is refused.
    Unspecified = 0,
    /// Caller declares current ingress; schema/owners still require their independent guards.
    CallerDeclaredCurrent = 1,
    /// Historical replay/PCAP inspection: no new current physical binding is granted.
    Historical = 2,
}
struct Bound {
    ingress: SclPhysicalIngress,
    mapping: Shared<Map>,
    stream: Shared<()>,
    retired: Retired,
}
/// Unforgeable physical binding/receipt for exactly one stream/schema/association and mapping owner.
/// Clone retains the same revocation state; historical metadata never grants current applicability.
#[derive(Clone)]
pub struct SclPhysicalBinding {
    bound: Shared<Bound>,
}
/// Applicability for a caller-controlled boundary. Wrong-owner checks do not consume the right owner.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SclPhysicalState {
    /// Original mapping/source/stream and idle association remain locally applicable.
    Active = 1,
    /// Supplied stream is not the bound stream/schema/association witness.
    ForeignStream = 2,
    /// Supplied client is not the original IED owner.
    ForeignClient = 3,
    /// Mapping owner retired/dropped.
    MappingRetired = 4,
    /// Model source retired/dropped.
    SourceRetired = 5,
    /// Same stream has changed/lost/busy association or was irreversibly invalidated.
    StreamChanged = 6,
    /// Explicitly revoked, expired, or previously detected same-owner failure.
    Revoked = 7,
}
impl SclMulticastSchemaSource {
    /// Prepare FCDA and explicit original ObjRef numeric parameters together, including
    /// parameters that are not DataSet members. Both paths share original source/instance
    /// resolution and the same immutable mapping owner. No conventional path/unit is inferred.
    /// # Errors
    /// Original preparation errors, ambiguous/unsupported paths, cross-LN sources, duplicate
    /// destinations, byte/work/cancellation or numeric-policy refusal; no partial publication.
    pub fn prepare_physical_mapping_with_parameter_paths(
        &self,
        specs: &[SclPhysicalSpec],
        parameters: &[SclPhysicalParameter<'_>],
        paths: &[SclPhysicalPathParameter<'_>],
        limits: SclPhysicalLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<SclPhysicalMapping, SclPhysicalError> {
        provenance::prepare_sources(self, specs, parameters, paths, limits, work)
    }
    /// Freeze explicit numeric SCL parameters into the original physical mapping owner.
    /// Parameters select original FCDA nodes in this source; no CDC/unit meaning is inferred.
    /// # Errors
    /// Original preparation errors, duplicate fields, cross-LN sources or invalid numeric metadata.
    pub fn prepare_physical_mapping_with_parameters(
        &self,
        specs: &[SclPhysicalSpec],
        parameters: &[SclPhysicalParameter<'_>],
        limits: SclPhysicalLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<SclPhysicalMapping, SclPhysicalError> {
        provenance::prepare_parameters(self, specs, parameters, limits, work)
    }
    /// Select an original ExtRef already included in this frozen publisher projection.
    /// # Errors
    /// Retired owner, foreign/absent/duplicate original node, work/cancellation refusal.
    pub fn physical_role(
        &self,
        ext_ref: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<SclPhysicalRole, SclPhysicalError> {
        if !self.is_current() {
            return Err(SclPhysicalError::Retired);
        }
        let mut found = None;
        for (row, input) in self.prepared.plan.inputs().iter().enumerate() {
            let node = &self.prepared.document.nodes
                [self.prepared.document.inputs[input.input.input].node];
            work.checkpoint(node.opening, 1)?;
            if self.prepared.document.inputs[input.input.input].node == ext_ref
                && found.replace(row).is_some()
            {
                return Err(SclPhysicalError::Argument("duplicate selected ExtRef"));
            }
        }
        let row = found.ok_or(SclPhysicalError::Argument(
            "ExtRef is not selected in source",
        ))?;
        Ok(SclPhysicalRole {
            source: self.prepared.clone(),
            row,
        })
    }
    /// Freeze explicit roles/metadata and recover their original declaration evidence with the
    /// shared native inspection/path engine. This does not perform I/O or grant live admission.
    /// # Errors
    /// Source/role/config/type/provenance, quota/cancel refusal; no partial owner is published.
    pub fn prepare_physical_mapping(
        &self,
        specs: &[SclPhysicalSpec],
        limits: SclPhysicalLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<SclPhysicalMapping, SclPhysicalError> {
        provenance::prepare(self, specs, limits, work)
    }
}
impl SclPhysicalMapping {
    /// Frozen caller-selected ObjRef/AP scopes for parameters with fcda=usize::MAX.
    /// Each row identifies its position in parameters(); paths remain historical after retirement.
    pub fn parameter_paths(&self) -> &[SclPhysicalPathProvenance] {
        &self.data.parameter_paths
    }
    /// Historical numeric SCL origins, retained by the same revocable mapping owner.
    pub fn parameters(&self) -> &[SclPhysicalParameterProvenance] {
        &self.data.parameters
    }
    /// Frozen retention/batch/work admission limits.
    pub fn limits(&self) -> SclPhysicalLimits {
        self.data.limits
    }
    /// Frozen original graph, retained for historical provenance even after source retirement.
    pub fn document(&self) -> &openiec61850_scl::engineering::EngineeringDocument {
        &self.data.source.document
    }
    /// Complete frozen definitions; parameters() identifies SCL-sourced numeric overrides.
    pub fn definitions(&self) -> &[SclPhysicalDefinition] {
        &self.data.definitions
    }
    /// Frozen selected input paths, including every explicit intermediate/terminal array choice.
    /// The original ExtRef index links each row to definitions through document().inputs.
    /// Retained paths remain historical after source/mapping retirement; no I/O or new admission.
    pub fn inputs(&self) -> &[openiec61850_scl::engineering::PublisherBinding] {
        self.data.source.plan.inputs()
    }
    /// Exact original ConfRev, not a new observation of a peer.
    pub fn configuration_revision(&self) -> u32 {
        self.data.source.plan.configuration_revision()
    }
    /// Irrevocably revoke mapping bindings. A replacement mapping needs a new bind.
    pub fn retire(&self) {
        self.data.retired.set();
    }
    /// Whether both sole model and mapping owners are still active.
    pub fn is_current(&self) -> bool {
        !self.data.retired.get() && !self.data.source.retired.get()
    }
    /// Bind exactly this owner to an existing guarded stream's schema/association witness.
    /// No supplied raw values, historical capture or caller schema can create this binding.
    /// # Errors
    /// Foreign source/stream/client, stale owner/association or caller stop.
    pub fn bind<S: ByteStream, P: EthernetPort>(
        &self,
        stream: &SclMulticastStream<P>,
        client: &IedClient<S>,
        ingress: SclPhysicalIngress,
        context: openiec61850_platform::OperationContext<'_>,
    ) -> Result<SclPhysicalBinding, SclPhysicalError> {
        if ingress != SclPhysicalIngress::CallerDeclaredCurrent {
            return Err(SclPhysicalError::Unsupported(usize::MAX));
        }
        context.checkpoint().map_err(SclPhysicalError::Stopped)?;
        if !self.is_current() {
            return Err(SclPhysicalError::Retired);
        }
        if !Shared::ptr_eq(&self.data.source, &stream.admission().source) {
            return Err(SclPhysicalError::ForeignRole);
        }
        if stream.state(client) != SclMulticastStreamState::Active {
            return Err(SclPhysicalError::Argument(
                "original active stream/client required",
            ));
        }
        let binding = SclPhysicalBinding {
            bound: Shared::new(Bound {
                ingress,
                mapping: self.data.clone(),
                stream: stream.identity.clone(),
                retired: Retired::new(),
            }),
        };
        context.checkpoint().map_err(SclPhysicalError::Stopped)?;
        if binding.state(stream, client) != SclPhysicalState::Active {
            return Err(SclPhysicalError::Retired);
        }
        Ok(binding)
    }
}
impl Drop for SclPhysicalMapping {
    fn drop(&mut self) {
        self.retire();
    }
}
impl SclPhysicalBinding {
    /// Historical original ObjRef selections retained by the same mapping/stream receipt.
    pub fn parameter_paths(&self) -> &[SclPhysicalPathProvenance] {
        &self.bound.mapping.parameter_paths
    }
    /// Historical numeric parameter origins retained with this exact mapping/stream receipt.
    pub fn parameters(&self) -> &[SclPhysicalParameterProvenance] {
        &self.bound.mapping.parameters
    }
    /// Frozen caller-origin classification; never independent interface authentication.
    pub fn ingress(&self) -> SclPhysicalIngress {
        self.bound.ingress
    }
    /// Historical original strict graph for the bound model owner; not a new source admission.
    pub fn document(&self) -> &openiec61850_scl::engineering::EngineeringDocument {
        &self.bound.mapping.source.document
    }
    /// Frozen original selected paths, retained with all explicit array choices after revocation.
    /// These are historical engineering evidence, not a replacement source/schema admission.
    pub fn inputs(&self) -> &[openiec61850_scl::engineering::PublisherBinding] {
        self.bound.mapping.source.plan.inputs()
    }
    /// Original immutable publisher ConfRev witnessed by this stream's structural admission.
    pub fn configuration_revision(&self) -> u32 {
        self.bound.mapping.source.plan.configuration_revision()
    }
    /// Historical ordered definitions; parameters() retains any explicit SCL numeric origins.
    pub fn definitions(&self) -> &[SclPhysicalDefinition] {
        &self.bound.mapping.definitions
    }
    /// Explicit irreversible receipt revocation; no I/O.
    pub fn revoke(&self) {
        self.bound.retired.set();
    }
    /// Local owner prerequisite only; use state with the original stream/client for applicability.
    pub fn owners_current(&self) -> bool {
        !self.bound.retired.get()
            && !self.bound.mapping.retired.get()
            && !self.bound.mapping.source.retired.get()
    }
    /// Check exact owner witnesses without I/O. Same-owner invalidation is remembered forever;
    /// wrong stream/client arguments never invalidate the correctly bound stream.
    pub fn state<S: ByteStream, P: EthernetPort>(
        &self,
        stream: &SclMulticastStream<P>,
        client: &IedClient<S>,
    ) -> SclPhysicalState {
        if self.bound.mapping.retired.get() {
            return SclPhysicalState::MappingRetired;
        }
        if self.bound.mapping.source.retired.get() {
            return SclPhysicalState::SourceRetired;
        }
        if !Shared::ptr_eq(&self.bound.stream, &stream.identity) {
            return SclPhysicalState::ForeignStream;
        }
        if self.bound.retired.get() {
            return SclPhysicalState::Revoked;
        }
        match stream.state(client) {
            SclMulticastStreamState::ForeignClient => SclPhysicalState::ForeignClient,
            SclMulticastStreamState::Invalidated => {
                self.revoke();
                SclPhysicalState::StreamChanged
            }
            SclMulticastStreamState::Active => SclPhysicalState::Active,
        }
    }
}
