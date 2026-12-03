//! Immutable engineering ownership and source-qualified multicast schema observation.
mod application;
mod group;
mod physical;
use super::{ControlBlockKind, EngineeringDocument, MulticastError, SclMulticastInputs};
use alloc::boxed::Box;
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Shared;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc as Shared;
pub use application::{
    SclGooseStreamOptions, SclMulticastDelivery, SclMulticastStream, SclMulticastStreamError,
    SclMulticastStreamState, SclSampleStreamOptions,
};
#[cfg(not(target_has_atomic = "8"))]
use core::cell::Cell;
#[cfg(target_has_atomic = "8")]
use core::sync::atomic::{AtomicBool, Ordering};
pub use group::*;
use openiec61850_mms::ied::{
    DataSetReference, IedClient, IedError,
    multicast_schema::{
        MulticastControlProfile, MulticastControlReference, MulticastSchemaEvent,
        MulticastSchemaExpectation, MulticastSchemaSnapshot, ObservedMulticastSchemas,
    },
    schema_snapshot::SchemaSnapshotLimits,
    scl_members::{SclDataSetMembership, SclPlanError},
    scl_values::{
        InputProjectionLimits, InputValueProjection, ProjectionDiagnostic as D,
        ProjectionReason as R, ProjectionStage as Stage,
    },
};
use openiec61850_platform::{ByteStream, OperationContext};
use openiec61850_scl::{
    engineering::{InputArraySelection, InputPathArraySelection, PublisherBindingLimits},
    version::CompatibilityPolicy,
};
pub use physical::*;

struct Retired {
    #[cfg(target_has_atomic = "8")]
    value: AtomicBool,
    #[cfg(not(target_has_atomic = "8"))]
    value: Cell<bool>,
}
impl Retired {
    fn new() -> Self {
        Self {
            #[cfg(target_has_atomic = "8")]
            value: AtomicBool::new(false),
            #[cfg(not(target_has_atomic = "8"))]
            value: Cell::new(false),
        }
    }
    fn get(&self) -> bool {
        #[cfg(target_has_atomic = "8")]
        {
            self.value.load(Ordering::Acquire)
        }
        #[cfg(not(target_has_atomic = "8"))]
        {
            self.value.get()
        }
    }
    fn set(&self) {
        #[cfg(target_has_atomic = "8")]
        self.value.store(true, Ordering::Release);
        #[cfg(not(target_has_atomic = "8"))]
        self.value.set(true);
    }
}
struct Prepared {
    document: EngineeringDocument,
    plan: SclMulticastInputs,
    membership: SclDataSetMembership,
    reference: MulticastControlReference,
    expected: MulticastSchemaExpectation,
    retired: Retired,
}
impl Prepared {
    fn retire_on_mismatch(&self, diagnostic: &D) {
        if matches!(
            diagnostic.reason,
            R::RevisionMismatch
                | R::DataSetMismatch
                | R::ControlIdentityMismatch
                | R::MemberCountMismatch
                | R::MemberMismatch
                | R::SchemaMismatch
                | R::ArrayCardinality
                | R::ComponentMissing
                | R::ComponentAmbiguous
                | R::Unsupported
                | R::PeerAccess
                | R::PeerService
                | R::PeerReject
                | R::Protocol
        ) {
            self.retired.set();
        }
    }
}
/// Sole owner of an immutable engineering source. This consumes the actual graph, preventing
/// later mutation through the original owner. Explicit retirement and owner Drop invalidate
/// pending/completed admissions; historical observations remain readable.
/// A new source, even with identical contents, has distinct identity and requires new observation.
pub struct SclMulticastSchemaSource {
    prepared: Shared<Prepared>,
}
fn plan_error(error: SclPlanError) -> MulticastError {
    match error {
        SclPlanError::Engineering(error) => MulticastError::Engineering(error),
        SclPlanError::Configuration(message) => MulticastError::Configuration(message),
        SclPlanError::Resource(message) => MulticastError::Resource(message),
    }
}
impl SclMulticastSchemaSource {
    /// Freeze one exact-edition graph and explicit GO/MS profile. The source is consumed on error.
    /// # Errors
    /// Unsupported edition/profile, ordinary SCL binding failure or full-membership resource error.
    pub fn from_document(
        document: EngineeringDocument,
        rows: &[usize],
        selections: &[InputArraySelection],
        endpoint: usize,
        profile: MulticastControlProfile,
        limits: PublisherBindingLimits,
    ) -> Result<Self, MulticastError> {
        Self::from_document_cancellable(
            document,
            rows,
            selections,
            endpoint,
            profile,
            limits,
            &mut || false,
        )
    }
    /// Freeze the same source with cooperative cancellation through final publication.
    /// # Errors
    /// Ordinary preparation failure or original SCL_CANCELLED; no source/admission is published.
    pub fn from_document_cancellable(
        document: EngineeringDocument,
        rows: &[usize],
        selections: &[InputArraySelection],
        endpoint: usize,
        profile: MulticastControlProfile,
        limits: PublisherBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, MulticastError> {
        let plan = SclMulticastInputs::from_document_cancellable(
            &document, rows, selections, endpoint, limits, cancelled,
        )?;
        Self::finish(document, plan, profile, limits, cancelled)
    }
    /// Freeze explicit intermediate/terminal-array choices through the ordinary path resolver.
    /// # Errors
    /// Same source/profile/resource failures, including missing or inconsistent array selections.
    pub fn from_document_paths(
        document: EngineeringDocument,
        rows: &[usize],
        selections: &[InputPathArraySelection],
        endpoint: usize,
        profile: MulticastControlProfile,
        limits: PublisherBindingLimits,
    ) -> Result<Self, MulticastError> {
        Self::from_document_paths_cancellable(
            document,
            rows,
            selections,
            endpoint,
            profile,
            limits,
            &mut || false,
        )
    }
    /// Cancellable form of from_document_paths; consumes the source on refusal.
    /// # Errors
    /// Ordinary preparation failure or original SCL_CANCELLED.
    pub fn from_document_paths_cancellable(
        document: EngineeringDocument,
        rows: &[usize],
        selections: &[InputPathArraySelection],
        endpoint: usize,
        profile: MulticastControlProfile,
        limits: PublisherBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, MulticastError> {
        let plan = SclMulticastInputs::from_document_paths_cancellable(
            &document, rows, selections, endpoint, limits, cancelled,
        )?;
        Self::finish(document, plan, profile, limits, cancelled)
    }
    fn finish(
        document: EngineeringDocument,
        plan: SclMulticastInputs,
        profile: MulticastControlProfile,
        limits: PublisherBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, MulticastError> {
        if !matches!(
            document.compatibility_policy(),
            CompatibilityPolicy::Exact(_)
        ) {
            return Err(MulticastError::Configuration(
                "multicast schema requires an exact SCL edition",
            ));
        }
        if (plan.kind() == ControlBlockKind::Goose) != (profile == MulticastControlProfile::Goose) {
            return Err(MulticastError::Configuration(
                "multicast schema control profile mismatch",
            ));
        }
        let control_index = plan.inputs()[0]
            .input
            .control
            .ok_or(MulticastError::Configuration("missing multicast control"))?;
        let control = &document.controls[control_index];
        let node = &document.nodes[control.node];
        let identifier = node
            .attribute(if profile == MulticastControlProfile::Goose {
                "appID"
            } else {
                "smvID"
            })
            .filter(|value| !value.is_empty())
            .ok_or(MulticastError::Configuration(
                "explicit multicast identity required",
            ))?;
        if identifier.len() > 129
            || !identifier.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            || plan.data_set().len() > 129
        {
            return Err(MulticastError::Configuration(
                "multicast schema identity limits",
            ));
        }
        let reference = MulticastControlReference::new(
            profile,
            &control.owner.domain(),
            &control.owner.logical_node,
            &control.name,
        )
        .map_err(MulticastError::Configuration)?;
        let set_index = plan.inputs()[0].data_set;
        let set = &document.data_sets[set_index];
        let data_set = DataSetReference::parse(&alloc::format!(
            "{}/{}.{}",
            set.owner.domain(),
            set.owner.logical_node,
            set.name
        ))
        .map_err(|_| MulticastError::Configuration("invalid multicast DataSet reference"))?;
        let expected = MulticastSchemaExpectation {
            data_set,
            identifier: identifier.into(),
            configuration_revision: plan.configuration_revision(),
        };
        let membership =
            SclDataSetMembership::from_document(&document, set_index, limits, cancelled)
                .map_err(plan_error)?;
        super::preparation_checkpoint(node.span, cancelled)?;
        Ok(Self {
            prepared: Shared::new(Prepared {
                document,
                plan,
                membership,
                reference,
                expected,
                retired: Retired::new(),
            }),
        })
    }
    /// Immutable original engineering graph; no mutable access or shared graph owner escapes.
    pub fn document(&self) -> &EngineeringDocument {
        &self.prepared.document
    }
    /// Exact prepared wire profile/reference.
    pub fn reference(&self) -> &MulticastControlReference {
        &self.prepared.reference
    }
    /// Complete frozen DataSet member count, including unselected columns.
    pub fn members(&self) -> usize {
        self.prepared.membership.len()
    }
    /// Selected original input/column/path metadata in the caller's requested order.
    pub fn inputs(&self) -> &[openiec61850_scl::engineering::PublisherBinding] {
        self.prepared.plan.inputs()
    }
    /// Whether this sole source owner has not been retired.
    pub fn is_current(&self) -> bool {
        !self.prepared.retired.get()
    }
    /// Irreversibly revoke future observation/admission/application checks. No I/O is performed.
    pub fn retire(&self) {
        self.prepared.retired.set();
    }
    /// Queue source-qualified observation; all local quotas are checked before request admission.
    /// Drive exclusively on the original client. Evidence mismatch or semantic peer refusal
    /// retires this source and its prior admissions. Local quota/stop failures do not retire it.
    /// No stream is installed by this operation.
    /// # Errors
    /// Retired source, invalid/insufficient quotas or ordinary MMS request admission failure.
    pub fn begin<S: ByteStream>(
        &self,
        client: &mut IedClient<S>,
        limits: SclMulticastSchemaLimits,
        deadline: u64,
    ) -> Result<SclMulticastSchemaSnapshot<S::Error>, IedError<S::Error>> {
        if !self.is_current() {
            return Err(IedError::Invalid("retired multicast SCL source"));
        }
        limits
            .projection
            .validate()
            .map_err(|diagnostic| IedError::Invalid(diagnostic.message))?;
        if self.prepared.membership.len() > limits.projection.max_members
            || self.prepared.plan.inputs().len() > limits.projection.max_inputs
        {
            return Err(IedError::Invalid("multicast SCL schema plan quota"));
        }
        let observation = SchemaSnapshotLimits {
            max_members: limits.projection.max_members,
            max_directory_octets: limits.max_directory_octets,
            max_schema_octets: limits.projection.max_schema_octets,
            types: limits.projection.types,
        };
        let inner = client.begin_multicast_schema_snapshot_with_membership(
            &self.prepared.reference,
            &self.prepared.expected,
            &self.prepared.membership,
            observation,
            deadline,
        )?;
        Ok(SclMulticastSchemaSnapshot {
            source: self.prepared.clone(),
            inner,
            limits: limits.projection,
            deadline,
            terminal: false,
            diagnostic: None,
        })
    }
}
impl Drop for SclMulticastSchemaSource {
    fn drop(&mut self) {
        self.retire();
    }
}

/// Bounds shared by observation and selected-input projection; root schema counts toward
/// the observation's aggregate schema quota. Source graph preparation has its own SCL limits.
#[derive(Clone, Copy, Debug)]
pub struct SclMulticastSchemaLimits {
    /// Full member/selected row, type/Data and aggregate schema/value limits.
    pub projection: InputProjectionLimits,
    /// Maximum retained size of either complete directory response.
    pub max_directory_octets: usize,
}
impl Default for SclMulticastSchemaLimits {
    fn default() -> Self {
        Self {
            projection: InputProjectionLimits::default(),
            max_directory_octets: 1024 * 1024,
        }
    }
}
/// Historical observation plus selected SCL type/path admission. Source and original association
/// applicability are separate checks; this does not install a stream or claim remote freshness.
pub struct SclMulticastSchemaAdmission {
    source: Shared<Prepared>,
    contents: Box<Admitted>,
}
struct Admitted {
    observation: ObservedMulticastSchemas,
    projection: InputValueProjection,
}
impl SclMulticastSchemaAdmission {
    /// Whether the original immutable source owner is still active. Historical reads remain valid after retirement.
    pub fn source_is_current(&self) -> bool {
        !self.source.retired.get()
    }
    /// Historical actual control/membership/schema evidence remains readable after retirement.
    pub fn observation(&self) -> &ObservedMulticastSchemas {
        &self.contents.observation
    }
    /// Selected SCL projection for historical data; no report identity is assigned to it.
    pub fn projection(&self) -> &InputValueProjection {
        &self.contents.projection
    }
    /// Exact source owner and active source state; identical replacement contents do not match.
    pub fn matches_source(&self, source: &SclMulticastSchemaSource) -> bool {
        Shared::ptr_eq(&self.source, &source.prepared) && !self.source.retired.get()
    }
    /// Historical observation still belongs to the original ready association.
    pub fn matches_client<S: ByteStream>(&self, client: &IedClient<S>) -> bool {
        self.contents.observation.matches_client(client)
    }
    /// Check both local application prerequisites at a caller-controlled boundary. This does not
    /// itself guard later raw EthernetRuntime calls or establish an atomic remote configuration.
    /// # Errors
    /// Source retirement/destruction or foreign/replaced/non-ready association.
    pub fn check_application<S: ByteStream>(&self, client: &IedClient<S>) -> Result<(), D> {
        if self.source.retired.get() {
            return Err(D::new(
                Stage::Admission,
                R::SourceRetired,
                "retired multicast SCL source",
            ));
        }
        if !self.matches_client(client) {
            return Err(D::new(
                Stage::Admission,
                R::ForeignClient,
                "different multicast schema association",
            ));
        }
        Ok(())
    }
}
/// One bounded original-association turn; no partial admission escapes.
pub enum SclMulticastSchemaEvent {
    /// No transport progress.
    WouldBlock,
    /// Transport or metadata advanced.
    Progress,
    /// Forward to the original bounded report handler without extending the deadline.
    InformationReport(
        openiec61850_mms::variable_access::information_report::OwnedInformationReport,
    ),
    /// Complete selected SCL admission, emitted once.
    Complete(SclMulticastSchemaAdmission),
}
/// Source-aware read-only continuation. Retired original-source work is abandoned before I/O;
/// foreign-client refusal leaves the original operation available for explicit cleanup.
pub struct SclMulticastSchemaSnapshot<E> {
    source: Shared<Prepared>,
    inner: MulticastSchemaSnapshot<E>,
    limits: InputProjectionLimits,
    deadline: u64,
    terminal: bool,
    diagnostic: Option<D>,
}
impl<E> SclMulticastSchemaSnapshot<E> {
    /// Last exact source/member/type/lifecycle refusal, including inner operation positions.
    pub fn diagnostic(&self) -> Option<&D> {
        self.diagnostic.as_ref()
    }
    /// Abandon original pending work; Drop performs no I/O.
    /// # Errors
    /// Wrong original owner/association, which is left untouched.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        self.inner.abandon(client)?;
        self.terminal = true;
        Ok(())
    }
    fn refuse(&mut self, diagnostic: D) -> IedError<E> {
        let message = diagnostic.message;
        self.diagnostic = Some(diagnostic);
        IedError::Invalid(message)
    }
    /// Advance shared MMS observation and compile selected SCL paths before atomic publication.
    /// # Errors
    /// Source retirement, mismatch/type/quota, peer, stop, transport or lifecycle refusal.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<SclMulticastSchemaEvent, IedError<E>> {
        if self.terminal {
            return Err(IedError::Invalid(
                "completed multicast SCL schema operation",
            ));
        }
        if !self.inner.owns(client) {
            return Err(self.refuse(D::new(
                Stage::Admission,
                R::ForeignClient,
                "different multicast SCL schema client",
            )));
        }
        self.diagnostic = None;
        if self.source.retired.get() {
            self.inner.abandon(client).map_err(IedError::Invalid)?;
            self.terminal = true;
            return Err(self.refuse(D::new(
                Stage::Admission,
                R::SourceRetired,
                "retired multicast SCL source",
            )));
        }
        let context = context.with_deadline(self.deadline);
        let event = match self.inner.poll(client, context, now) {
            Ok(event) => event,
            Err(error) => {
                self.diagnostic = self.inner.diagnostic().cloned();
                if let Some(diagnostic) = &self.diagnostic {
                    self.source.retire_on_mismatch(diagnostic);
                }
                self.terminal = true;
                return Err(error);
            }
        };
        match event {
            MulticastSchemaEvent::WouldBlock => Ok(SclMulticastSchemaEvent::WouldBlock),
            MulticastSchemaEvent::Progress => Ok(SclMulticastSchemaEvent::Progress),
            MulticastSchemaEvent::InformationReport(report) => {
                Ok(SclMulticastSchemaEvent::InformationReport(report))
            }
            MulticastSchemaEvent::Complete(observation) => {
                self.terminal = true;
                let result = self.compile(observation, context);
                if let Some(diagnostic) = &self.diagnostic {
                    self.source.retire_on_mismatch(diagnostic);
                }
                result.map(SclMulticastSchemaEvent::Complete)
            }
        }
    }
    fn compile(
        &mut self,
        observation: ObservedMulticastSchemas,
        context: OperationContext<'_>,
    ) -> Result<SclMulticastSchemaAdmission, IedError<E>> {
        for (row, input) in self.source.plan.inputs().iter().enumerate() {
            if let Some(expected) = input.indexed_array_count {
                let actual = observation
                    .data_set_schemas()
                    .indexed_array_count(input.member);
                if actual != Some(expected) {
                    let mut diagnostic = D::new(
                        Stage::MemberType,
                        R::ArrayCardinality,
                        "SCL indexed source cardinality mismatch",
                    );
                    diagnostic.detail.input = Some(row);
                    diagnostic.detail.member = Some(input.member);
                    diagnostic.detail.expected_count = Some(expected as usize);
                    diagnostic.detail.observed_count = actual.map(|count| count as usize);
                    return Err(self.refuse(diagnostic));
                }
            }
        }
        let projection = InputValueProjection::new_detailed(
            self.source.plan.inputs(),
            observation.data_set_schemas().schemas(),
            self.limits,
        )
        .map_err(|diagnostic| self.refuse(diagnostic))?;
        context.checkpoint().map_err(|stop| {
            self.diagnostic = Some(D::new(
                Stage::Compile,
                match stop {
                    openiec61850_platform::OperationStop::Cancelled => R::Cancelled,
                    openiec61850_platform::OperationStop::DeadlineElapsed => R::Deadline,
                },
                "multicast SCL schema compilation stopped",
            ));
            openiec61850_mms::client::MmsClientError::Stopped(stop)
        })?;
        if self.source.retired.get() {
            return Err(self.refuse(D::new(
                Stage::Admission,
                R::SourceRetired,
                "retired multicast SCL source",
            )));
        }
        Ok(SclMulticastSchemaAdmission {
            source: self.source.clone(),
            contents: Box::new(Admitted {
                observation,
                projection,
            }),
        })
    }
}
