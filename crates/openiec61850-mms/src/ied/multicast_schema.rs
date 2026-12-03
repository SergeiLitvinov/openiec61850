//! Explicit GO/MS wire-profile observations; no SCL or stream admission is inferred.
use super::schema_snapshot::{
    DataSetSchemaEvent, DataSetSchemaSnapshot, ObservedDataSetSchemas, SchemaSnapshotLimits,
};
use super::scl_members::SclDataSetMembership;
use super::scl_values::{
    ProjectionDiagnostic as D, ProjectionReason as R, ProjectionStage as Stage,
};
use super::{ClientIdentity, DataSetReference, IedClient, IedError};
use crate::{
    client::{MmsClientEvent, MmsClientState, ServiceResult},
    runner::{OwnedData, ReadResult},
    variable_access::{
        ObjectName, ReadRequest, VariableAccess,
        information_report::OwnedInformationReport,
        type_description::{TypeDescription, encode_type},
    },
};
use alloc::{format, string::String, vec, vec::Vec};
use openiec61850_platform::{ByteStream, OperationContext};
mod metadata;

/// Supported observable MMS root profiles; these are not standard-conformance declarations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MulticastControlProfile {
    /// GO root containing named GoID, DatSet and ConfRev attributes.
    Goose,
    /// MS root containing named MsvID, DatSet and ConfRev attributes. US is unsupported.
    MulticastSampledValues,
    /// Explicit MS peer profile whose signed-32 ConfRev carries a 32-bit revision bit pattern.
    /// This is selected deliberately, never inferred from an unexpected schema/value.
    MulticastSampledValuesSignedRevision,
}
/// Actual declared MMS representation of the observed 32-bit control revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MulticastRevisionEncoding {
    /// Unsigned schema and Data, preserving the complete u32 range.
    Unsigned32,
    /// Signed schema and Data; the signed i32 bit pattern maps to the expected u32 revision.
    Signed32Bits,
}
/// Validated explicit MMS address. No report-control identity or FC conversion is used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MulticastControlReference {
    domain: String,
    item: String,
    profile: MulticastControlProfile,
}
impl MulticastControlReference {
    /// Build exact GO/MS address from bounded ASCII identifiers.
    /// # Errors
    /// Invalid identifier or domain/complete root item exceeding this profile's 64-byte limit.
    pub fn new(
        profile: MulticastControlProfile,
        domain: &str,
        logical_node: &str,
        name: &str,
    ) -> Result<Self, &'static str> {
        let valid = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && (s.as_bytes()[0].is_ascii_alphabetic() || s.as_bytes()[0] == b'_')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        if ![domain, logical_node, name].into_iter().all(valid) {
            return Err("multicast control reference");
        }
        let fc = match profile {
            MulticastControlProfile::Goose => "GO",
            MulticastControlProfile::MulticastSampledValues
            | MulticastControlProfile::MulticastSampledValuesSignedRevision => "MS",
        };
        let item = format!("{logical_node}${fc}${name}");
        if item.len() > 64 {
            return Err("multicast control reference length");
        }
        Ok(Self {
            domain: domain.into(),
            item,
            profile,
        })
    }
    /// Exact selected wire profile.
    pub fn profile(&self) -> MulticastControlProfile {
        self.profile
    }
    /// Actual requested MMS name.
    pub fn object_name(&self) -> ObjectName<'_> {
        ObjectName::DomainSpecific {
            domain_id: self.domain.as_bytes(),
            item_id: self.item.as_bytes(),
        }
    }
}
/// Caller expectations, never presented as observations or proof of SCL applicability.
#[derive(Clone, Debug)]
pub struct MulticastSchemaExpectation {
    /// Exact domain-specific DataSet; association-specific lists are unsupported here.
    pub data_set: DataSetReference,
    /// Expected GoID/MsvID, 1..129 printable ASCII bytes.
    pub identifier: String,
    /// Expected 32-bit revision; its wire representation is explicit in the selected profile.
    pub configuration_revision: u32,
}
/// Actual compared metadata, obtained only from a completed root Read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedMulticastBinding {
    identifier: String,
    data_set: String,
    revision: u32,
    encoding: MulticastRevisionEncoding,
    wire_revision: i64,
}
impl ObservedMulticastBinding {
    /// Actual GoID or MsvID.
    pub fn identifier(&self) -> &str {
        &self.identifier
    }
    /// Actual wire DatSet, including the exact MMS domain/list name.
    pub fn data_set(&self) -> &str {
        &self.data_set
    }
    /// Actual ConfRev.
    pub fn configuration_revision(&self) -> u32 {
        self.revision
    }
    /// Actual schema/Data encoding, retained even when its revision bit pattern matches.
    pub fn revision_encoding(&self) -> MulticastRevisionEncoding {
        self.encoding
    }
    /// Actual decoded MMS integer, before the explicit signed-bit mapping.
    pub fn wire_revision(&self) -> i64 {
        self.wire_revision
    }
}
/// Historical root/type/membership evidence on one original association.
/// No SCL source lifetime, remote lock, authentication or stream applicability is granted.
pub struct ObservedMulticastSchemas {
    reference: MulticastControlReference,
    binding: ObservedMulticastBinding,
    schemas: ObservedDataSetSchemas,
}
impl ObservedMulticastSchemas {
    /// Exact requested control/profile.
    pub fn reference(&self) -> &MulticastControlReference {
        &self.reference
    }
    /// Actual matching metadata observed before and after all DataSet schema reads.
    pub fn binding(&self) -> &ObservedMulticastBinding {
        &self.binding
    }
    /// Complete historical ordered DataSet schema observation.
    pub fn data_set_schemas(&self) -> &ObservedDataSetSchemas {
        &self.schemas
    }
    /// Original owner/association and Ready state; reconnects require a new observation.
    pub fn matches_client<S: ByteStream>(&self, client: &IedClient<S>) -> bool {
        self.schemas.matches_client(client)
    }
}
/// One bounded read-only observation turn.
pub enum MulticastSchemaEvent {
    /// No transport progress.
    WouldBlock,
    /// Transport or metadata advanced.
    Progress,
    /// Forward to the original bounded handler without renewing the deadline.
    InformationReport(OwnedInformationReport),
    /// Complete evidence, emitted once.
    Complete(ObservedMulticastSchemas),
}
#[derive(Clone, Copy)]
enum Phase {
    BeforeType,
    BeforeValue,
    Schemas,
    AfterType,
    AfterValue,
    Terminal,
}
/// Read-only original-association operation. Drive exclusively; abandon unfinished work on
/// its original client or destroy that client. Drop does no I/O. No writes/reconnect/replay.
pub struct MulticastSchemaSnapshot<E> {
    identity: ClientIdentity<()>,
    association: ClientIdentity<()>,
    reference: MulticastControlReference,
    expected: MulticastSchemaExpectation,
    limits: SchemaSnapshotLimits,
    deadline: u64,
    phase: Phase,
    invoke_id: u32,
    fields: Option<metadata::Fields>,
    binding: Option<ObservedMulticastBinding>,
    inner: Option<DataSetSchemaSnapshot<E>>,
    observed: Option<ObservedDataSetSchemas>,
    diagnostic: Option<D>,
    expected_membership: Option<SclDataSetMembership>,
}
impl<S: ByteStream> IedClient<S> {
    /// Queue root type query; named fields supply positions for the following root Read.
    /// Both actual control metadata and root schema bracket the shared DataSet schema engine.
    /// # Errors
    /// Invalid/unsupported expectation or limits, non-ready/suspended client, request admission.
    pub fn begin_multicast_schema_snapshot(
        &mut self,
        reference: &MulticastControlReference,
        expected: &MulticastSchemaExpectation,
        limits: SchemaSnapshotLimits,
        deadline: u64,
    ) -> Result<MulticastSchemaSnapshot<S::Error>, IedError<S::Error>> {
        self.begin_multicast_schema(reference, expected, None, limits, deadline)
    }
    /// Observe the same explicit GO/MS profile with full SCL membership checked before types.
    /// # Errors
    /// Same admission failures, or expected member count exceeding the quota before request admission.
    pub fn begin_multicast_schema_snapshot_with_membership(
        &mut self,
        reference: &MulticastControlReference,
        expected: &MulticastSchemaExpectation,
        membership: &SclDataSetMembership,
        limits: SchemaSnapshotLimits,
        deadline: u64,
    ) -> Result<MulticastSchemaSnapshot<S::Error>, IedError<S::Error>> {
        self.begin_multicast_schema(reference, expected, Some(membership), limits, deadline)
    }
    fn begin_multicast_schema(
        &mut self,
        reference: &MulticastControlReference,
        expected: &MulticastSchemaExpectation,
        membership: Option<&SclDataSetMembership>,
        limits: SchemaSnapshotLimits,
        deadline: u64,
    ) -> Result<MulticastSchemaSnapshot<S::Error>, IedError<S::Error>> {
        metadata::validate(expected, limits).map_err(IedError::Invalid)?;
        if membership.is_some_and(|members| members.len() > limits.max_members) {
            return Err(IedError::Invalid(
                "SCL membership exceeds multicast schema quota",
            ));
        }
        if self.has_suspended_control() || self.state() != MmsClientState::Ready {
            return Err(IedError::Invalid(
                "multicast schema requires an exclusive ready client",
            ));
        }
        let invoke_id =
            self.mms_mut()
                .variable_attributes(reference.object_name(), limits.types, deadline)?;
        Ok(MulticastSchemaSnapshot {
            identity: self.control_identity.clone(),
            association: self.client.identity.clone(),
            reference: reference.clone(),
            expected: expected.clone(),
            limits,
            deadline,
            phase: Phase::BeforeType,
            invoke_id,
            fields: None,
            binding: None,
            inner: None,
            observed: None,
            diagnostic: None,
            expected_membership: membership.cloned(),
        })
    }
}
impl<E> MulticastSchemaSnapshot<E> {
    /// Last exact refusal, retaining inner DataSet stages and member positions.
    pub fn diagnostic(&self) -> Option<&D> {
        self.diagnostic.as_ref()
    }
    fn stage(&self) -> Stage {
        match self.phase {
            Phase::BeforeType => Stage::ControlTypeBefore,
            Phase::BeforeValue => Stage::ControlValuesBefore,
            Phase::AfterType => Stage::ControlTypeAfter,
            Phase::AfterValue => Stage::ControlValuesAfter,
            Phase::Schemas | Phase::Terminal => Stage::Admission,
        }
    }
    /// Exact original owner/association identity, independent of Ready/Busy state, for cleanup.
    pub fn owns<S: ByteStream<Error = E>>(&self, client: &IedClient<S>) -> bool {
        ClientIdentity::ptr_eq(&self.identity, &client.control_identity)
            && ClientIdentity::ptr_eq(&self.association, &client.client.identity)
    }
    fn discard(&mut self) {
        self.phase = Phase::Terminal;
        self.fields = None;
        self.binding = None;
        self.inner = None;
        self.observed = None;
    }
    fn refuse(&mut self, diagnostic: D) -> IedError<E> {
        let message = diagnostic.message;
        self.diagnostic = Some(diagnostic);
        IedError::Invalid(message)
    }
    /// Disconnect unfinished original work and discard private schemas; never touch a foreign client.
    /// # Errors
    /// Foreign/replaced client, with no state consumed.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !self.owns(client) {
            return Err("different multicast schema client");
        }
        if !matches!(self.phase, Phase::Terminal) {
            client.disconnect();
            self.discard();
        }
        Ok(())
    }
    /// One transport turn and at most one following query, using the original deadline.
    /// # Errors
    /// Missing/changed/mismatched metadata/schema, quotas, remote refusal, stop or transport error.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<MulticastSchemaEvent, IedError<E>> {
        if matches!(self.phase, Phase::Terminal) {
            return Err(IedError::Invalid("completed multicast schema observation"));
        }
        if !self.owns(client) {
            return Err(self.refuse(D::new(
                Stage::Admission,
                R::ForeignClient,
                "different multicast schema client",
            )));
        }
        self.diagnostic = None;
        let result = self.advance(client, context.with_deadline(self.deadline), now);
        if let Err(error) = &result {
            if self.diagnostic.is_none() {
                self.diagnostic = Some(D::from_error(self.stage(), error));
            }
            if matches!(error, IedError::Client(_)) || client.state() != MmsClientState::Ready {
                client.disconnect();
            }
            self.discard();
        }
        result
    }
    fn advance<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<MulticastSchemaEvent, IedError<E>> {
        if matches!(self.phase, Phase::Schemas) {
            return self.poll_schemas(client, context, now);
        }
        let event = client.poll(context, now)?;
        context
            .checkpoint()
            .map_err(crate::client::MmsClientError::Stopped)?;
        match event {
            MmsClientEvent::WouldBlock => return Ok(MulticastSchemaEvent::WouldBlock),
            MmsClientEvent::Progress => return Ok(MulticastSchemaEvent::Progress),
            MmsClientEvent::InformationReport(report) => {
                return Ok(MulticastSchemaEvent::InformationReport(report));
            }
            MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                return Err(IedError::Negative(result));
            }
            MmsClientEvent::Service {
                invoke_id,
                result: ServiceResult::VariableAttributes(attributes),
            } if invoke_id == self.invoke_id
                && matches!(self.phase, Phase::BeforeType | Phase::AfterType) =>
            {
                self.accept_type(attributes.description)?;
                let limits = client.limits;
                self.invoke_id = client.mms_mut().read(
                    &ReadRequest {
                        specification_with_result: false,
                        variables: VariableAccess::ListOfVariables(vec![
                            self.reference.object_name(),
                        ]),
                    },
                    limits,
                    self.deadline,
                )?;
                self.phase = if matches!(self.phase, Phase::BeforeType) {
                    Phase::BeforeValue
                } else {
                    Phase::AfterValue
                };
            }
            MmsClientEvent::Read { invoke_id, results }
                if invoke_id == self.invoke_id
                    && matches!(self.phase, Phase::BeforeValue | Phase::AfterValue) =>
            {
                return self.accept_value(client, &results);
            }
            _ => {
                client.disconnect();
                return Err(self.refuse(D::new(
                    self.stage(),
                    R::Protocol,
                    "unexpected multicast schema response",
                )));
            }
        }
        Ok(MulticastSchemaEvent::Progress)
    }
    fn accept_type(&mut self, schema: TypeDescription) -> Result<(), IedError<E>> {
        if matches!(self.phase, Phase::AfterType) {
            if self
                .fields
                .as_ref()
                .is_none_or(|fields| fields.schema != schema)
            {
                return Err(self.refuse(D::new(
                    self.stage(),
                    R::SchemaMismatch,
                    "multicast control schema changed",
                )));
            }
        } else {
            self.fields = Some(
                metadata::Fields::new(schema, self.reference.profile, self.limits, self.stage())
                    .map_err(|diagnostic| self.refuse(diagnostic))?,
            );
        }
        Ok(())
    }
    fn accept_value<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        results: &[ReadResult],
    ) -> Result<MulticastSchemaEvent, IedError<E>> {
        let value = match results {
            [ReadResult::Success(value)] => value,
            [ReadResult::Failure(code)] => return Err(IedError::Access(*code)),
            _ => {
                client.disconnect();
                return Err(self.refuse(D::new(
                    self.stage(),
                    R::Protocol,
                    "multicast control result count",
                )));
            }
        };
        let fields = self
            .fields
            .as_ref()
            .ok_or(IedError::Invalid("missing multicast control schema"))?;
        let binding = fields
            .observe(value, &self.expected, self.stage())
            .map_err(|diagnostic| self.refuse(diagnostic))?;
        if matches!(self.phase, Phase::BeforeValue) {
            let mut limits = self.limits;
            limits.max_schema_octets -= self
                .fields
                .as_ref()
                .ok_or(IedError::Invalid("missing multicast schema"))?
                .octets;
            self.binding = Some(binding);
            self.inner = Some(match &self.expected_membership {
                Some(members) => client.begin_data_set_schema_snapshot_with_membership(
                    &self.expected.data_set,
                    members,
                    limits,
                    self.deadline,
                )?,
                None => client.begin_data_set_schema_snapshot(
                    &self.expected.data_set,
                    limits,
                    self.deadline,
                )?,
            });
            self.phase = Phase::Schemas;
            return Ok(MulticastSchemaEvent::Progress);
        }
        if self.binding.as_ref() != Some(&binding) {
            return Err(self.refuse(D::new(
                self.stage(),
                R::SchemaMismatch,
                "multicast metadata changed",
            )));
        }
        let observed = ObservedMulticastSchemas {
            reference: self.reference.clone(),
            binding,
            schemas: self
                .observed
                .take()
                .ok_or(IedError::Invalid("missing multicast DataSet observation"))?,
        };
        self.discard();
        Ok(MulticastSchemaEvent::Complete(observed))
    }
    fn poll_schemas<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<MulticastSchemaEvent, IedError<E>> {
        let inner = self
            .inner
            .as_mut()
            .ok_or(IedError::Invalid("missing multicast schema operation"))?;
        let event = inner.poll(client, context, now).inspect_err(|_| {
            self.diagnostic = inner.diagnostic().cloned();
        })?;
        Ok(match event {
            DataSetSchemaEvent::WouldBlock => MulticastSchemaEvent::WouldBlock,
            DataSetSchemaEvent::Progress => MulticastSchemaEvent::Progress,
            DataSetSchemaEvent::InformationReport(report) => {
                MulticastSchemaEvent::InformationReport(report)
            }
            DataSetSchemaEvent::Complete(observed) => {
                self.observed = Some(observed);
                self.inner = None;
                self.invoke_id = client.mms_mut().variable_attributes(
                    self.reference.object_name(),
                    self.limits.types,
                    self.deadline,
                )?;
                self.phase = Phase::AfterType;
                MulticastSchemaEvent::Progress
            }
        })
    }
}
