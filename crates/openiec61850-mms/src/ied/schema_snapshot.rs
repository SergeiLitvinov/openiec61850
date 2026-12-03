//! Read-only DataSet schema observation shared by SCL service families.
//! Ordered membership brackets two column-type passes; neither grants a remote snapshot lock.
use super::scl_members::SclDataSetMembership;
use super::scl_values::{
    ProjectionDiagnostic as Diagnostic, ProjectionReason as Reason, ProjectionStage as Stage,
};
use super::{ClientIdentity, DataSetReference, IedClient, IedError};
use crate::client::{DataSetAttributes, MmsClientEvent, MmsClientState, ServiceResult};
use crate::variable_access::{
    information_report::OwnedInformationReport,
    type_description::{TypeDescription, TypeLimits},
};
use alloc::vec::Vec;
use core::marker::PhantomData;
use openiec61850_platform::{ByteStream, OperationContext};
pub(crate) mod columns;
pub(crate) mod types;
use types::ColumnSchemas;

/// Aggregate retained-response limits in addition to negotiated MMS wire limits.
#[derive(Clone, Copy, Debug)]
pub struct SchemaSnapshotLimits {
    /// Maximum complete ordered member count; empty lists are refused.
    pub max_members: usize,
    /// Maximum encoded size of either membership response, including its invoke ID.
    pub max_directory_octets: usize,
    /// Maximum sum of selected, canonical BER column schemas.
    pub max_schema_octets: usize,
    /// Bounds for every root type query and selected schema.
    pub types: TypeLimits,
}
impl Default for SchemaSnapshotLimits {
    fn default() -> Self {
        Self {
            max_members: 4096,
            max_directory_octets: 1024 * 1024,
            max_schema_octets: 1024 * 1024,
            types: TypeLimits::default(),
        }
    }
}
impl SchemaSnapshotLimits {
    pub(crate) fn valid(self) -> bool {
        self.max_members > 0
            && self.max_directory_octets > 0
            && self.max_schema_octets > 0
            && self.types.max_depth > 0
            && self.types.max_depth <= 64
            && self.types.max_nodes > 0
            && self.types.max_identifier_length > 0
            && self.types.max_pdu_size > 0
    }
}

/// Complete historical observation, with unforgeable original-client/association provenance.
/// This establishes neither control identity/ConfRev, SCL applicability nor stream admission.
/// Configuration can change after the final read or change and revert between reads.
pub struct ObservedDataSetSchemas {
    identity: ClientIdentity<()>,
    association: ClientIdentity<()>,
    data_set: DataSetReference,
    directory: DataSetAttributes,
    schemas: Vec<TypeDescription>,
    indexed_counts: Vec<Option<u32>>,
}
impl ObservedDataSetSchemas {
    /// Exact requested list identity; no name is inferred from a report or multicast packet.
    pub fn data_set(&self) -> &DataSetReference {
        &self.data_set
    }
    /// First observed ordered membership, including every AlternateAccess selection.
    pub fn directory(&self) -> &DataSetAttributes {
        &self.directory
    }
    /// Full column schemas after explicit component/index selection, in list order.
    pub fn schemas(&self) -> &[TypeDescription] {
        &self.schemas
    }
    /// Last selected array's original cardinality, if any. This is not an SCL assertion.
    pub fn indexed_array_count(&self, member: usize) -> Option<u32> {
        self.indexed_counts.get(member).copied().flatten()
    }
    /// Original owner and still-active association match; historical evidence stays readable
    /// after disconnection but must not be applied to a replacement connection.
    pub fn matches_client<S: ByteStream>(&self, client: &IedClient<S>) -> bool {
        client.state() == MmsClientState::Ready && self.matches_association(client)
    }
    /// Original IED owner only, independent of its current transport/state. This does not
    /// establish association applicability; use matches_association/matches_client for that.
    pub fn belongs_to_client<S: ByteStream>(&self, client: &IedClient<S>) -> bool {
        ClientIdentity::ptr_eq(&self.identity, &client.control_identity)
    }
    /// Exact original owner and MMS association, independent of Ready/Busy state.
    pub fn matches_association<S: ByteStream>(&self, client: &IedClient<S>) -> bool {
        self.belongs_to_client(client)
            && ClientIdentity::ptr_eq(&self.association, &client.client.identity)
    }
}
enum Phase {
    Before,
    Types,
    After,
    Terminal,
}
/// One bounded polling turn. Partial schemas are never published; column types are checked twice.
pub enum DataSetSchemaEvent {
    /// No transport progress now.
    WouldBlock,
    /// One transport/metadata step advanced.
    Progress,
    /// Forward to the original bounded unsolicited-report handler.
    InformationReport(OwnedInformationReport),
    /// Complete historical observation, emitted once.
    Complete(ObservedDataSetSchemas),
}
/// Exclusive read-only observation on one original association and deadline.
/// Abandon on the original client before dropping unfinished state, or destroy that client.
/// Drop performs no I/O. No Writes, enable, reservation, reconnect or automatic retry occurs.
pub struct DataSetSchemaSnapshot<E> {
    identity: ClientIdentity<()>,
    association: ClientIdentity<()>,
    data_set: DataSetReference,
    deadline: u64,
    limits: SchemaSnapshotLimits,
    phase: Phase,
    invoke_id: u32,
    directory: Option<DataSetAttributes>,
    column_types: Option<ColumnSchemas>,
    diagnostic: Option<Diagnostic>,
    expected_membership: Option<SclDataSetMembership>,
    error: PhantomData<E>,
}
impl<S: ByteStream> IedClient<S> {
    /// Queue first membership read without transport I/O. Every later request retains deadline.
    /// The supported member profile is domain-specific names with component/index selections;
    /// ranges, branches and other scopes refuse rather than inventing a column type.
    /// # Errors
    /// Invalid quotas, suspended/busy/non-ready client or initial request admission failure.
    pub fn begin_data_set_schema_snapshot(
        &mut self,
        data_set: &DataSetReference,
        limits: SchemaSnapshotLimits,
        deadline: u64,
    ) -> Result<DataSetSchemaSnapshot<S::Error>, IedError<S::Error>> {
        if !limits.valid() {
            return Err(IedError::Invalid("DataSet schema snapshot limits"));
        }
        if self.has_suspended_control() || self.state() != MmsClientState::Ready {
            return Err(IedError::Invalid(
                "DataSet schema snapshot requires an exclusive ready client",
            ));
        }
        let invoke_id = self.data_set_directory(data_set, deadline)?;
        Ok(DataSetSchemaSnapshot {
            identity: self.control_identity.clone(),
            association: self.client.identity.clone(),
            data_set: data_set.clone(),
            deadline,
            limits,
            phase: Phase::Before,
            invoke_id,
            directory: None,
            column_types: None,
            diagnostic: None,
            expected_membership: None,
            error: PhantomData,
        })
    }
    /// Queue the same observation with full expected SCL membership checked before type queries
    /// and again at the final directory. No control/report identity is manufactured.
    /// # Errors
    /// Original admission failures or expected membership exceeding the member quota, before I/O.
    pub fn begin_data_set_schema_snapshot_with_membership(
        &mut self,
        data_set: &DataSetReference,
        membership: &SclDataSetMembership,
        limits: SchemaSnapshotLimits,
        deadline: u64,
    ) -> Result<DataSetSchemaSnapshot<S::Error>, IedError<S::Error>> {
        if membership.len() > limits.max_members {
            return Err(IedError::Invalid("SCL membership exceeds schema quota"));
        }
        let mut operation = self.begin_data_set_schema_snapshot(data_set, limits, deadline)?;
        operation.expected_membership = Some(membership.clone());
        Ok(operation)
    }
}
impl<E> DataSetSchemaSnapshot<E> {
    /// Exact last local refusal; successful observation publishes no failure diagnostic.
    pub fn diagnostic(&self) -> Option<&Diagnostic> {
        self.diagnostic.as_ref()
    }
    fn owns<S: ByteStream<Error = E>>(&self, client: &IedClient<S>) -> bool {
        ClientIdentity::ptr_eq(&self.identity, &client.control_identity)
            && ClientIdentity::ptr_eq(&self.association, &client.client.identity)
    }
    fn stage(&self) -> Stage {
        match self.phase {
            Phase::Before => Stage::MembersBefore,
            Phase::Types => self
                .column_types
                .as_ref()
                .map_or(Stage::MemberType, ColumnSchemas::stage),
            Phase::After => Stage::MembersAfter,
            Phase::Terminal => Stage::Admission,
        }
    }
    fn discard(&mut self) {
        self.phase = Phase::Terminal;
        self.directory = None;
        self.column_types = None;
    }
    fn refuse(&mut self, diagnostic: Diagnostic) -> IedError<E> {
        let message = diagnostic.message;
        self.diagnostic = Some(diagnostic);
        IedError::Invalid(message)
    }
    /// Discard private work and disconnect only the unfinished original client.
    /// # Errors
    /// Foreign or replaced client; both clients and operation remain unchanged.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !self.owns(client) {
            return Err("different DataSet schema client");
        }
        if !matches!(self.phase, Phase::Terminal) {
            client.disconnect();
            self.discard();
        }
        Ok(())
    }
    /// Advance one transport turn and queue at most one next request.
    /// Completed data refusals preserve a ready connection; pending transport/stop failures
    /// dispose it. A foreign-client refusal does not consume the original operation.
    /// # Errors
    /// Source, response, selection, resource, stop, transport or lifecycle failure.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<DataSetSchemaEvent, IedError<E>> {
        if matches!(self.phase, Phase::Terminal) {
            return Err(IedError::Invalid("completed DataSet schema snapshot"));
        }
        if !self.owns(client) {
            return Err(self.refuse(Diagnostic::new(
                Stage::Admission,
                Reason::ForeignClient,
                "different DataSet schema client",
            )));
        }
        self.diagnostic = None;
        let result = self.advance(client, context.with_deadline(self.deadline), now);
        if let Err(error) = &result {
            if self.diagnostic.is_none() {
                let mut diagnostic = Diagnostic::from_error(self.stage(), error);
                if matches!(self.phase, Phase::Types)
                    && let Some(member) = self.column_types.as_ref().and_then(ColumnSchemas::member)
                {
                    diagnostic = diagnostic.at_member(member);
                }
                self.diagnostic = Some(diagnostic);
            }
            if matches!(error, IedError::Client(_)) || client.state() != MmsClientState::Ready {
                client.disconnect();
            }
            self.discard();
        }
        result
    }
    fn queue_type<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), IedError<E>> {
        let name = self
            .column_types
            .as_ref()
            .and_then(ColumnSchemas::name)
            .ok_or(IedError::Invalid("DataSet schema member cursor"))?;
        self.invoke_id =
            client
                .mms_mut()
                .variable_attributes(name, self.limits.types, self.deadline)?;
        Ok(())
    }
    fn check_directory(&mut self, directory: &DataSetAttributes) -> Result<(), IedError<E>> {
        let count = directory.as_borrowed().variables.len();
        if count == 0
            || count > self.limits.max_members
            || directory.encoded_len() > self.limits.max_directory_octets
        {
            return Err(self.refuse(Diagnostic::new(
                self.stage(),
                Reason::Quota,
                "DataSet schema directory limits",
            )));
        }
        if let Some(expected) = &self.expected_membership {
            expected
                .check(directory, self.stage())
                .map_err(|diagnostic| self.refuse(diagnostic))?;
        }
        Ok(())
    }
    fn accept_type(&mut self, description: &TypeDescription) -> Result<(), IedError<E>> {
        self.column_types
            .as_mut()
            .ok_or(IedError::Invalid("missing DataSet column observer"))?
            .accept(description, |_, _| Ok(()))
            .map_err(|d| self.refuse(d))
    }
    fn advance<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<DataSetSchemaEvent, IedError<E>> {
        let event = client.poll(context, now)?;
        context
            .checkpoint()
            .map_err(crate::client::MmsClientError::Stopped)?;
        match event {
            MmsClientEvent::WouldBlock => return Ok(DataSetSchemaEvent::WouldBlock),
            MmsClientEvent::Progress => return Ok(DataSetSchemaEvent::Progress),
            MmsClientEvent::InformationReport(report) => {
                return Ok(DataSetSchemaEvent::InformationReport(report));
            }
            MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                return Err(IedError::Negative(result));
            }
            MmsClientEvent::Service { invoke_id, result } if invoke_id == self.invoke_id => {
                match (&self.phase, result) {
                    (Phase::Before, ServiceResult::DataSetAttributes(directory)) => {
                        self.check_directory(&directory)?;
                        self.column_types = Some(
                            ColumnSchemas::new(
                                &directory,
                                self.limits.types,
                                self.limits.max_schema_octets,
                            )
                            .map_err(|d| self.refuse(d))?,
                        );
                        self.directory = Some(directory);
                        self.phase = Phase::Types;
                        self.queue_type(client)?;
                    }
                    (Phase::Types, ServiceResult::VariableAttributes(attributes)) => {
                        self.accept_type(&attributes.description)?;
                        if self
                            .column_types
                            .as_ref()
                            .is_some_and(ColumnSchemas::is_complete)
                        {
                            self.phase = Phase::After;
                            self.invoke_id =
                                client.data_set_directory(&self.data_set, self.deadline)?;
                        } else {
                            self.queue_type(client)?;
                        }
                    }
                    (Phase::After, ServiceResult::DataSetAttributes(directory)) => {
                        self.check_directory(&directory)?;
                        if self.directory.as_ref().map(DataSetAttributes::as_borrowed)
                            != Some(directory.as_borrowed())
                        {
                            return Err(self.refuse(Diagnostic::new(
                                Stage::MembersAfter,
                                Reason::MemberMismatch,
                                "DataSet membership changed during schema reads",
                            )));
                        }
                        let (schemas, indexed_counts) = self
                            .column_types
                            .take()
                            .ok_or(IedError::Invalid("missing checked DataSet columns"))?
                            .into_parts();
                        let observed = ObservedDataSetSchemas {
                            identity: self.identity.clone(),
                            association: self.association.clone(),
                            data_set: self.data_set.clone(),
                            directory: self
                                .directory
                                .take()
                                .ok_or(IedError::Invalid("missing DataSet directory"))?,
                            schemas,
                            indexed_counts,
                        };
                        self.discard();
                        return Ok(DataSetSchemaEvent::Complete(observed));
                    }
                    _ => return self.unexpected(client),
                }
            }
            _ => return self.unexpected(client),
        }
        Ok(DataSetSchemaEvent::Progress)
    }
    fn unexpected<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<DataSetSchemaEvent, IedError<E>> {
        client.disconnect();
        Err(self.refuse(Diagnostic::new(
            self.stage(),
            Reason::Protocol,
            "unexpected DataSet schema response",
        )))
    }
}
