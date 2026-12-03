//! Application-facing IEC client over owned MMS transport, including TLS streams.
//! IEC 61850-8-1 Ed.2.1 / ISO 9506-2 Ed.2; PROVISIONAL.
//! Polling never sleeps or spawns a task. The blocking adapter is explicitly selected.
use alloc::{vec, vec::Vec};
pub mod asynchronous;
#[cfg(feature = "std")]
pub mod blocking;
#[cfg(not(feature = "std"))]
/// Shared operation errors; blocking adapters require the `std` feature.
pub mod blocking {
    pub use super::error::IedError;
}
pub mod brcb;
pub mod connect;
pub mod control;
mod error;
#[cfg(feature = "std")]
pub use connect::IedClientBootstrap;
pub use connect::IedClientConfig;
pub use error::IedError;
pub mod data_set_directory;
pub mod discovery;
pub mod files;
pub mod lcb;
pub mod logs;
#[cfg(feature = "scl")]
pub mod multicast_schema;
pub mod reference;
pub mod report_data;
pub mod report_monitor;
mod report_wait;
pub mod reports;
#[cfg(feature = "std")]
pub mod runtime;
#[cfg(feature = "scl")]
pub mod schema_snapshot;
#[cfg(feature = "scl")]
pub mod scl_inputs;
#[cfg(feature = "scl")]
pub mod scl_members;
#[cfg(feature = "scl")]
pub mod scl_values;
pub mod settings;
use crate::client::discovery::{DiscoveryError, DiscoveryLimits, ModelDiscovery};
use crate::client::{MmsClient, MmsClientError, MmsClientEvent, MmsClientState};
use crate::connection::{ClientConnectOptions, MmsClientConnect};
use crate::data::Data;
use crate::data_reference::DataReference;
use crate::runner::MmsRunner;
use crate::variable_access::{
    DeleteNamedVariableListRequest, NamedVariableListWithAccess, ReadRequest, VariableAccess,
    VariableAccessLimits, WriteRequest,
};
use openiec61850_platform::{ByteStream, OperationContext};
pub use reference::{DataSelection, DataSetReference};

/// Owns the connection and value limits for reference-oriented application operations.
/// Plaintext/TLS selection happens at transport construction; this API never downgrades.
/// Mutations and stateful requests are never retried automatically.
pub struct IedClient<S: ByteStream> {
    client: MmsClient<S>,
    limits: VariableAccessLimits,
    control_number: u16,
    control_identity: ClientIdentity<()>,
    control_suspended: bool,
}
impl<S: ByteStream> IedClient<S> {
    /// Whether an explicit suspended command owns this association's control lifecycle.
    pub fn has_suspended_control(&self) -> bool {
        self.control_suspended
    }
    /// Adopt an owned MMS connection, preserving negotiation and pending state.
    pub fn from_mms(client: MmsClient<S>, limits: VariableAccessLimits) -> Self {
        Self {
            client,
            limits,
            control_number: 0,
            control_identity: ClientIdentity::new(()),
            control_suspended: false,
        }
    }
    /// Start association over an owned connected transport (plain or required TLS).
    /// # Errors
    /// Invalid runner or connection proposal; transport ownership is dropped on failure.
    pub fn connect(
        stream: S,
        runner: MmsRunner,
        options: ClientConnectOptions<'_>,
        limits: VariableAccessLimits,
        deadline: u64,
    ) -> Result<Self, MmsClientError<S::Error>> {
        let driver = MmsClientConnect::new(stream, runner, options, deadline)
            .map_err(MmsClientError::Connect)?;
        Ok(Self::from_mms(MmsClient::new(driver), limits))
    }
    /// State of the owned association.
    pub fn state(&self) -> MmsClientState {
        self.client.state()
    }
    /// Inspect the original transport without detaching it or changing the association.
    /// A required TLS transport exposes its validated channel metadata here once available.
    /// Returns `None` before association, during shutdown, and after disconnect.
    pub fn transport(&self) -> Option<&S> {
        self.client.transport()
    }
    /// Explicit lower-level service access; no transport is detached.
    pub fn mms_mut(&mut self) -> &mut MmsClient<S> {
        &mut self.client
    }
    /// Transfer ownership back to the MMS layer without reconnecting.
    pub fn into_mms(self) -> MmsClient<S> {
        self.client
    }
    /// Advance one bounded turn; results own their values and carry request IDs.
    /// # Errors
    /// Cancellation, timeout, framing or transport failure drops the transport.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<MmsClientEvent, MmsClientError<S::Error>> {
        self.client.poll(context, now)
    }
    /// Identify the peer. No request is replayed.
    /// # Errors
    /// Busy, lifecycle, encoding or queue failure.
    pub fn identify(&mut self, deadline: u64) -> Result<u32, MmsClientError<S::Error>> {
        self.client.identify(deadline)
    }
    /// Read an IEC data reference without constructing an MMS request.
    /// # Errors
    /// Busy, invalid request or lifecycle failure.
    pub fn read_value(
        &mut self,
        reference: &DataReference,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        self.client.read(
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![reference.object_name()]),
            },
            self.limits,
            deadline,
        )
    }
    /// Write one reference. A timeout means the remote outcome may be unknown.
    /// # Errors
    /// Busy, invalid value, encoding or lifecycle failure.
    pub fn write_value(
        &mut self,
        reference: &DataReference,
        value: Data<'_>,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        self.client.write(
            &WriteRequest {
                variables: VariableAccess::ListOfVariables(vec![reference.object_name()]),
                values: vec![value],
            },
            self.limits,
            deadline,
        )
    }
    /// Read ordered mixed references and array/component selections in one request.
    /// # Errors
    /// Invalid selection, count, encoding, Busy or lifecycle failure.
    pub fn read_values(
        &mut self,
        selections: &[DataSelection],
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        self.client.read(
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariableSpecifications(
                    selections
                        .iter()
                        .map(DataSelection::specification)
                        .collect(),
                ),
            },
            self.limits,
            deadline,
        )
    }
    /// Write ordered selected values; per-item outcomes are delivered independently.
    /// # Errors
    /// Count mismatch, codec, Busy or lifecycle failure. No replay or rollback is implied.
    pub fn write_values(
        &mut self,
        selections: &[DataSelection],
        values: Vec<Data<'_>>,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        if selections.len() != values.len() {
            return Err(MmsClientError::ResultCount {
                expected: selections.len(),
                actual: values.len(),
            });
        }
        self.client.write(
            &WriteRequest {
                variables: VariableAccess::ListOfVariableSpecifications(
                    selections
                        .iter()
                        .map(DataSelection::specification)
                        .collect(),
                ),
                values,
            },
            self.limits,
            deadline,
        )
    }
    /// Create an ordered IEC data set, including selected members.
    /// # Errors
    /// Invalid definition, Busy, lifecycle or queue failure.
    pub fn create_data_set(
        &mut self,
        name: &DataSetReference,
        members: &[DataSelection],
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        self.client.define_data_set(
            &NamedVariableListWithAccess {
                name: name.object_name(),
                variables: members.iter().map(DataSelection::specification).collect(),
            },
            deadline,
        )
    }
    /// Query owned membership and deletion permission.
    /// # Errors
    /// Busy, invalid name or lifecycle failure.
    pub fn data_set_directory(
        &mut self,
        name: &DataSetReference,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        self.client
            .data_set_attributes(name.object_name(), deadline)
    }
    /// Read a named data set, preserving ordered access results.
    /// # Errors
    /// Busy, invalid request or lifecycle failure.
    pub fn read_data_set(
        &mut self,
        name: &DataSetReference,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        self.client.read(
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::VariableListName(name.object_name()),
            },
            self.limits,
            deadline,
        )
    }
    /// Write all named members. The peer validates membership/count and reports per-item results.
    /// # Errors
    /// Busy, invalid values or lifecycle failure.
    pub fn write_data_set(
        &mut self,
        name: &DataSetReference,
        values: Vec<Data<'_>>,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        self.client.write(
            &WriteRequest {
                variables: VariableAccess::VariableListName(name.object_name()),
                values,
            },
            self.limits,
            deadline,
        )
    }
    /// Delete only the explicitly named data set; never use a broad deletion scope.
    /// # Errors
    /// Busy, invalid name or lifecycle failure.
    pub fn delete_data_set(
        &mut self,
        name: &DataSetReference,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        self.client.delete_data_sets(
            &DeleteNamedVariableListRequest {
                names: vec![name.object_name()],
                ..Default::default()
            },
            deadline,
        )
    }
    /// Start a bounded online model scan; partial scans are never published.
    /// # Errors
    /// Invalid limits or client not Ready.
    pub fn discover(
        &mut self,
        limits: DiscoveryLimits,
        deadline: u64,
    ) -> Result<ModelDiscovery<'_, S>, DiscoveryError<S::Error>> {
        ModelDiscovery::new(&mut self.client, limits, deadline)
    }
    /// Conclude, release and drain under one absolute deadline.
    /// # Errors
    /// Busy, lifecycle or queue failure.
    pub fn close(&mut self, deadline: u64) -> Result<(), MmsClientError<S::Error>> {
        self.client.conclude_and_close(deadline)
    }
    /// Abort a Ready association and drain under one deadline.
    /// # Errors
    /// Busy, lifecycle or queue failure; use disconnect to abandon an outstanding request.
    pub fn abort(&mut self, deadline: u64) -> Result<(), MmsClientError<S::Error>> {
        self.client.abort(deadline)
    }
    /// Immediately release local resources and report the abandoned request, if any.
    pub fn disconnect(&mut self) -> Option<u32> {
        self.client.disconnect()
    }
    /// Borrow an explicit blocking adapter; polling API remains runtime-independent.
    #[cfg(feature = "std")]
    pub fn blocking(&mut self) -> blocking::BlockingIedClient<'_, S> {
        blocking::BlockingIedClient::new(self)
    }
}

#[cfg(not(target_has_atomic = "ptr"))]
pub(crate) use alloc::rc::Rc as ClientIdentity;
#[cfg(target_has_atomic = "ptr")]
pub(crate) use alloc::sync::Arc as ClientIdentity;
