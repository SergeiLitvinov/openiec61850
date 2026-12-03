//! Application-facing owned IED server for the supported fixed/SCL model.
//! IEC 61850-8-1 Ed.2.1; PROVISIONAL. Local updates are trusted application operations.

use crate::connection_set::ServerShutdown;
use crate::fixed_model::{FixedMmsModel, FixedModelError};
use crate::fixed_server::{FixedMmsServer, FixedServerApplication, FixedServerEvent};
use core::net::SocketAddr;
use openiec61850_mms::data::Data;
use openiec61850_mms::data_reference::DataReference;
use openiec61850_mms::ied::DataSelection;
use openiec61850_mms::variable_access::{AccessResult, VariableSpecification, WriteResult};
use openiec61850_platform::{
    AdmissionSnapshot, ByteListener, ByteStream, OperationContext, OperationStop,
};

/// Owns a live IEC model, listener, clients, policy, quotas and shutdown lifecycle.
/// Applications update values between bounded poll turns; connected readers see committed
/// values through the same model. This does not advertise unimplemented ACSI families.
pub struct IedServer<L: ByteListener, A> {
    server: FixedMmsServer<L, A>,
}
impl<L: ByteListener, A: FixedServerApplication<L::Stream>> IedServer<L, A> {
    /// Adopt a configured server, including an explicitly required-TLS listener.
    pub fn from_fixed(server: FixedMmsServer<L, A>) -> Self {
        Self { server }
    }
    /// Read the live application value selected by an IEC reference.
    pub fn read_value(&self, reference: &DataReference) -> AccessResult<'_> {
        self.server.model().read_local(&VariableSpecification {
            name: reference.object_name(),
            alternate_access: None,
        })
    }
    /// Read an array/component selection from the same live model served to peers.
    pub fn read_selected(&self, selection: &DataSelection) -> AccessResult<'_> {
        self.server.model().read_local(&selection.specification())
    }
    /// Commit a trusted process-value update after model/schema validation.
    /// # Errors
    /// Model/encoding failure. Type mismatch or missing object returns a failure result.
    pub fn update_value(
        &mut self,
        reference: &DataReference,
        value: &Data<'_>,
    ) -> Result<WriteResult, FixedModelError> {
        self.server.update_value(
            &VariableSpecification {
                name: reference.object_name(),
                alternate_access: None,
            },
            value,
        )
    }
    /// Atomically update one selected path while preserving unrelated members.
    /// # Errors
    /// Model/encoding failure; type/access failure leaves the prior value unchanged.
    pub fn update_selected(
        &mut self,
        selection: &DataSelection,
        value: &Data<'_>,
    ) -> Result<WriteResult, FixedModelError> {
        self.server.update_value(&selection.specification(), value)
    }
    /// Report the physical outcome of an accepted enhanced command. This schedules the
    /// correlated notification for its original association; it does not repeat actuation.
    /// # Errors
    /// Unknown object, owner/number mismatch or notification queue limit.
    pub fn complete_control(
        &mut self,
        reference: &str,
        owner: crate::report_control::AssociationId,
        number: u8,
        result: crate::control::CommandTermination,
    ) -> Result<(), FixedModelError> {
        self.server
            .complete_control(reference, owner, number, result)
    }

    /// Poll at most one retained command after owner disconnect; consume the returned result.
    /// The application must explicitly schedule this alongside network polling.
    pub fn poll_detached_control(
        &mut self,
        now: u64,
    ) -> Option<crate::fixed_model::DetachedControlEvent> {
        self.server.model_mut().poll_detached_control(now)
    }

    /// Cancel a retained command before actuation, using its original owner and sequence number.
    /// # Errors
    /// Unknown object, mismatched identity or command already executed/not detached.
    pub fn cancel_detached_control(
        &mut self,
        reference: &str,
        owner: crate::report_control::AssociationId,
        number: u8,
    ) -> Result<(), FixedModelError> {
        self.server
            .model_mut()
            .cancel_detached_control(reference, owner, number)
    }

    /// Process one fair bounded network/lifecycle turn without sleeping.
    /// # Errors
    /// Global cancellation/deadline preserves ownership; individual peer errors are events.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<FixedServerEvent<L::Error, <L::Stream as ByteStream>::Error>, OperationStop> {
        self.server.poll(context, now)
    }
    /// Stop admission and allow existing clients to finish until this absolute deadline.
    pub fn begin_shutdown(&mut self, deadline: u64) {
        self.server.begin_shutdown(deadline);
    }
    /// Current shutdown state.
    pub fn shutdown_state(&self) -> ServerShutdown {
        self.server.shutdown_state()
    }
    /// Reserved connection/handshake/buffer quotas.
    pub fn usage(&self) -> AdmissionSnapshot {
        self.server.usage()
    }
    /// Listener address, absent after shutdown begins.
    pub fn local_address(&self) -> Option<SocketAddr> {
        self.server.local_address()
    }
    /// Application policy and audit sink; already authenticated identities remain fixed.
    pub fn application_mut(&mut self) -> &mut A {
        self.server.application_mut()
    }
    /// Read-only live model metadata and registry.
    pub fn model(&self) -> &FixedMmsModel {
        self.server.model()
    }
    /// Trusted application model access between poll turns, including batch updates, journals,
    /// explicit time/quality, deadbands, substitutions and validated model additions.
    pub fn model_mut(&mut self) -> &mut FixedMmsModel {
        self.server.model_mut()
    }

    /// Transfer ownership without dropping connections or changing the model.
    pub fn into_fixed(self) -> FixedMmsServer<L, A> {
        self.server
    }
}
/// Standard nonblocking TCP IED server.
#[cfg(feature = "std")]
pub type StdIedServer<A> = IedServer<StdTcpListener, A>;
#[cfg(feature = "std")]
impl<A: FixedServerApplication<StdTcpStream>> StdIedServer<A> {
    /// Bind an explicitly unsecured TCP server with an owned model and policy.
    /// # Errors
    /// Invalid quotas or bind failure; no fallback address or transport is selected.
    pub fn bind_unsecured(
        address: SocketAddr,
        model: FixedMmsModel,
        application: A,
        limits: FixedServerLimits,
    ) -> Result<Self, FixedServerBindError> {
        FixedMmsServer::bind(address, model, application, limits).map(Self::from_fixed)
    }
}

#[cfg(feature = "std")]
mod execution;
#[cfg(feature = "std")]
pub use execution::{ServerCommand, ServerExecution, ServerThread};

#[cfg(feature = "std")]
use crate::fixed_server::{FixedServerBindError, FixedServerLimits};
#[cfg(feature = "std")]
use openiec61850_platform::{StdTcpListener, StdTcpStream};
