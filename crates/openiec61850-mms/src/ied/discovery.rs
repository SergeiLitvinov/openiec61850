//! Original-association owned discovery, sharing the borrowed MMS traversal.

use super::IedClient;
use crate::client::discovery::{DiscoveryError, DiscoveryEvent, DiscoveryLimits, DiscoveryState};
use crate::ied::ClientIdentity as Arc;
use openiec61850_platform::{ByteStream, OperationContext};
/// Owned full domain-specific variable/type scan, without borrowed client retention.
/// Drive only this scan until terminal. Before dropping unfinished state, abandon
/// it on the original client or destroy that client; Drop alone cannot cancel requests.
/// Results exclude data sets, VMD/association variables and inferred CDC semantics.
pub struct DiscoveryContinuation<E> {
    identity: Arc<()>,
    initial_id: u32,
    state: DiscoveryState<E>,
    terminal: bool,
}
impl<S: ByteStream> IedClient<S> {
    /// Validate limits and queue the first directory request without I/O.
    /// All requests retain one deadline; no retries, reconnects or partial publication.
    /// # Errors
    /// Suspended control, invalid limits, lifecycle, encoding or queue failure.
    pub fn begin_discovery(
        &mut self,
        limits: DiscoveryLimits,
        deadline_ms: u64,
    ) -> Result<DiscoveryContinuation<S::Error>, DiscoveryError<S::Error>> {
        if self.has_suspended_control() {
            return Err(DiscoveryError::Unexpected);
        }
        let mut state = DiscoveryState::new(self.mms_mut(), limits, deadline_ms)?;
        let initial_id = state.start(self.mms_mut())?;
        Ok(DiscoveryContinuation {
            identity: self.control_identity.clone(),
            initial_id,
            state,
            terminal: false,
        })
    }
}
impl<E> DiscoveryContinuation<E> {
    /// First request ID, stable across internal directory and metadata requests.
    pub fn initial_invoke_id(&self) -> u32 {
        self.initial_id
    }
    /// Abandon an unfinished scan and its transport. Terminal abandonment is a no-op.
    /// # Errors
    /// Different original client; neither association is modified.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different discovery client");
        }
        if !self.terminal {
            self.state.abandon(client.mms_mut());
            self.terminal = true;
        }
        Ok(())
    }
    /// One transport step or queued internal request, without waiting.
    /// Original identity/deadline cannot be replaced. Completed peer/quota failures
    /// preserve the association; cancellation/timeout/transport failure disposes it.
    /// # Errors
    /// Wrong/terminal client, quotas, negative reply, malformed metadata or stop.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<DiscoveryEvent, DiscoveryError<E>> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err(DiscoveryError::Unexpected);
        }
        if self.terminal {
            return Err(DiscoveryError::Finished);
        }
        let outcome = self.state.poll(client.mms_mut(), context, now_ms);
        if outcome.is_err() || matches!(outcome, Ok(DiscoveryEvent::Complete(_))) {
            self.terminal = true;
        }
        if matches!(
            outcome,
            Err(DiscoveryError::Stopped(_)
                | DiscoveryError::Client(_)
                | DiscoveryError::Unexpected)
        ) {
            client.disconnect();
        }
        outcome
    }
}
