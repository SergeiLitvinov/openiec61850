//! Original connected runner observation and immutable admission lease for local engineering.
use super::{BorrowedMmsRunner, Endpoint, Kind, MmsPhase};
/// Copied local drain diagnostics. A detached snapshot is not a lease or remote delivery proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent original-layer diagnostics can coexist and are not mutually exclusive phases"
)]
pub struct CallerMmsDrainState {
    /// MMS association is active, not negotiating/concluding/releasing/closed.
    pub associated: bool,
    /// Every original lower layer is established with no retained input, assembly or framed TX.
    pub lower_drained: bool,
    /// Retained MMS input still requires retry/discard.
    pub pending_input: bool,
    /// Original callback reply still awaits queue admission, without replaying its side effects.
    pub prepared_reply: bool,
    /// Original server input was delivered but has not yet been dispatched/explicitly retired.
    pub server_decision: bool,
    /// Original outstanding incoming server operations.
    pub incoming: usize,
    /// Original outstanding client or server-initiated operations.
    pub outgoing: usize,
}
impl CallerMmsDrainState {
    /// All observed local work is absent. Driver/kernel/peer work is outside this observation.
    pub const fn is_drained(self) -> bool {
        self.associated
            && self.lower_drained
            && !self.pending_input
            && !self.prepared_reply
            && !self.server_decision
            && self.incoming == 0
            && self.outgoing == 0
    }
}
/// Immutable original runner lease; mutation, queueing and pumping require this borrow to end.
/// Include every actual affected connection. This does not prove that driver/kernel queues or
/// remote devices have drained, and does not associate a runner with an arbitrary report owner.
#[must_use = "hold the original runner lease through the entire engineering transaction"]
pub struct CallerMmsEngineeringLease<'runner, 'policy, 'memory> {
    runner: &'runner BorrowedMmsRunner<'policy, 'memory>,
}
impl CallerMmsEngineeringLease<'_, '_, '_> {
    /// Inspect the still-borrowed original local source; no detachable proof token is returned.
    pub fn state(&self) -> CallerMmsDrainState {
        self.runner.drain_state()
    }
}
impl<'policy, 'memory> BorrowedMmsRunner<'policy, 'memory> {
    /// Observe original local lower RX/TX, retained input/reply and operation registries.
    /// Does not mutate, observe clocks, allocate, pump I/O or discard any work.
    pub fn drain_state(&self) -> CallerMmsDrainState {
        let (incoming, outgoing, server) = match &self.endpoint {
            Endpoint::Client(client) => (0, client.pending_count(), false),
            Endpoint::Server(server) => (
                server.incoming_pending_count(),
                server.outgoing_pending_count(),
                true,
            ),
        };
        CallerMmsDrainState {
            associated: self.phase == MmsPhase::Associated,
            lower_drained: self.acse.is_locally_drained(),
            pending_input: self.pending.is_some(),
            prepared_reply: self.prepared_reply.is_some(),
            server_decision: server
                && !self.dispatched
                && self
                    .last_received
                    .is_some_and(|p| matches!(p.kind, Kind::Data)),
            incoming,
            outgoing,
        }
    }
    /// Borrow the actual connected locally drained runner through a synchronous engineering call.
    /// No incoming or outgoing bytes/operations are retired implicitly; drain/process them first.
    /// # Errors
    /// Exact unchanged local drain diagnostics; nothing is mutated on refusal.
    /// ```compile_fail
    /// use openiec61850_mms::runner::BorrowedMmsRunner;
    /// fn cannot_enqueue(runner: &mut BorrowedMmsRunner<'_, '_>) {
    ///     let lease = runner.engineering_lease().unwrap();
    ///     runner.queue_data::<core::convert::Infallible>(&[0xa3, 0]).unwrap();
    ///     let _ = lease.state();
    /// }
    /// ```
    pub fn engineering_lease(
        &self,
    ) -> Result<CallerMmsEngineeringLease<'_, 'policy, 'memory>, CallerMmsDrainState> {
        let state = self.drain_state();
        if !state.is_drained() {
            return Err(state);
        }
        Ok(CallerMmsEngineeringLease { runner: self })
    }
}
