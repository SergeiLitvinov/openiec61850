//! Sealed adapters retain the actual raw/typed/IED lifecycle, including typed correlation.
use super::{
    BorrowedMmsClient, BorrowedMmsRunner, ByteStream, CallerIedClient, CallerMmsPollError,
    CallerMmsPollTurn, MmsPhase, OperationContext, TpktTransmitStatus,
};
mod sealed {
    pub trait Endpoint {}
}
/// The original raw MMS runner, typed MMS client or IED facade, retaining its operation owners.
/// Sealed to the provided adapters: each delegates to its original polling/correlation path.
pub trait CallerMmsPollEndpoint: sealed::Endpoint {
    /// Original phase for coherent local handshake-budget accounting.
    fn mms_phase(&self) -> MmsPhase;
    /// Whether the original endpoint has a saved response awaiting explicit retry/discard.
    fn has_saved_reply(&self) -> bool;
    /// Perform one original bounded transport/event turn without implicit response admission.
    /// # Errors
    /// Original protocol, backend or context error.
    fn poll_endpoint<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>>;
    /// Drain original TX without advancing receive, typed lifecycle or correlation metadata.
    /// # Errors
    /// Original framing, backend or context error.
    fn drain_endpoint<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<TpktTransmitStatus, CallerMmsPollError<S::Error>>;
}
impl sealed::Endpoint for BorrowedMmsRunner<'_, '_> {}
impl CallerMmsPollEndpoint for BorrowedMmsRunner<'_, '_> {
    fn mms_phase(&self) -> MmsPhase {
        self.phase()
    }
    fn has_saved_reply(&self) -> bool {
        self.prepared_response().is_some()
    }
    fn poll_endpoint<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        self.poll_next(stream, context)
    }
    fn drain_endpoint<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<TpktTransmitStatus, CallerMmsPollError<S::Error>> {
        self.drain_transmit(stream, context)
    }
}
impl sealed::Endpoint for BorrowedMmsClient<'_, '_, '_> {}
impl CallerMmsPollEndpoint for BorrowedMmsClient<'_, '_, '_> {
    fn mms_phase(&self) -> MmsPhase {
        self.phase()
    }
    fn has_saved_reply(&self) -> bool {
        self.runner().prepared_response().is_some()
    }
    fn poll_endpoint<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        self.poll_next(stream, context)
    }
    fn drain_endpoint<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<TpktTransmitStatus, CallerMmsPollError<S::Error>> {
        self.drain_transmit(stream, context)
    }
}
impl sealed::Endpoint for CallerIedClient<'_, '_, '_, '_> {}
impl CallerMmsPollEndpoint for CallerIedClient<'_, '_, '_, '_> {
    fn mms_phase(&self) -> MmsPhase {
        self.mms().phase()
    }
    fn has_saved_reply(&self) -> bool {
        self.mms().runner().prepared_response().is_some()
    }
    fn poll_endpoint<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        self.poll_next(stream, context)
    }
    fn drain_endpoint<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<TpktTransmitStatus, CallerMmsPollError<S::Error>> {
        self.mms_mut().drain_transmit(stream, context)
    }
}
