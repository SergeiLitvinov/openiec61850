//! Reverse-upload Future preserves copied recovery evidence on completion, error and Drop.
use super::{
    AsyncIedClient, IedError, IedWake, MmsClientError,
    compound::{Continuation, Step},
};
use crate::ied::{
    IedClient,
    files::{FileTransferLimits, RemoteFilePath, UploadContinuation, UploadEvent, UploadRecovery},
};
use alloc::vec::Vec;
use openiec61850_platform::{ByteStream, OperationContext};

struct Upload<'a, E> {
    transfer: UploadContinuation<E>,
    receipt: &'a mut Option<UploadRecovery>,
}
impl<S: ByteStream> Continuation<S> for Upload<'_, S::Error> {
    type Output = u64;
    fn advance(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
    ) -> Result<Step<u64>, IedError<S::Error>> {
        let result = self.transfer.poll(client, context, context.now_ms());
        *self.receipt = Some(self.transfer.recovery());
        Ok(match result? {
            UploadEvent::WouldBlock => Step::Pending,
            UploadEvent::Progress => Step::Progress,
            UploadEvent::InformationReport(report) => Step::Report(report),
            UploadEvent::Complete(bytes) => Step::Complete(bytes),
        })
    }
    fn abandon(&mut self, client: &mut IedClient<S>) -> Result<(), &'static str> {
        let result = self.transfer.abandon(client);
        *self.receipt = Some(self.transfer.recovery());
        result
    }
}
impl<S: ByteStream, W: IedWake<S>> AsyncIedClient<'_, S, W> {
    /// Serve copied immutable bytes through original reverse Open/Read/Close and ObtainFile ACK.
    /// Uses one deadline/byte/chunk budget and the common fair runtime-neutral Future driver.
    /// Receipt is updated after every turn and abandonment, including Drop. It is accessible
    /// after the exclusive Future borrow ends; supplied bytes/queued Close are not remote commit.
    /// An unpolled future leaves receipt unchanged. First poll clears it; admission failure
    /// leaves None. Accepted work records exact original ID/deadline and uncertainty.
    /// Drop/cancel after admission disconnects without rollback, replay or source-file I/O.
    /// # Errors
    /// Invalid source/limits, reverse service/order/ID, missing report handler, peer/transport or stop.
    pub async fn upload(
        &mut self,
        alias: &RemoteFilePath,
        destination: &RemoteFilePath,
        data: Vec<u8>,
        limits: FileTransferLimits,
        receipt: &mut Option<UploadRecovery>,
        context: OperationContext<'_>,
    ) -> Result<u64, IedError<S::Error>> {
        *receipt = None;
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let transfer =
            self.client
                .begin_upload(alias, destination, data, limits, context.deadline_ms())?;
        *receipt = Some(transfer.recovery());
        self.compound(Upload { transfer, receipt }, context).await
    }
}
