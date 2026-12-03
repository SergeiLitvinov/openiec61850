//! Owned bounded download continuation; no filesystem, sleeps or workers.
use super::{FileTransferLimits, RemoteFilePath, allocation_error};
use crate::ied::ClientIdentity as Arc;
use crate::{
    client::{MmsClientEvent, ServiceResult},
    ied::{IedClient, blocking::IedError},
    variable_access::information_report::OwnedInformationReport,
};
use alloc::vec::Vec;
use openiec61850_platform::{ByteStream, OperationContext};

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Open,
    Read,
    Cleanup,
    Close,
    Done,
}

/// One bounded download turn. Reports do not extend the transfer deadline.
pub enum DownloadEvent {
    /// No I/O direction can progress.
    WouldBlock,
    /// Protocol/transfer progressed; no partial file is published.
    Progress,
    /// Forward this unsolicited report to the application's bounded handler.
    InformationReport(OwnedInformationReport),
    /// FileClose succeeded; the complete owned bytes are published exactly once.
    Complete(Vec<u8>),
}
/// State for one association-bound FileOpen/Read/Close sequence with fixed limits.
/// Drive only this continuation until terminal. Do not independently poll or use
/// the client during it. Before dropping an unfinished continuation call abandon
/// on the original client (or destroy that client); dropping state alone cannot
/// perform I/O or release a peer handle. No failed request is replayed.
pub struct DownloadContinuation<E> {
    identity: Arc<()>,
    phase: Phase,
    initial_id: u32,
    invoke_id: u32,
    deadline: u64,
    limits: FileTransferLimits,
    handle: Option<i32>,
    size: Option<u64>,
    chunks: usize,
    data: Vec<u8>,
    failure: Option<IedError<E>>,
}
impl<S: ByteStream> IedClient<S> {
    /// Queue FileOpen without I/O and return a bounded download continuation.
    /// max_bytes bounds retained file bytes; protocol buffers are additional.
    /// No partial bytes are published.
    /// # Errors
    /// Invalid limits, suspended control, client state or request encoding.
    pub fn begin_download(
        &mut self,
        path: &RemoteFilePath,
        limits: FileTransferLimits,
        deadline_ms: u64,
    ) -> Result<DownloadContinuation<S::Error>, IedError<S::Error>> {
        if limits.max_chunks == 0 || limits.wire.max_read_size == 0 || self.has_suspended_control()
        {
            return Err(IedError::Invalid(
                "invalid download limits or suspended control",
            ));
        }
        let name = path.try_file_name().map_err(allocation_error)?;
        let invoke_id = self
            .mms_mut()
            .file_open(&name, 0, limits.wire, deadline_ms)?;
        Ok(DownloadContinuation {
            identity: self.control_identity.clone(),
            phase: Phase::Open,
            initial_id: invoke_id,
            invoke_id,
            deadline: deadline_ms,
            limits,
            handle: None,
            size: None,
            chunks: 0,
            data: Vec::new(),
            failure: None,
        })
    }
}
impl<E> DownloadContinuation<E> {
    /// Original FileOpen invocation ID, stable across internal read/close requests.
    pub fn initial_invoke_id(&self) -> u32 {
        self.initial_id
    }
    /// Bytes retained and optional advertised total; data remains private until close.
    pub fn progress(&self) -> (usize, Option<u64>) {
        (self.data.len(), self.size)
    }
    #[cfg(all(test, feature = "std"))]
    pub(crate) fn payload_capacity(&self) -> usize {
        self.data.capacity()
    }
    /// Abruptly abandon on the original client, releasing local state/transport.
    /// # Errors
    /// A different client was supplied; neither client is changed.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different download client");
        }
        if self.phase == Phase::Done {
            return Ok(());
        }
        client.disconnect();
        self.phase = Phase::Done;
        self.handle = None;
        self.data = Vec::new();
        self.failure = None;
        Ok(())
    }
    /// Advance one client poll and at most one queued transition, without waiting.
    /// A shorter caller deadline applies to all subsequent reads and cleanup.
    /// # Errors
    /// Service/transport failure, stop, changed size, stalled chunks or resource limit.
    /// After an error, partial bytes are discarded and any unresolved peer handle
    /// requires disconnect. Negative FileOpen and errors after successful cleanup
    /// preserve the association. Calls after terminal never poll or publish again.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<DownloadEvent, IedError<E>> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) || self.phase == Phase::Done {
            return Err(IedError::Invalid(
                "wrong or completed download continuation",
            ));
        }
        let context = context.with_deadline(self.deadline);
        self.deadline = context.deadline_ms();
        if self.phase == Phase::Cleanup {
            let outcome = match context.checkpoint() {
                Ok(()) if now_ms < context.deadline_ms() => {
                    let failure = self.failure.take();
                    self.close(client, failure)
                }
                _ => Err(IedError::Invalid("file handle cleanup requires disconnect")),
            };
            return self.finish_turn(client, outcome);
        }
        let event = match client.poll(context, now_ms) {
            Ok(event) => event,
            Err(error) => {
                let failure = self.failure.take().unwrap_or_else(|| error.into());
                self.abandon(client).map_err(IedError::Invalid)?;
                return Err(failure);
            }
        };
        self.accept_event(client, event)
    }

    pub(crate) fn accept_event<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        event: MmsClientEvent,
    ) -> Result<DownloadEvent, IedError<E>> {
        let outcome = match event {
            MmsClientEvent::WouldBlock => Ok(DownloadEvent::WouldBlock),
            MmsClientEvent::Progress => Ok(DownloadEvent::Progress),
            MmsClientEvent::InformationReport(report) => {
                Ok(DownloadEvent::InformationReport(report))
            }
            MmsClientEvent::Service { invoke_id, result } if invoke_id == self.invoke_id => {
                self.service(client, result)
            }
            MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                let error = IedError::Negative(result);
                match self.phase {
                    Phase::Read => self.close(client, Some(error)),
                    _ => Err(error),
                }
            }
            _ => {
                client.disconnect();
                Err(IedError::Invalid("unexpected download response"))
            }
        };
        self.finish_turn(client, outcome)
    }

    fn finish_turn<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        outcome: Result<DownloadEvent, IedError<E>>,
    ) -> Result<DownloadEvent, IedError<E>> {
        if let Err(error) = outcome {
            let failure = self.failure.take().unwrap_or(error);
            if self.handle.is_some() {
                client.disconnect();
            }
            self.phase = Phase::Done;
            self.handle = None;
            self.data = Vec::new();
            return Err(failure);
        }
        outcome
    }
    fn close<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        failure: Option<IedError<E>>,
    ) -> Result<DownloadEvent, IedError<E>> {
        if failure.is_some() {
            self.data = Vec::new();
        }
        self.failure = failure;
        self.invoke_id = client.mms_mut().file_close(
            self.handle
                .ok_or(IedError::Invalid("missing file handle"))?,
            self.deadline,
        )?;
        self.phase = Phase::Close;
        Ok(DownloadEvent::Progress)
    }
    fn read<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<DownloadEvent, IedError<E>> {
        if self.chunks == self.limits.max_chunks {
            return self.close(client, Some(IedError::Invalid("file chunk limit exceeded")));
        }
        self.invoke_id = client.mms_mut().file_read(
            self.handle
                .ok_or(IedError::Invalid("missing file handle"))?,
            self.limits.wire,
            self.deadline,
        )?;
        self.chunks += 1;
        self.phase = Phase::Read;
        Ok(DownloadEvent::Progress)
    }
    fn service<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        result: ServiceResult,
    ) -> Result<DownloadEvent, IedError<E>> {
        match (self.phase, result) {
            (Phase::Open, ServiceResult::FileOpened(file)) => {
                self.handle = Some(file.frsm_id);
                self.size = Some(u64::from(file.size));
                if u64::from(file.size) > self.limits.maximum_download_bytes()
                    || isize::try_from(file.size).is_err()
                {
                    return self.close(
                        client,
                        Some(IedError::Invalid("file size exceeds transfer limit")),
                    );
                }
                self.read(client)
            }
            (Phase::Read, ServiceResult::FileRead { data, more_follows }) => {
                let size = self.size.expect("FileOpen established size");
                let received = u64::try_from(self.data.len()).expect("validated FileOpen size");
                let length = match self.limits.validate_download_chunk(
                    size,
                    received,
                    data.len(),
                    more_follows,
                    self.chunks,
                ) {
                    Ok(total) => usize::try_from(total).expect("validated FileOpen size"),
                    Err(reason) => return self.close(client, Some(IedError::Invalid(reason))),
                };
                if length > self.data.capacity() {
                    let size = usize::try_from(size).expect("validated FileOpen size");
                    let capacity = self.data.capacity().saturating_mul(2).max(length).min(size);
                    if let Err(error) = self.data.try_reserve_exact(capacity - self.data.len()) {
                        self.data = Vec::new();
                        self.failure = Some(allocation_error(error).into());
                        self.phase = Phase::Cleanup;
                        return Ok(DownloadEvent::Progress);
                    }
                }
                self.data.extend_from_slice(&data);
                if more_follows {
                    self.read(client)
                } else {
                    self.close(client, None)
                }
            }
            (Phase::Close, ServiceResult::FileClosed) => {
                self.handle = None;
                self.phase = Phase::Done;
                if let Some(error) = self.failure.take() {
                    Err(error)
                } else {
                    Ok(DownloadEvent::Complete(core::mem::take(&mut self.data)))
                }
            }
            _ => {
                client.disconnect();
                Err(IedError::Invalid("unexpected file service result"))
            }
        }
    }
}
