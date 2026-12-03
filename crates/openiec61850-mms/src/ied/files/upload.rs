//! Copied-source polling upload through explicit reverse file services.
use super::{FileTransferLimits, RemoteFilePath, allocation_error};
use crate::ied::ClientIdentity as Arc;
use crate::{
    client::{MmsClientEvent, ServiceResult},
    file_service::{
        FileAttributes, FileOpenResponse, FileReadResponse, FileSourceRequest as Q,
        FileSourceResponse as R,
    },
    ied::{IedClient, blocking::IedError},
    variable_access::information_report::OwnedInformationReport,
};
use alloc::vec::Vec;
use core::marker::PhantomData;
use openiec61850_platform::{ByteStream, OperationContext};

/// One upload turn; supplied source bytes do not prove destination commit.
pub enum UploadEvent {
    /// No I/O direction can progress.
    WouldBlock,
    /// Transport or reverse-source service progressed.
    Progress,
    /// Forward to the application's bounded report handler.
    InformationReport(OwnedInformationReport),
    /// Peer completed ObtainFile after source closure; exact byte count.
    Complete(u64),
}
/// Local upload outcome; only Confirmed establishes a successful final peer reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadOutcome {
    /// Original ObtainFile is still being driven.
    InProgress,
    /// Correlated successful ObtainFile reply followed validated source closure.
    Confirmed,
    /// Poll failed. A correlated peer refusal leaves the association usable.
    Failed,
    /// The application explicitly abandoned the unfinished operation.
    Abandoned,
}
/// Detached scalar recovery metadata; does not retain the source allocation or perform I/O.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UploadRecovery {
    /// Original ObtainFile invocation, separate from reverse-source request IDs.
    pub invoke_id: u32,
    /// Immutable original monotonic deadline.
    pub deadline_ms: u64,
    /// Source bytes accepted into local reverse-response queues, not acknowledged disk bytes.
    pub bytes_supplied: usize,
    /// Immutable original source size, including zero for an empty file.
    pub total_bytes: usize,
    /// A response to an authorized source Open was admitted locally.
    pub source_opened: bool,
    /// Source Close response was admitted locally; delivery is not implied.
    pub source_close_queued: bool,
    /// True until successful final acknowledgement; failure never proves remote rollback.
    pub destination_uncertain: bool,
    /// Local operation outcome, preserved across repeated terminal calls.
    pub outcome: UploadOutcome,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    AwaitOpen,
    Reading,
    Eof,
    Closed,
    Terminal,
}
/// One association-bound upload of owned immutable bytes. No OS source is opened.
/// Drive only this continuation until terminal; before dropping unfinished state,
/// abandon on the original client or destroy that client. A correlated peer refusal
/// leaves the association usable. Other runtime failures disconnect. The remote
/// destination may be uncertain; the operation is never replayed.
pub struct UploadContinuation<E> {
    identity: Arc<()>,
    invoke_id: u32,
    deadline: u64,
    poll_deadline: u64,
    limits: FileTransferLimits,
    alias: RemoteFilePath,
    destination: RemoteFilePath,
    data: Vec<u8>,
    total: usize,
    offset: usize,
    chunks: usize,
    reverse: Option<(u32, Q)>,
    phase: Phase,
    source_opened: bool,
    source_close_queued: bool,
    outcome: UploadOutcome,
    error: PhantomData<E>,
}
impl<S: ByteStream> IedClient<S> {
    /// Queue ObtainFile without I/O, exposing only the exact supplied alias.
    /// Ownership of data is consumed. Each reverse Read is bounded by max_read_size
    /// and the negotiated response PDU. Source size must fit the caller and MMS limits.
    /// # Errors
    /// Invalid quota, suspended control, request encoding or client state.
    pub fn begin_upload(
        &mut self,
        alias: &RemoteFilePath,
        destination: &RemoteFilePath,
        data: Vec<u8>,
        limits: FileTransferLimits,
        deadline_ms: u64,
    ) -> Result<UploadContinuation<S::Error>, IedError<S::Error>> {
        let size =
            u64::try_from(data.len()).map_err(|_| IedError::Invalid("upload size overflow"))?;
        if size > limits.max_bytes
            || size > u64::from(u32::MAX)
            || limits.max_chunks == 0
            || limits.wire.max_read_size == 0
            || self.has_suspended_control()
        {
            return Err(IedError::Invalid(
                "invalid upload size/limits or suspended control",
            ));
        }
        let owned_alias = alias.try_copy().map_err(allocation_error)?;
        let owned_destination = destination.try_copy().map_err(allocation_error)?;
        let source = alias.try_file_name().map_err(allocation_error)?;
        let destination_name = destination.try_file_name().map_err(allocation_error)?;
        let invoke_id =
            self.mms_mut()
                .obtain_file(&source, &destination_name, limits.wire, deadline_ms)?;
        Ok(UploadContinuation {
            identity: self.control_identity.clone(),
            invoke_id,
            deadline: deadline_ms,
            poll_deadline: deadline_ms,
            limits,
            alias: owned_alias,
            destination: owned_destination,
            total: data.len(),
            data,
            offset: 0,
            chunks: 0,
            reverse: None,
            phase: Phase::AwaitOpen,
            source_opened: false,
            source_close_queued: false,
            outcome: UploadOutcome::InProgress,
            error: PhantomData,
        })
    }
}
impl<E> UploadContinuation<E> {
    /// Original ObtainFile ID; reverse request IDs belong to the opposite direction.
    pub fn invoke_id(&self) -> u32 {
        self.invoke_id
    }
    /// Supplied bytes and immutable total. Completion still requires ObtainFile ACK.
    pub fn progress(&self) -> (usize, usize) {
        (self.offset, self.total)
    }
    /// Original validated destination, retained after source discard for explicit reconciliation.
    pub fn destination(&self) -> &RemoteFilePath {
        &self.destination
    }
    /// Copy original identity/progress/outcome metadata without allocation, I/O or retry.
    /// Uncertainty remains true for negative replies, transport failures and abandonment:
    /// no unsuccessful local outcome guarantees that a remote file was not changed.
    pub fn recovery(&self) -> UploadRecovery {
        UploadRecovery {
            invoke_id: self.invoke_id,
            deadline_ms: self.deadline,
            bytes_supplied: self.offset,
            total_bytes: self.total,
            source_opened: self.source_opened,
            source_close_queued: self.source_close_queued,
            destination_uncertain: self.outcome != UploadOutcome::Confirmed,
            outcome: self.outcome,
        }
    }
    /// Abruptly abandon unfinished state, discarding source bytes and transport.
    /// # Errors
    /// A different client is supplied; neither client is changed.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different upload client");
        }
        if self.phase != Phase::Terminal {
            client.disconnect();
            self.data = Vec::new();
            self.reverse = None;
            self.phase = Phase::Terminal;
            self.outcome = UploadOutcome::Abandoned;
        }
        Ok(())
    }
    /// Advance one poll and at most one reverse response without waiting. Original
    /// deadline can only be shortened; reports preserve the effective deadline. A successful result is
    /// emitted once, only after authorized Open/Read/Close and final ObtainFile ACK.
    /// Pending transport output drains before the retained reverse request is answered.
    /// A blocked transmit preserves that request and the source offset for the next poll.
    /// # Errors
    /// Invalid source/handle/order, quota, rejection, stop or transport failure.
    /// A correlated negative reply completes the transfer and leaves the association usable.
    /// Other runtime failures disconnect without claiming remote rollback.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<UploadEvent, IedError<E>> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) || self.phase == Phase::Terminal {
            return Err(IedError::Invalid("wrong or completed upload continuation"));
        }
        let context = context.with_deadline(self.poll_deadline);
        self.poll_deadline = context.deadline_ms();
        let outcome = (|| {
            if now_ms >= self.poll_deadline {
                use crate::client::MmsClientError;
                context.checkpoint().map_err(MmsClientError::Stopped)?;
                return Err(MmsClientError::RequestTimeout(self.invoke_id).into());
            }
            if self.reverse.is_some() {
                return self.poll_reverse(client, context);
            }
            let event = client.poll(context, now_ms)?;
            context
                .checkpoint()
                .map_err(crate::client::MmsClientError::Stopped)?;
            match event {
                MmsClientEvent::Progress => Ok(UploadEvent::Progress),
                MmsClientEvent::WouldBlock => Ok(UploadEvent::WouldBlock),
                MmsClientEvent::InformationReport(report) => {
                    Ok(UploadEvent::InformationReport(report))
                }
                MmsClientEvent::FileSourceRequest { invoke_id, request } => {
                    self.reverse = Some((invoke_id, request));
                    self.poll_reverse(client, context)
                }
                MmsClientEvent::Service {
                    invoke_id,
                    result: ServiceResult::FileObtained,
                } if invoke_id == self.invoke_id
                    && self.phase == Phase::Closed
                    && self.offset == self.total =>
                {
                    self.phase = Phase::Terminal;
                    self.outcome = UploadOutcome::Confirmed;
                    self.data = Vec::new();
                    Ok(UploadEvent::Complete(
                        u64::try_from(self.total)
                            .map_err(|_| IedError::Invalid("upload size overflow"))?,
                    ))
                }
                MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                    self.phase = Phase::Terminal;
                    self.outcome = UploadOutcome::Failed;
                    self.data = Vec::new();
                    Err(IedError::Negative(result))
                }
                _ => Err(IedError::Invalid(
                    "unexpected or early ObtainFile completion",
                )),
            }
        })();
        if outcome.is_err() && self.phase != Phase::Terminal {
            self.abandon(client).map_err(IedError::Invalid)?;
            self.outcome = UploadOutcome::Failed;
        }
        outcome
    }
    fn poll_reverse<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
    ) -> Result<UploadEvent, IedError<E>> {
        use crate::connection::TpktTransmitStatus;
        context
            .checkpoint()
            .map_err(crate::client::MmsClientError::Stopped)?;
        match client.mms_mut().flush_file_source_transmit(context)? {
            TpktTransmitStatus::WouldBlock => Ok(UploadEvent::WouldBlock),
            TpktTransmitStatus::Progress => Ok(UploadEvent::Progress),
            TpktTransmitStatus::Idle => {
                let (id, request) = self.reverse.take().expect("retained reverse request");
                self.respond(client, id, request)?;
                Ok(UploadEvent::Progress)
            }
        }
    }
    fn respond<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        id: u32,
        request: Q,
    ) -> Result<(), IedError<E>> {
        match request {
            Q::Open {
                components,
                position,
            } if self.phase == Phase::AwaitOpen
                && position == 0
                && components.len() == 1
                && components[0] == self.alias.wire_name.as_bytes() =>
            {
                client.mms_mut().respond_file_source(
                    id,
                    R::Open(FileOpenResponse {
                        frsm_id: 1,
                        attributes: FileAttributes {
                            size: u32::try_from(self.total)
                                .map_err(|_| IedError::Invalid("upload size overflow"))?,
                            last_modified: None,
                        },
                    }),
                )?;
                self.phase = Phase::Reading;
                self.source_opened = true;
            }
            Q::Read(1) if self.phase == Phase::Reading => {
                if self.chunks == self.limits.max_chunks {
                    return Err(IedError::Invalid("upload chunk budget exceeded"));
                }
                let remaining = self.total - self.offset;
                let end = self.offset
                    + client.mms_mut().file_source_read_budget(
                        id,
                        &self.data[self.offset..],
                        remaining,
                        self.limits.wire,
                    )?;
                client.mms_mut().respond_file_source(
                    id,
                    R::Read(FileReadResponse {
                        data: &self.data[self.offset..end],
                        more_follows: end < self.total,
                    }),
                )?;
                self.offset = end;
                self.chunks += 1;
                if end == self.total {
                    self.phase = Phase::Eof;
                }
            }
            Q::Close(1) if matches!(self.phase, Phase::Reading | Phase::Eof) => {
                client.mms_mut().respond_file_source(id, R::Close)?;
                self.phase = Phase::Closed;
                self.source_close_queued = true;
            }
            _ => {
                return Err(IedError::Invalid(
                    "unauthorized source or invalid upload handle/order",
                ));
            }
        }
        Ok(())
    }
}
