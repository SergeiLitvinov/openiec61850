//! Explicit caller-buffer file operations on the original typed association.
mod streaming;
mod upload;
pub use streaming::*;
#[cfg(feature = "std")]
mod filesystem;
#[cfg(feature = "std")]
pub use filesystem::*;
pub use upload::*;
mod directory;
mod retention;
pub use retention::*;
mod mutation;
use super::{CallerIedClient, CallerIedClientError};
use crate::{
    file_service::{
        BorrowedFileName, BorrowedFileRequest, BorrowedFileResponse, FileError, FileLimits,
    },
    runner::{
        BorrowedMmsRequest, BorrowedMmsResponseValue, CallerMmsPollError, CallerMmsPollTurn,
        MmsPhase, MmsResponseLimits,
    },
};
use core::{convert::Infallible, fmt};
pub use directory::*;
pub use mutation::*;
use openiec61850_platform::{ByteStream, OperationContext};

/// Fixed download storage/request budgets; receive/protocol buffers are additional.
#[derive(Clone, Copy, Debug)]
pub struct CallerDownloadLimits {
    /// Maximum total file bytes, including empty files when zero. Buffered downloads
    /// require this capacity; streaming destinations own their separate staging budget.
    pub max_bytes: usize,
    /// Maximum admitted FileRead requests, at least one for empty-file EOF.
    pub max_chunks: usize,
    /// Request name and per-response chunk profile.
    pub wire: FileLimits,
}
impl CallerDownloadLimits {
    fn maximum_download_bytes(self) -> usize {
        self.max_bytes.min(self.download_capacity_after(0))
    }

    fn download_capacity_after(self, reads: usize) -> usize {
        (self.max_chunks - reads).saturating_mul(self.wire.max_read_size)
    }
}
/// One acknowledged download phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerDownloadPhase {
    /// FileOpen at zero, no implicit resume.
    Open,
    /// Read next peer-cursor chunk exactly once.
    Read,
    /// Close after exact-size EOF, before publishing bytes.
    Close,
    /// Complete file available; Close acknowledged.
    Complete,
    /// Failure/cancellation; explicit recovery required.
    Failed,
    /// Explicit Close of a known handle after failure, never publishes partial bytes.
    Cleanup,
    /// Explicit cleanup acknowledged; no complete file.
    Aborted,
}
/// Failure with original transport/codec errors preserved.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerDownloadError<E> {
    /// Original association, encoding, invoke or response error.
    Client(CallerIedClientError<E>),
    /// Filename profile preflight.
    Name(FileError),
    /// Invalid state or nonexclusive/nonassociated attachment.
    State,
    /// Original operation-group deadline expired.
    Deadline,
    /// Declared size, caller bytes or chunk budget exceeded.
    Limit,
    /// Empty continuing chunk made no progress.
    Stalled,
    /// EOF bytes disagree with advertised size.
    SizeMismatch,
    /// Peer confirmed error/reject; no retry is inferred.
    Negative,
    /// Correlation or response shape mismatch.
    Response,
    /// Streaming destination refused an admitted chunk; its original error is returned by the streaming facade.
    Sink,
}
impl<E: fmt::Display> fmt::Display for CallerDownloadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(e) => e.fmt(f),
            Self::Name(e) => e.fmt(f),
            Self::State => f.write_str("caller download state"),
            Self::Deadline => f.write_str("caller download deadline"),
            Self::Limit => f.write_str("caller download limit"),
            Self::Stalled => f.write_str("caller download stalled"),
            Self::SizeMismatch => f.write_str("caller download size mismatch"),
            Self::Negative => f.write_str("caller download negative response"),
            Self::Response => f.write_str("caller download response"),
            Self::Sink => f.write_str("caller download sink"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CallerDownloadError<E> {}
/// Failed attachment returns the original client and unchanged destination buffer.
pub struct CallerDownloadAttachError<'p, 'm, 'o, 'r, 'b> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    buffer: &'b mut [u8],
    reason: CallerDownloadError<Infallible>,
}
impl fmt::Debug for CallerDownloadAttachError<'_, '_, '_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerDownloadAttachError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl<'p, 'm, 'o, 'r, 'b> CallerDownloadAttachError<'p, 'm, 'o, 'r, 'b> {
    /// Inspect preflight failure without losing owners.
    pub const fn reason(&self) -> &CallerDownloadError<Infallible> {
        &self.reason
    }
    /// Recover unchanged association and bytes.
    pub fn into_parts(self) -> (CallerIedClient<'p, 'm, 'o, 'r>, &'b mut [u8]) {
        (self.client, self.buffer)
    }
}
/// Explicit remote-resource uncertainty; a cancelled FileOpen may have opened an unknown handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerDownloadRecovery {
    /// Terminal/current phase.
    pub phase: CallerDownloadPhase,
    /// Known handle requiring acknowledged Close or original transport closure.
    pub handle: Option<i32>,
    /// Open admitted without definitive response; transport closure may be required.
    pub open_uncertain: bool,
    /// Valid byte prefix only after complete EOF and acknowledged Close.
    pub completed_length: Option<usize>,
    /// Local original request still pending, if cancellation failed or not requested.
    pub pending: Option<u32>,
}
/// Exclusive original-client FileOpen/Read/Close plan with caller-owned hidden staging.
/// No filesystem, allocation, retries, sleeps or Drop I/O. Unfinished drop cannot release
/// a remote handle: recover and explicitly clean up or close the external transport.
/// Recovered buffer may contain partial/stale bytes; only Complete establishes file contents.
pub struct CallerDownload<'n, 'p, 'm, 'o, 'r, 'b> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    name: BorrowedFileName<'n>,
    buffer: &'b mut [u8],
    limits: CallerDownloadLimits,
    phase: CallerDownloadPhase,
    deadline: u64,
    pending: Option<u32>,
    handle: Option<i32>,
    open_uncertain: bool,
    size: Option<usize>,
    length: usize,
    chunks: usize,
}
impl<'n, 'p, 'm, 'o, 'r, 'b> CallerDownload<'n, 'p, 'm, 'o, 'r, 'b> {
    /// Adopt the original associated idle facade and explicit destination storage.
    /// # Errors
    /// Invalid filename, insufficient declared storage, zero chunk budget or busy association.
    #[allow(
        clippy::result_large_err,
        reason = "Return original caller storage without allocation"
    )]
    pub fn new(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        name: BorrowedFileName<'n>,
        buffer: &'b mut [u8],
        limits: CallerDownloadLimits,
        deadline: u64,
    ) -> Result<Self, CallerDownloadAttachError<'p, 'm, 'o, 'r, 'b>> {
        let reason = if let Err(e) = name.validate(limits.wire) {
            Some(CallerDownloadError::Name(e))
        } else if limits.max_bytes > buffer.len()
            || limits.max_chunks == 0
            || limits.wire.max_read_size == 0
        {
            Some(CallerDownloadError::Limit)
        } else if client.mms().phase() != MmsPhase::Associated || client.mms().pending_count() != 0
        {
            Some(CallerDownloadError::State)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(CallerDownloadAttachError {
                client,
                buffer,
                reason,
            });
        }
        Ok(Self {
            client,
            name,
            buffer,
            limits,
            phase: CallerDownloadPhase::Open,
            deadline,
            pending: None,
            handle: None,
            open_uncertain: false,
            size: None,
            length: 0,
            chunks: 0,
        })
    }
    /// Current acknowledged phase.
    pub const fn phase(&self) -> CallerDownloadPhase {
        self.phase
    }
    /// Copied bytes and optional advertised size; partial content remains hidden.
    pub const fn progress(&self) -> (usize, Option<usize>) {
        (self.length, self.size)
    }
    /// Inspect original association without parallel mutation.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        &self.client
    }
    /// Complete borrowed bytes only after exact EOF and successful Close.
    pub fn complete(&self) -> Option<&[u8]> {
        (self.phase == CallerDownloadPhase::Complete).then(|| &self.buffer[..self.length])
    }
    /// Inspect explicit recovery requirements, including unknown handles.
    pub const fn recovery(&self) -> CallerDownloadRecovery {
        CallerDownloadRecovery {
            phase: self.phase,
            handle: self.handle,
            open_uncertain: self.open_uncertain,
            pending: self.pending,
            completed_length: if matches!(self.phase, CallerDownloadPhase::Complete) {
                Some(self.length)
            } else {
                None
            },
        }
    }
    /// One injected transport/event turn. Route unsolicited reports using accept_reports.
    /// A shorter polling deadline applies to subsequent transport and response admission.
    /// # Errors
    /// Original transport/protocol error; cancel/recover explicitly.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        let context = context.with_deadline(self.deadline);
        self.deadline = context.deadline_ms();
        context.checkpoint().map_err(|stop| {
            CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(stop))
        })?;
        self.client.poll_next(stream, context)
    }
    /// Deliver interleaved reports without advancing or extending the download.
    /// # Errors
    /// Original DATA/router/backpressure failure.
    pub fn accept_reports<E>(
        &self,
        epoch: u64,
        router: &mut super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<super::report::CallerReportRoute, CallerIedClientError<E>> {
        self.client.accept_report_router(epoch, router)
    }
    /// Route interleaved original-client reports with a fixed partial-assembly deadline.
    /// Service IDs, group deadlines and recovery ownership remain unchanged. Failed
    /// admission retains the packet for explicit handling; no polling or I/O is performed.
    /// Epoch/binding provenance remains an application responsibility.
    /// # Errors
    /// Original DATA/session admission, selected queue pressure, clock or deadline failure.
    pub fn accept_reports_with_deadline<E>(
        &self,
        epoch: u64,
        router: &mut super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
        now: u64,
        deadline: u64,
    ) -> Result<super::report::CallerReportRoute, CallerIedClientError<E>> {
        self.client
            .accept_report_router_with_deadline(epoch, router, now, deadline)
    }
    /// Queue exactly one next request within the current group deadline.
    /// Admission rejection preserves phase for retry; FileRead is never replayed after admission.
    /// # Errors
    /// Pending operation, expired deadline, chunk budget or original MMS admission.
    pub fn advance<E>(&mut self, now: u64) -> Result<Option<u32>, CallerDownloadError<E>> {
        use CallerDownloadPhase as P;
        if matches!(self.phase, P::Complete | P::Failed | P::Aborted) {
            return Ok(None);
        }
        if now >= self.deadline {
            self.cancel::<E>()?;
            return Err(CallerDownloadError::Deadline);
        }
        if self.pending.is_some() {
            return Err(CallerDownloadError::State);
        }
        let request = match self.phase {
            P::Open => BorrowedFileRequest::Open {
                name: self.name,
                position: 0,
            },
            P::Read => {
                if self.chunks >= self.limits.max_chunks {
                    self.phase = P::Failed;
                    return Err(CallerDownloadError::Limit);
                }
                BorrowedFileRequest::Read(self.handle.ok_or(CallerDownloadError::State)?)
            }
            P::Close | P::Cleanup => {
                BorrowedFileRequest::Close(self.handle.ok_or(CallerDownloadError::State)?)
            }
            _ => return Err(CallerDownloadError::State),
        };
        let variable_limits = self.client.limits;
        let id = self
            .client
            .mms_mut()
            .queue_next(
                self.deadline,
                BorrowedMmsRequest::File {
                    request,
                    limits: self.limits.wire,
                },
                variable_limits,
            )
            .map_err(|e| CallerDownloadError::Client(CallerIedClientError::Mms(e)))?;
        if self.phase == P::Open {
            self.open_uncertain = true;
        }
        if self.phase == P::Read {
            self.chunks += 1;
        }
        self.pending = Some(id);
        Ok(Some(id))
    }
    /// Consume one fully correlated acknowledgement and copy one completely admitted chunk.
    /// Always decode FileRead using the original transfer's chunk quotas.
    /// # Errors
    /// Negative/malformed response, deadline, size/progress/byte limits. Failure hides all bytes.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<CallerDownloadPhase, CallerDownloadError<E>> {
        let buffer = core::mem::take(&mut self.buffer);
        let result = self.accept_response_to(now, limits, |offset, data| {
            buffer[offset..offset + data.len()].copy_from_slice(data);
            true
        });
        self.buffer = buffer;
        result
    }
    fn accept_response_to<E>(
        &mut self,
        now: u64,
        mut limits: MmsResponseLimits,
        mut deliver: impl FnMut(usize, &[u8]) -> bool,
    ) -> Result<CallerDownloadPhase, CallerDownloadError<E>> {
        use CallerDownloadPhase as P;
        if self.phase == P::Failed {
            return Err(CallerDownloadError::State);
        }
        let id = self.pending.ok_or(CallerDownloadError::State)?;
        if now >= self.deadline {
            self.cancel::<E>()?;
            return Err(CallerDownloadError::Deadline);
        }
        limits.files = self.limits.wire;
        let outcome = (|| {
            let response = self
                .client
                .accept_response(now, limits)
                .map_err(|e| CallerDownloadError::Client(CallerIedClientError::Mms(e)))?;
            if response.invoke_id != id {
                return Err(CallerDownloadError::Response);
            }
            if matches!(response.value, BorrowedMmsResponseValue::Negative(_)) {
                if self.phase == P::Open {
                    self.open_uncertain = false;
                }
                return Err(CallerDownloadError::Negative);
            }
            match (self.phase, response.value) {
                (P::Open, BorrowedMmsResponseValue::File(BorrowedFileResponse::Open(open))) => {
                    self.handle = Some(open.frsm_id);
                    self.open_uncertain = false;
                    let size = usize::try_from(open.attributes.size)
                        .map_err(|_| CallerDownloadError::Limit)?;
                    self.size = Some(size);
                    if size > self.limits.maximum_download_bytes() {
                        return Err(CallerDownloadError::Limit);
                    }
                    self.phase = P::Read;
                }
                (P::Read, BorrowedMmsResponseValue::File(BorrowedFileResponse::Read(read))) => {
                    let total = admit_read(self.length, self.size, self.limits, self.chunks, read)?;
                    if !deliver(self.length, read.data) {
                        return Err(CallerDownloadError::Sink);
                    }
                    self.length = total;
                    if !read.more_follows {
                        self.phase = P::Close;
                    }
                }
                (
                    P::Close | P::Cleanup,
                    BorrowedMmsResponseValue::File(BorrowedFileResponse::Closed),
                ) => {
                    self.handle = None;
                    self.phase = if self.phase == P::Cleanup {
                        P::Aborted
                    } else {
                        P::Complete
                    };
                }
                _ => return Err(CallerDownloadError::Response),
            }
            Ok(self.phase)
        })();
        if self.client.mms().pending_operation(id).is_none() {
            self.pending = None;
        }
        if outcome.is_err() {
            self.phase = P::Failed;
        }
        outcome
    }
    /// Explicit cleanup of a known handle after failure, with a new caller-supplied deadline.
    /// First cancel any retained local request. Unknown Open outcome requires transport closure.
    /// # Errors
    /// Not failed, original request still pending, unknown/missing handle or lost association.
    pub fn begin_cleanup(&mut self, deadline: u64) -> Result<(), CallerDownloadError<Infallible>> {
        if self.phase != CallerDownloadPhase::Failed
            || self.pending.is_some()
            || self.open_uncertain
            || self.handle.is_none()
            || self.client.mms().phase() != MmsPhase::Associated
        {
            return Err(CallerDownloadError::State);
        }
        self.phase = CallerDownloadPhase::Cleanup;
        self.deadline = deadline;
        Ok(())
    }
    /// Cancel locally and hide staged bytes without assuming remote cursor/resource rollback.
    /// # Errors
    /// Original cancellation failure; pending metadata remains available in recovery.
    pub fn cancel<E>(&mut self) -> Result<(), CallerDownloadError<E>> {
        if matches!(
            self.phase,
            CallerDownloadPhase::Complete | CallerDownloadPhase::Aborted
        ) {
            return Ok(());
        }
        self.phase = CallerDownloadPhase::Failed;
        if let Some(id) = self.pending {
            if self.client.mms().pending_operation(id).is_some() {
                self.client
                    .mms_mut()
                    .cancel(id)
                    .map_err(|e| CallerDownloadError::Client(CallerIedClientError::Mms(e)))?;
            }
            self.pending = None;
        }
        Ok(())
    }
    /// Return original client/storage and explicit recovery metadata. Stale/partial bytes are
    /// not a downloaded file unless phase is Complete; they are not erased automatically.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        &'b mut [u8],
        CallerDownloadRecovery,
    ) {
        let recovery = self.recovery();
        (self.client, self.buffer, recovery)
    }
}

// One chunk-admission policy for the bound download, streaming sink and external-owner store.
fn admit_read<E>(
    length: usize,
    size: Option<usize>,
    limits: CallerDownloadLimits,
    reads: usize,
    read: crate::file_service::FileReadResponse<'_>,
) -> Result<usize, CallerDownloadError<E>> {
    use crate::file_service::{DownloadChunkError, download_chunk_total};
    if read.data.len() > limits.wire.max_read_size {
        return Err(CallerDownloadError::Limit);
    }
    let size = size.ok_or(CallerDownloadError::State)?;
    let total = download_chunk_total(
        u64::try_from(size).map_err(|_| CallerDownloadError::Limit)?,
        u64::try_from(length).map_err(|_| CallerDownloadError::Limit)?,
        u64::try_from(read.data.len()).map_err(|_| CallerDownloadError::Limit)?,
        read.more_follows,
        u64::try_from(limits.max_bytes).unwrap_or(u64::MAX),
        u64::try_from(limits.download_capacity_after(reads)).unwrap_or(u64::MAX),
    )
    .map_err(|error| match error {
        DownloadChunkError::Stalled => CallerDownloadError::Stalled,
        DownloadChunkError::SizeMismatch => CallerDownloadError::SizeMismatch,
        DownloadChunkError::SizeLimit | DownloadChunkError::ChunkLimit => {
            CallerDownloadError::Limit
        }
    })?;
    usize::try_from(total).map_err(|_| CallerDownloadError::Limit)
}
