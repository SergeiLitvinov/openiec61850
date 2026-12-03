//! Sequential bounded sink delivery without retaining the complete file.
use super::{
    BorrowedFileName, ByteStream, CallerDownload, CallerDownloadError, CallerDownloadLimits,
    CallerDownloadPhase, CallerDownloadRecovery, CallerIedClient, CallerIedClientError,
    CallerMmsPollError, CallerMmsPollTurn, Infallible, MmsPhase, MmsResponseLimits,
    OperationContext, fmt,
};

/// Result of one bounded application destination operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerDownloadSinkStatus {
    /// Operation completed.
    Ready,
    /// Application must poll the same operation; begin is never replayed.
    Pending,
}
/// Application-owned transactional destination. Each admitted chunk is offered exactly
/// once with its absolute offset. begin_chunk must consume/copy all bytes before returning;
/// it cannot retain borrowed protocol memory. Pending progress continues through poll_chunk.
/// Keep staging unpublished until publication succeeds after remote Close acknowledgement.
/// Calls must be bounded and nonblocking. Failure may leave partial destination effects;
/// caller recovery owns rollback/abort. No destructor or cancellation calls this trait.
pub trait CallerDownloadSink {
    /// Original application/storage error, preserved independently of transport errors.
    type Error;
    /// Start one exact admitted chunk, including the empty-file EOF chunk.
    /// # Errors
    /// Original destination refusal/failure; partial destination effects require recovery.
    fn begin_chunk(
        &mut self,
        offset: usize,
        data: &[u8],
    ) -> Result<CallerDownloadSinkStatus, Self::Error>;
    /// Continue the outstanding destination chunk without replaying its bytes.
    /// # Errors
    /// Original destination failure; the chunk is never automatically offered again.
    fn poll_chunk(&mut self) -> Result<CallerDownloadSinkStatus, Self::Error>;
    /// Start publication once, only after exact-size EOF and acknowledged remote Close.
    /// # Errors
    /// Original publication failure; the destination outcome may be uncertain.
    fn begin_publish(&mut self, length: usize) -> Result<CallerDownloadSinkStatus, Self::Error>;
    /// Continue outstanding publication, without restarting it.
    /// # Errors
    /// Original publication failure; the operation is never automatically restarted.
    fn poll_publish(&mut self) -> Result<CallerDownloadSinkStatus, Self::Error>;
}
impl<T: CallerDownloadSink + ?Sized> CallerDownloadSink for &mut T {
    type Error = T::Error;
    fn begin_chunk(
        &mut self,
        offset: usize,
        data: &[u8],
    ) -> Result<CallerDownloadSinkStatus, Self::Error> {
        (**self).begin_chunk(offset, data)
    }
    fn poll_chunk(&mut self) -> Result<CallerDownloadSinkStatus, Self::Error> {
        (**self).poll_chunk()
    }
    fn begin_publish(&mut self, length: usize) -> Result<CallerDownloadSinkStatus, Self::Error> {
        (**self).begin_publish(length)
    }
    fn poll_publish(&mut self) -> Result<CallerDownloadSinkStatus, Self::Error> {
        (**self).poll_publish()
    }
}
/// Streaming state; destination pressure blocks further protocol polling/admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerStreamingDownloadPhase {
    /// Original FileOpen/Read/Close or explicit cleanup workflow.
    Transfer(CallerDownloadPhase),
    /// Sink owns a chunk; only explicit poll_sink can advance it.
    Draining,
    /// Peer closed successfully; sink publication remains outstanding.
    Publishing,
    /// Remote Close and destination publication both completed.
    Complete,
    /// Failure/cancellation with explicit destination/remote recovery.
    Failed,
}
/// Transfer and destination failures retain their original error types.
#[derive(Eq, PartialEq)]
pub enum CallerStreamingDownloadError<E, S> {
    /// Original filename, protocol, deadline or resource failure.
    Transfer(CallerDownloadError<E>),
    /// Original application destination failure; no retry/rollback is inferred.
    Sink(S),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug, S: core::fmt::Debug> core::fmt::Debug
    for CallerStreamingDownloadError<E, S>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transfer(value_0) => f.debug_tuple("Transfer").field(value_0).finish(),
            Self::Sink(_) => f.debug_tuple("Sink").field(&"[REDACTED]").finish(),
        }
    }
}

impl<E: fmt::Display, S: fmt::Display> fmt::Display for CallerStreamingDownloadError<E, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transfer(e) => e.fmt(f),
            Self::Sink(_) => f.write_str("MMS download destination failed"),
        }
    }
}
impl<E: core::error::Error + 'static, S: core::error::Error + 'static> core::error::Error
    for CallerStreamingDownloadError<E, S>
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Transfer(e) => Some(e),
            Self::Sink(e) => Some(e),
        }
    }
}
/// Explicit destination effects and original remote-resource recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerStreamingDownloadRecovery {
    /// Current streaming phase.
    pub phase: CallerStreamingDownloadPhase,
    /// Remote handle, original pending ID and unknown Open outcome.
    pub transfer: CallerDownloadRecovery,
    /// At least one chunk was offered; destination may contain partial/staged bytes.
    pub sink_started: bool,
    /// Publication was begun without a successful completion; outcome may be uncertain.
    pub publication_uncertain: bool,
}
/// Failed construction returns the unchanged original association and destination owner.
pub struct CallerStreamingDownloadAttachError<'p, 'm, 'o, 'r, S> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    sink: S,
    reason: CallerDownloadError<Infallible>,
}
impl<S> fmt::Debug for CallerStreamingDownloadAttachError<'_, '_, '_, '_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerStreamingDownloadAttachError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl<'p, 'm, 'o, 'r, S> CallerStreamingDownloadAttachError<'p, 'm, 'o, 'r, S> {
    /// Inspect construction refusal without dropping owners.
    pub const fn reason(&self) -> &CallerDownloadError<Infallible> {
        &self.reason
    }
    /// Recover the original unchanged owners.
    pub fn into_parts(self) -> (CallerIedClient<'p, 'm, 'o, 'r>, S) {
        (self.client, self.sink)
    }
}
/// Exclusive original download driver plus a typed destination. No complete-file buffer,
/// allocation, filesystem, sleeps, implicit retry, rollback, reconnect or Drop I/O.
pub struct CallerStreamingDownload<'n, 'p, 'm, 'o, 'r, S: CallerDownloadSink> {
    transfer: CallerDownload<'n, 'p, 'm, 'o, 'r, 'static>,
    sink: S,
    phase: CallerStreamingDownloadPhase,
    sink_started: bool,
    publication_uncertain: bool,
}
impl<'n, 'p, 'm, 'o, 'r, S: CallerDownloadSink> CallerStreamingDownload<'n, 'p, 'm, 'o, 'r, S> {
    /// Bind associated idle original client, exact filename, byte/chunk limits and destination.
    /// No destination callbacks or bytes are changed by construction.
    /// # Errors
    /// Filename/limits, busy association, ended framing or queued lower output.
    #[allow(
        clippy::result_large_err,
        reason = "Return original association and arbitrary destination without allocation"
    )]
    pub fn new(
        mut client: CallerIedClient<'p, 'm, 'o, 'r>,
        name: BorrowedFileName<'n>,
        sink: S,
        limits: CallerDownloadLimits,
        deadline: u64,
    ) -> Result<Self, CallerStreamingDownloadAttachError<'p, 'm, 'o, 'r, S>> {
        let reason = if let Err(e) = name.validate(limits.wire) {
            Some(CallerDownloadError::Name(e))
        } else if limits.max_chunks == 0 || limits.wire.max_read_size == 0 {
            Some(CallerDownloadError::Limit)
        } else if client.mms().phase() != MmsPhase::Associated || client.mms().pending_count() != 0
        {
            Some(CallerDownloadError::State)
        } else {
            let framing = client
                .mms_mut()
                .acse_mut()
                .presentation_mut()
                .session_mut()
                .cotp_mut()
                .framing_mut();
            if framing.is_ended() || framing.pending_transmit_len() != 0 {
                Some(CallerDownloadError::State)
            } else {
                None
            }
        };
        if let Some(reason) = reason {
            return Err(CallerStreamingDownloadAttachError {
                client,
                sink,
                reason,
            });
        }
        Ok(Self {
            transfer: CallerDownload {
                client,
                name,
                buffer: &mut [],
                limits,
                phase: CallerDownloadPhase::Open,
                deadline,
                pending: None,
                handle: None,
                open_uncertain: false,
                size: None,
                length: 0,
                chunks: 0,
            },
            sink,
            phase: CallerStreamingDownloadPhase::Transfer(CallerDownloadPhase::Open),
            sink_started: false,
            publication_uncertain: false,
        })
    }
    /// Current transfer/destination phase.
    pub const fn phase(&self) -> CallerStreamingDownloadPhase {
        self.phase
    }
    /// Bytes accepted for destination staging and advertised total. Not published progress.
    pub const fn progress(&self) -> (usize, Option<usize>) {
        self.transfer.progress()
    }
    /// Immutable original client inspection; parallel mutation is unavailable.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        self.transfer.client()
    }
    /// Inspect destination state without granting mutable/replay access.
    pub const fn sink(&self) -> &S {
        &self.sink
    }
    /// Final published length, only after both remote Close and destination completion.
    pub fn complete(&self) -> Option<usize> {
        (self.phase == CallerStreamingDownloadPhase::Complete).then_some(self.transfer.length)
    }
    /// Original handle/ID and independent destination uncertainty.
    pub fn recovery(&self) -> CallerStreamingDownloadRecovery {
        let mut transfer = self.transfer.recovery();
        transfer.completed_length = self.complete();
        CallerStreamingDownloadRecovery {
            phase: self.phase,
            transfer,
            sink_started: self.sink_started,
            publication_uncertain: self.publication_uncertain,
        }
    }
    fn fail(&mut self) {
        self.phase = CallerStreamingDownloadPhase::Failed;
        self.transfer.phase = CallerDownloadPhase::Failed;
    }
    /// One transport turn. A shorter deadline also applies to later turns and sink work.
    /// # Errors
    /// Pending sink/failure state (no I/O), original stream/protocol/deadline failure.
    pub fn poll_next<B: ByteStream>(
        &mut self,
        stream: &mut B,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<B::Error>> {
        if !matches!(
            self.phase,
            CallerStreamingDownloadPhase::Transfer(_) | CallerStreamingDownloadPhase::Complete
        ) {
            return Err(CallerMmsPollError::Protocol(
                crate::runner::TypedMmsClientError::Runner(
                    crate::runner::BorrowedMmsRunnerError::UnexpectedState,
                ),
            ));
        }
        let terminal = matches!(
            self.phase,
            CallerStreamingDownloadPhase::Complete
                | CallerStreamingDownloadPhase::Transfer(CallerDownloadPhase::Aborted)
        );
        let context = context.with_deadline(self.transfer.deadline);
        self.transfer.deadline = context.deadline_ms();
        let result = context
            .checkpoint()
            .map_err(|stop| {
                CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(stop))
            })
            .and_then(|()| self.transfer.client.poll_next(stream, context));
        match result {
            Ok(turn) => {
                if !terminal
                    && (turn.io.receive == Some(openiec61850_osi::TpktReceiveStatus::EndOfStream)
                        || matches!(
                            turn.event,
                            Some(
                                crate::runner::BorrowedMmsEvent::Aborted(_)
                                    | crate::runner::BorrowedMmsEvent::AssociationRejected(_)
                                    | crate::runner::BorrowedMmsEvent::Released(_)
                                    | crate::runner::BorrowedMmsEvent::ReleaseRequested(_)
                                    | crate::runner::BorrowedMmsEvent::ConcludeRequested
                                    | crate::runner::BorrowedMmsEvent::Concluded
                            )
                        ))
                {
                    self.phase = CallerStreamingDownloadPhase::Failed;
                    self.transfer.phase = CallerDownloadPhase::Failed;
                    if matches!(
                        turn.event,
                        Some(
                            crate::runner::BorrowedMmsEvent::Aborted(_)
                                | crate::runner::BorrowedMmsEvent::AssociationRejected(_)
                                | crate::runner::BorrowedMmsEvent::Released(_)
                        )
                    ) {
                        self.transfer.pending = None;
                    }
                }
                Ok(turn)
            }
            Err(e) => {
                if !terminal {
                    self.phase = CallerStreamingDownloadPhase::Failed;
                    self.transfer.phase = CallerDownloadPhase::Failed;
                }
                Err(e)
            }
        }
    }
    /// Route interleaved reports without advancing the download.
    /// # Errors
    /// Original report routing/backpressure failure.
    pub fn accept_reports<E>(
        &self,
        epoch: u64,
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
        self.transfer.accept_reports(epoch, router)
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
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
        now: u64,
        deadline: u64,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
        self.transfer
            .accept_reports_with_deadline(epoch, router, now, deadline)
    }
    /// Admit one next original request; blocked sinks never admit another Read.
    /// # Errors
    /// Sink/state, deadline, quotas or original admission failure.
    pub fn advance<E>(
        &mut self,
        now: u64,
    ) -> Result<Option<u32>, CallerStreamingDownloadError<E, S::Error>> {
        if self.phase == CallerStreamingDownloadPhase::Complete {
            return Ok(None);
        }
        if !matches!(self.phase, CallerStreamingDownloadPhase::Transfer(_)) {
            return Err(CallerStreamingDownloadError::Transfer(
                CallerDownloadError::State,
            ));
        }
        let result = self.transfer.advance(now);
        self.phase = if self.transfer.phase == CallerDownloadPhase::Failed {
            CallerStreamingDownloadPhase::Failed
        } else {
            CallerStreamingDownloadPhase::Transfer(self.transfer.phase)
        };
        result.map_err(CallerStreamingDownloadError::Transfer)
    }
    /// Accept one original reply and start at most one destination operation.
    /// # Errors
    /// Original protocol/limits or destination error; publication is never inferred.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<CallerStreamingDownloadPhase, CallerStreamingDownloadError<E, S::Error>> {
        if !matches!(self.phase, CallerStreamingDownloadPhase::Transfer(_)) {
            return Err(CallerStreamingDownloadError::Transfer(
                CallerDownloadError::State,
            ));
        }
        let mut sink_error = None;
        let mut draining = false;
        let outcome = self
            .transfer
            .accept_response_to(now, limits, |offset, data| {
                self.sink_started = true;
                match self.sink.begin_chunk(offset, data) {
                    Ok(status) => {
                        draining = status == CallerDownloadSinkStatus::Pending;
                        true
                    }
                    Err(e) => {
                        sink_error = Some(e);
                        false
                    }
                }
            });
        if let Some(e) = sink_error {
            self.fail();
            return Err(CallerStreamingDownloadError::Sink(e));
        }
        let phase = match outcome {
            Ok(p) => p,
            Err(e) => {
                self.fail();
                return Err(CallerStreamingDownloadError::Transfer(e));
            }
        };
        self.phase = if draining {
            CallerStreamingDownloadPhase::Draining
        } else {
            CallerStreamingDownloadPhase::Transfer(phase)
        };
        if phase == CallerDownloadPhase::Complete {
            self.publication_uncertain = true;
            match self.sink.begin_publish(self.transfer.length) {
                Ok(CallerDownloadSinkStatus::Ready) => {
                    self.publication_uncertain = false;
                    self.phase = CallerStreamingDownloadPhase::Complete;
                }
                Ok(CallerDownloadSinkStatus::Pending) => {
                    self.phase = CallerStreamingDownloadPhase::Publishing;
                }
                Err(e) => {
                    self.fail();
                    return Err(CallerStreamingDownloadError::Sink(e));
                }
            }
        }
        Ok(self.phase)
    }
    /// Advance the pending destination operation once, without network I/O or replay.
    /// # Errors
    /// State, original group deadline or original destination error. No hidden abort.
    pub fn poll_sink<E>(
        &mut self,
        now: u64,
    ) -> Result<CallerStreamingDownloadPhase, CallerStreamingDownloadError<E, S::Error>> {
        if !matches!(
            self.phase,
            CallerStreamingDownloadPhase::Draining | CallerStreamingDownloadPhase::Publishing
        ) {
            return Err(CallerStreamingDownloadError::Transfer(
                CallerDownloadError::State,
            ));
        }
        if now >= self.transfer.deadline {
            self.fail();
            return Err(CallerStreamingDownloadError::Transfer(
                CallerDownloadError::Deadline,
            ));
        }
        let publishing = self.phase == CallerStreamingDownloadPhase::Publishing;
        let result = if publishing {
            self.sink.poll_publish()
        } else {
            self.sink.poll_chunk()
        };
        match result {
            Ok(CallerDownloadSinkStatus::Pending) => {}
            Ok(CallerDownloadSinkStatus::Ready) => {
                self.phase = if publishing {
                    self.publication_uncertain = false;
                    CallerStreamingDownloadPhase::Complete
                } else {
                    CallerStreamingDownloadPhase::Transfer(self.transfer.phase)
                };
            }
            Err(e) => {
                self.fail();
                return Err(CallerStreamingDownloadError::Sink(e));
            }
        }
        Ok(self.phase)
    }
    /// Cancel/fence locally; destination and remote effects remain application recovery work.
    /// # Errors
    /// Original local cancellation failure.
    pub fn cancel<E>(&mut self) -> Result<(), CallerStreamingDownloadError<E, S::Error>> {
        if matches!(
            self.phase,
            CallerStreamingDownloadPhase::Complete
                | CallerStreamingDownloadPhase::Transfer(CallerDownloadPhase::Aborted)
        ) {
            return Ok(());
        }
        self.fail();
        self.transfer
            .cancel()
            .map_err(CallerStreamingDownloadError::Transfer)
    }
    /// Explicit remote Close after failure. Never publishes the partial destination.
    /// # Errors
    /// Pending request, uncertain/unknown handle or unavailable original association.
    pub fn begin_cleanup(&mut self, deadline: u64) -> Result<(), CallerDownloadError<Infallible>> {
        let framing = self
            .transfer
            .client
            .mms_mut()
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut();
        if framing.is_ended() || framing.pending_transmit_len() != 0 {
            return Err(CallerDownloadError::State);
        }
        self.transfer.begin_cleanup(deadline)?;
        self.phase = CallerStreamingDownloadPhase::Transfer(CallerDownloadPhase::Cleanup);
        Ok(())
    }
    /// Recover original client, destination and all uncertainty, without callbacks/I/O.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        S,
        CallerStreamingDownloadRecovery,
    ) {
        let recovery = self.recovery();
        (self.transfer.client, self.sink, recovery)
    }
}
