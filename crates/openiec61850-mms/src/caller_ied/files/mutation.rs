//! Single-admission file mutations with caller-owned names and recovery.
use super::{
    BorrowedFileName, BorrowedFileRequest, BorrowedFileResponse, BorrowedMmsRequest,
    BorrowedMmsResponseValue, ByteStream, CallerIedClient, CallerIedClientError,
    CallerMmsPollError, CallerMmsPollTurn, FileError, FileLimits, Infallible, MmsPhase,
    MmsResponseLimits, OperationContext, fmt,
};

/// The application owns both component lists for the continuation's lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerFileMutationRequest<'n> {
    /// Remove one remote file.
    Delete(BorrowedFileName<'n>),
    /// Rename one remote file; neither name is a local filesystem path.
    Rename {
        /// Original remote name.
        current: BorrowedFileName<'n>,
        /// New remote name.
        new: BorrowedFileName<'n>,
    },
}

/// One original request; terminal states never admit a replay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerFileMutationPhase {
    /// Preflight completed; no request admitted.
    Ready,
    /// Original request admitted locally; remote outcome unknown.
    Pending,
    /// Correlated service-specific success received before the deadline.
    Confirmed,
    /// Correlated peer error/reject received; no rollback is inferred.
    Rejected,
    /// Deadline, protocol or transport failure; explicit cleanup required.
    Failed,
    /// Original local request retired explicitly; no remote rollback is inferred.
    Cancelled,
}
/// Detached scalar metadata, readable after the continuation is destroyed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerFileMutationRecovery {
    /// Last lifecycle state.
    pub phase: CallerFileMutationPhase,
    /// Original invoke identity, retained after completion/cancellation.
    pub invoke_id: Option<u32>,
    /// Original absolute operation deadline.
    pub deadline_ms: u64,
    /// Original local request still registered, if any.
    pub pending: Option<u32>,
    /// Admission occurred without confirmed success; failure proves no rollback.
    pub remote_uncertain: bool,
}
/// Admission or acknowledgement error preserving original MMS failures.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerFileMutationError<E> {
    /// Original client/codec/admission failure.
    Client(CallerIedClientError<E>),
    /// Invalid filename profile.
    Name(FileError),
    /// Busy/nonassociated attachment or wrong lifecycle.
    State,
    /// Original absolute deadline reached.
    Deadline,
    /// Correlated peer error/reject.
    Negative,
    /// Wrong correlation or acknowledgement shape.
    Response,
}
impl<E: fmt::Display> fmt::Display for CallerFileMutationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(e) => e.fmt(f),
            Self::Name(e) => e.fmt(f),
            Self::State => f.write_str("caller file mutation state"),
            Self::Deadline => f.write_str("caller file mutation deadline"),
            Self::Negative => f.write_str("caller file mutation negative response"),
            Self::Response => f.write_str("caller file mutation response"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CallerFileMutationError<E> {}

/// Failed construction returns the original unchanged association.
pub struct CallerFileMutationAttachError<'p, 'm, 'o, 'r> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    reason: CallerFileMutationError<Infallible>,
}
impl fmt::Debug for CallerFileMutationAttachError<'_, '_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerFileMutationAttachError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl<'p, 'm, 'o, 'r> CallerFileMutationAttachError<'p, 'm, 'o, 'r> {
    /// Inspect construction failure.
    pub const fn reason(&self) -> &CallerFileMutationError<Infallible> {
        &self.reason
    }
    /// Recover the original unchanged owner.
    pub fn into_client(self) -> CallerIedClient<'p, 'm, 'o, 'r> {
        self.client
    }
}

/// Exclusive caller-memory Delete/Rename, using the existing MMS codecs/runner.
/// No allocation, filesystem, reconnect, automatic replay or Drop I/O. The caller
/// routes interleaved reports and explicitly retires pending state before reuse.
pub struct CallerFileMutation<'n, 'p, 'm, 'o, 'r> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    request: CallerFileMutationRequest<'n>,
    wire: FileLimits,
    effective_deadline: u64,
    recovery: CallerFileMutationRecovery,
}
impl<'n, 'p, 'm, 'o, 'r> CallerFileMutation<'n, 'p, 'm, 'o, 'r> {
    /// Preflight names and original idle associated client; performs no I/O.
    /// # Errors
    /// Invalid filename profile or busy/nonassociated client; returns its original owner.
    #[allow(
        clippy::result_large_err,
        reason = "Return original caller storage without allocation"
    )]
    pub fn new(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        request: CallerFileMutationRequest<'n>,
        wire: FileLimits,
        deadline_ms: u64,
    ) -> Result<Self, CallerFileMutationAttachError<'p, 'm, 'o, 'r>> {
        let names = match request {
            CallerFileMutationRequest::Delete(name) => name.validate(wire),
            CallerFileMutationRequest::Rename { current, new } => {
                current.validate(wire).and_then(|()| new.validate(wire))
            }
        };
        let reason = if let Err(e) = names {
            Some(CallerFileMutationError::Name(e))
        } else if client.mms().phase() != MmsPhase::Associated || client.mms().pending_count() != 0
        {
            Some(CallerFileMutationError::State)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(CallerFileMutationAttachError { client, reason });
        }
        Ok(Self {
            client,
            request,
            wire,
            effective_deadline: deadline_ms,
            recovery: CallerFileMutationRecovery {
                phase: CallerFileMutationPhase::Ready,
                invoke_id: None,
                deadline_ms,
                pending: None,
                remote_uncertain: false,
            },
        })
    }
    /// Original names remain borrowed; copy them separately before releasing their storage.
    pub const fn request(&self) -> CallerFileMutationRequest<'n> {
        self.request
    }
    /// Inspect original association without parallel mutation.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        &self.client
    }
    /// Pure detached scalar snapshot; neither I/O nor state reset.
    pub const fn recovery(&self) -> CallerFileMutationRecovery {
        self.recovery
    }
    /// Admit the original mutation exactly once. Queue refusal preserves Ready/identity.
    /// # Errors
    /// Terminal/pending phase, expired deadline or original MMS admission failure.
    pub fn begin<E>(&mut self, now: u64) -> Result<u32, CallerFileMutationError<E>> {
        if self.recovery.phase != CallerFileMutationPhase::Ready {
            return Err(CallerFileMutationError::State);
        }
        if now >= self.effective_deadline {
            self.recovery.phase = CallerFileMutationPhase::Failed;
            return Err(CallerFileMutationError::Deadline);
        }
        let request = match self.request {
            CallerFileMutationRequest::Delete(name) => BorrowedFileRequest::Delete(name),
            CallerFileMutationRequest::Rename { current, new } => {
                BorrowedFileRequest::Rename { current, new }
            }
        };
        let limits = self.client.limits;
        let id = self
            .client
            .mms_mut()
            .queue_next(
                self.effective_deadline,
                BorrowedMmsRequest::File {
                    request,
                    limits: self.wire,
                },
                limits,
            )
            .map_err(|e| CallerFileMutationError::Client(CallerIedClientError::Mms(e)))?;
        self.recovery.invoke_id = Some(id);
        self.recovery.pending = Some(id);
        self.recovery.remote_uncertain = true;
        self.recovery.phase = CallerFileMutationPhase::Pending;
        Ok(id)
    }
    /// One injected transport turn. Original errors propagate unchanged.
    /// # Errors
    /// Transport/protocol failure; recovery retains admitted identity and pending state.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        let context = context.with_deadline(self.effective_deadline);
        self.effective_deadline = context.deadline_ms();
        context.checkpoint().map_err(|stop| {
            CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(stop))
        })?;
        let result = self.client.poll_next(stream, context);
        if result.is_err()
            && matches!(
                self.recovery.phase,
                CallerFileMutationPhase::Ready | CallerFileMutationPhase::Pending
            )
        {
            self.recovery.phase = CallerFileMutationPhase::Failed;
        }
        result
    }
    /// Route unsolicited reports without changing mutation identity/deadline.
    /// # Errors
    /// Original router/backpressure failure.
    pub fn accept_reports<E>(
        &self,
        epoch: u64,
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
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
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
        now: u64,
        deadline: u64,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
        self.client
            .accept_report_router_with_deadline(epoch, router, now, deadline)
    }
    /// Accept only the original service-specific acknowledgement before its deadline.
    /// # Errors
    /// Deadline, negative response or original decoding/correlation failure. No implicit replay.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        mut limits: MmsResponseLimits,
    ) -> Result<CallerFileMutationPhase, CallerFileMutationError<E>> {
        if self.recovery.phase != CallerFileMutationPhase::Pending {
            return Err(CallerFileMutationError::State);
        }
        if now >= self.effective_deadline {
            self.cancel::<E>()?;
            self.recovery.phase = CallerFileMutationPhase::Failed;
            return Err(CallerFileMutationError::Deadline);
        }
        let id = self
            .recovery
            .pending
            .ok_or(CallerFileMutationError::State)?;
        limits.files = self.wire;
        let outcome = (|| {
            let response = self
                .client
                .accept_response(now, limits)
                .map_err(|e| CallerFileMutationError::Client(CallerIedClientError::Mms(e)))?;
            if response.invoke_id != id {
                return Err(CallerFileMutationError::Response);
            }
            match (self.request, response.value) {
                (_, BorrowedMmsResponseValue::Negative(_)) => {
                    Err(CallerFileMutationError::Negative)
                }
                (
                    CallerFileMutationRequest::Delete(_),
                    BorrowedMmsResponseValue::File(BorrowedFileResponse::Deleted),
                )
                | (
                    CallerFileMutationRequest::Rename { .. },
                    BorrowedMmsResponseValue::File(BorrowedFileResponse::Renamed),
                ) => Ok(()),
                _ => Err(CallerFileMutationError::Response),
            }
        })();
        if self.client.mms().pending_operation(id).is_none() {
            self.recovery.pending = None;
        }
        self.recovery.phase = match &outcome {
            Ok(()) => {
                self.recovery.remote_uncertain = false;
                CallerFileMutationPhase::Confirmed
            }
            Err(CallerFileMutationError::Negative) => CallerFileMutationPhase::Rejected,
            Err(_) => CallerFileMutationPhase::Failed,
        };
        outcome.map(|()| self.recovery.phase)
    }
    /// Retire only the original local request. Does not send a protocol Cancel or undo storage.
    /// # Errors
    /// Original cancellation failure; pending metadata remains intact.
    pub fn cancel<E>(&mut self) -> Result<(), CallerFileMutationError<E>> {
        if matches!(
            self.recovery.phase,
            CallerFileMutationPhase::Confirmed
                | CallerFileMutationPhase::Rejected
                | CallerFileMutationPhase::Cancelled
        ) {
            return Ok(());
        }
        self.recovery.phase = CallerFileMutationPhase::Failed;
        if let Some(id) = self.recovery.pending {
            if self.client.mms().pending_operation(id).is_some() {
                self.client
                    .mms_mut()
                    .cancel(id)
                    .map_err(|e| CallerFileMutationError::Client(CallerIedClientError::Mms(e)))?;
            }
            self.recovery.pending = None;
        }
        self.recovery.phase = CallerFileMutationPhase::Cancelled;
        Ok(())
    }
    /// Return original owner and detached recovery; no automatic cancellation or I/O.
    pub fn into_client(self) -> (CallerIedClient<'p, 'm, 'o, 'r>, CallerFileMutationRecovery) {
        (self.client, self.recovery)
    }
}
