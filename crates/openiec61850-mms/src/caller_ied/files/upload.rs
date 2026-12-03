//! Explicit immutable caller-source ObtainFile and authorized reverse file service.
use super::{
    BorrowedFileName, BorrowedFileRequest, BorrowedFileResponse, BorrowedMmsRequest,
    BorrowedMmsResponseValue, ByteStream, CallerIedClient, CallerIedClientError,
    CallerMmsPollError, CallerMmsPollTurn, FileError, FileLimits, Infallible, MmsPhase,
    MmsResponseLimits, OperationContext, fmt,
};
use crate::runner::BorrowedMmsEvent;
mod source;
pub use source::*;

/// Explicit upload resource profile; caller supplies immutable source bytes for the lifetime.
#[derive(Clone, Copy, Debug)]
pub struct CallerUploadLimits {
    /// Maximum borrowed source bytes; actual length must also fit MMS unsigned32.
    pub max_bytes: usize,
    /// Maximum admitted reverse Read responses, including one empty-file EOF response.
    pub max_chunks: usize,
    /// Maximum source bytes in one reverse Read response; no hidden fixed chunk size.
    pub max_chunk_bytes: usize,
    /// Wire name/chunk profile.
    pub wire: FileLimits,
}
/// One exclusive reverse upload lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerUploadPhase {
    /// ObtainFile may be queued; exact reverse source Open required next.
    AwaitOpen,
    /// Authorized handle serves sequential reverse Reads.
    Reading,
    /// Last Read response admitted; reverse Close still required.
    Eof,
    /// Reverse Close response admitted; final ObtainFile acknowledgement required.
    Closed,
    /// Original ObtainFile succeeded after the complete source lifecycle.
    Complete,
    /// Failure/cancellation; destination state may be uncertain, never replay implicitly.
    Failed,
}
/// Upload admission or lifecycle failure.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerUploadError<E> {
    /// Original association, encoding, queue or response error.
    Client(CallerIedClientError<E>),
    /// Source/destination filename profile.
    Name(FileError),
    /// Wrong phase, unavailable packet, busy attachment or invalid read budget.
    State,
    /// Original fixed upload deadline expired.
    Deadline,
    /// Byte/chunk profile exhausted.
    Limit,
    /// Exact source, zero position, handle or reverse request order violated.
    Unauthorized,
    /// Negative ObtainFile outcome.
    Negative,
    /// Wrong/early final response.
    Response,
}
impl<E: fmt::Display> fmt::Display for CallerUploadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(e) => e.fmt(f),
            Self::Name(e) => e.fmt(f),
            Self::State => f.write_str("caller upload state"),
            Self::Deadline => f.write_str("caller upload deadline"),
            Self::Limit => f.write_str("caller upload limit"),
            Self::Unauthorized => f.write_str("caller upload unauthorized reverse request"),
            Self::Negative => f.write_str("caller upload negative response"),
            Self::Response => f.write_str("caller upload final response"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CallerUploadError<E> {}
/// Rejected attachment preserves original association; source bytes remain borrowed/unmodified.
pub struct CallerUploadAttachError<'p, 'm, 'o, 'r> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    reason: CallerUploadError<Infallible>,
}
impl fmt::Debug for CallerUploadAttachError<'_, '_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerUploadAttachError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl<'p, 'm, 'o, 'r> CallerUploadAttachError<'p, 'm, 'o, 'r> {
    /// Inspect preflight error.
    pub const fn reason(&self) -> &CallerUploadError<Infallible> {
        &self.reason
    }
    /// Recover unchanged association.
    pub fn into_client(self) -> CallerIedClient<'p, 'm, 'o, 'r> {
        self.client
    }
}
/// Explicit local progress and original-operation uncertainty.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent observed admission facts survive terminal lifecycle states"
)]
pub struct CallerUploadRecovery {
    /// Last acknowledged lifecycle state.
    pub phase: CallerUploadPhase,
    /// Original outgoing request still registered, if any.
    pub pending: Option<u32>,
    /// ObtainFile was admitted: a failed transfer requires remote outcome reconciliation.
    pub destination_possible: bool,
    /// Bytes whose reverse Read responses were admitted locally; this is not destination commit.
    pub supplied_bytes: usize,
    /// Original ObtainFile identity, retained after local retirement.
    pub invoke_id: Option<u32>,
    /// Unchanged absolute upload deadline.
    pub deadline_ms: u64,
    /// Immutable caller-source length.
    pub total_bytes: usize,
    /// Reverse source Open acknowledgement was admitted locally.
    pub source_opened: bool,
    /// Reverse source Close acknowledgement was admitted locally, not proof of delivery.
    pub source_close_queued: bool,
    /// Admission occurred without a confirmed final success; no rollback is inferred.
    pub destination_uncertain: bool,
}
/// Exclusive ObtainFile plan borrowing immutable application bytes. No filesystem/allocation,
/// retry/reconnect or Drop I/O. Polling owns packet consumption: service each retained DATA
/// before polling again. An accepted reverse response consumes that packet exactly once.
/// Remote requests have independent incoming IDs, even when numerically equal to ObtainFile.
/// Any runtime failure stops the lifecycle; explicitly cancel/recover and close the external
/// transport before abandoning unresolved destination state. No rollback is inferred.
#[allow(
    clippy::struct_excessive_bools,
    reason = "Retain independent source admission history and current packet ownership"
)]
pub struct CallerUpload<'n, 'p, 'm, 'o, 'r, 'b> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    source_state: CallerUploadSource<'n, 'b>,
    destination: BorrowedFileName<'n>,
    deadline: u64,
    effective_deadline: u64,
    pending: Option<u32>,
    packet_ready: bool,
    invoke_id: Option<u32>,
}
impl<'n, 'p, 'm, 'o, 'r, 'b> CallerUpload<'n, 'p, 'm, 'o, 'r, 'b> {
    /// Adopt original idle association and explicit immutable source/name/handle policy.
    /// handle is chosen by the application; incoming names must match component boundaries exactly.
    /// # Errors
    /// Invalid names/byte/chunk profile or busy/nonassociated client; original owner returned.
    #[allow(
        clippy::result_large_err,
        reason = "Return original association without allocation"
    )]
    pub fn new(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        source: BorrowedFileName<'n>,
        destination: BorrowedFileName<'n>,
        bytes: &'b [u8],
        handle: i32,
        limits: CallerUploadLimits,
        deadline: u64,
    ) -> Result<Self, CallerUploadAttachError<'p, 'm, 'o, 'r>> {
        let reason = if let Err(e) = source
            .validate(limits.wire)
            .and_then(|()| destination.validate(limits.wire))
        {
            Some(CallerUploadError::Name(e))
        } else if !source::valid(bytes, limits) {
            Some(CallerUploadError::Limit)
        } else if client.mms().phase() != MmsPhase::Associated || client.mms().pending_count() != 0
        {
            Some(CallerUploadError::State)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(CallerUploadAttachError { client, reason });
        }
        let source_state = match CallerUploadSource::new(source, bytes, handle, limits) {
            Ok(source) => source,
            Err(reason) => return Err(CallerUploadAttachError { client, reason }),
        };
        Ok(Self {
            client,
            source_state,
            destination,
            deadline,
            effective_deadline: deadline,
            pending: None,
            packet_ready: false,
            invoke_id: None,
        })
    }
    /// Current source/final acknowledgement state.
    pub const fn phase(&self) -> CallerUploadPhase {
        self.source_state.phase
    }
    /// Locally admitted source bytes and immutable total, not proof of remote commit.
    pub const fn progress(&self) -> (usize, usize) {
        (self.source_state.offset, self.source_state.bytes.len())
    }
    /// Inspect original client without parallel mutation.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        &self.client
    }
    /// Inspect recovery state before detaching original client.
    pub const fn recovery(&self) -> CallerUploadRecovery {
        CallerUploadRecovery {
            phase: self.source_state.phase,
            pending: self.pending,
            destination_possible: self.source_state.admitted,
            supplied_bytes: self.source_state.offset,
            invoke_id: self.invoke_id,
            deadline_ms: self.deadline,
            total_bytes: self.source_state.bytes.len(),
            source_opened: self.source_state.source_opened,
            source_close_queued: self.source_state.source_close_queued,
            destination_uncertain: self.source_state.admitted
                && !matches!(self.source_state.phase, CallerUploadPhase::Complete),
        }
    }
    /// Original immutable source and destination component lists. No I/O or allocation.
    pub const fn names(&self) -> (BorrowedFileName<'n>, BorrowedFileName<'n>) {
        (self.source_state.name, self.destination)
    }
    /// Queue ObtainFile exactly once without transport I/O.
    /// # Errors
    /// Invalid lifecycle, original deadline or MMS admission error. Queue rejection preserves state.
    pub fn begin<E>(&mut self, now: u64) -> Result<u32, CallerUploadError<E>> {
        if self.source_state.admitted || self.source_state.phase != CallerUploadPhase::AwaitOpen {
            return Err(CallerUploadError::State);
        }
        if now >= self.effective_deadline {
            self.source_state.phase = CallerUploadPhase::Failed;
            return Err(CallerUploadError::Deadline);
        }
        let id = self
            .client
            .client
            .queue_next(
                self.effective_deadline,
                BorrowedMmsRequest::File {
                    request: BorrowedFileRequest::Obtain {
                        source: self.source_state.name,
                        destination: self.destination,
                    },
                    limits: self.source_state.limits.wire,
                },
                self.client.limits,
            )
            .map_err(|e| CallerUploadError::Client(CallerIedClientError::Mms(e)))?;
        self.pending = Some(id);
        self.invoke_id = Some(id);
        self.source_state.admitted = true;
        Ok(id)
    }
    /// One injected poll turn; DATA grants a single reverse/final packet admission.
    /// Polling before handling retained DATA deliberately abandons that packet.
    /// A shorter context deadline also applies to later turns and packet admission.
    /// # Errors
    /// Original transport/protocol failure; explicit cancellation/recovery required.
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
        self.packet_ready = false;
        let turn = self.client.poll_next(stream, context)?;
        self.packet_ready = matches!(turn.event, Some(BorrowedMmsEvent::Data(_)));
        Ok(turn)
    }
    /// Route current unsolicited DATA independently of the upload; successful delivery consumes it.
    /// # Errors
    /// Original DATA/router failure; retry is possible on the same retained packet.
    pub fn accept_reports<E>(
        &mut self,
        epoch: u64,
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<super::super::report::CallerReportRoute, CallerUploadError<E>> {
        if !self.packet_ready {
            return Err(CallerUploadError::State);
        }
        let result = self
            .client
            .accept_report_router(epoch, router)
            .map_err(CallerUploadError::Client)?;
        self.packet_ready = false;
        Ok(result)
    }
    /// Route interleaved original-client reports with a fixed partial-assembly deadline.
    /// Service IDs, group deadlines and recovery ownership remain unchanged. Failed
    /// admission retains the packet for explicit handling; no polling or I/O is performed.
    /// Epoch/binding provenance remains an application responsibility.
    /// # Errors
    /// Original DATA/session admission, selected queue pressure, clock or deadline failure.
    pub fn accept_reports_with_deadline<E>(
        &mut self,
        epoch: u64,
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
        now: u64,
        deadline: u64,
    ) -> Result<super::super::report::CallerReportRoute, CallerUploadError<E>> {
        if !self.packet_ready {
            return Err(CallerUploadError::State);
        }
        let result = self
            .client
            .accept_report_router_with_deadline(epoch, router, now, deadline)
            .map_err(CallerUploadError::Client)?;
        self.packet_ready = false;
        Ok(result)
    }
    /// Authorize and synchronously queue one reverse Open/Read/Close response.
    /// read_budget is explicit payload bytes for this turn, at most the declared chunk maximum.
    /// Read replies are shortened to fit the outgoing MMS PDU. Queue refusal
    /// preserves the packet, phase, offset and count for retry.
    /// Exact source/handle/order or decode failures stop the plan without guessed responses.
    /// # Errors
    /// Lifecycle/deadline/budget, unauthorized/malformed request or original queue rejection.
    pub fn serve_source<E>(
        &mut self,
        now: u64,
        read_budget: usize,
    ) -> Result<CallerUploadPhase, CallerUploadError<E>> {
        use CallerUploadPhase as P;
        if !self.source_state.admitted
            || !self.packet_ready
            || matches!(self.source_state.phase, P::Failed | P::Complete)
        {
            return Err(CallerUploadError::State);
        }
        if now >= self.effective_deadline {
            self.cancel::<E>()?;
            return Err(CallerUploadError::Deadline);
        }
        if read_budget == 0 || read_budget > self.source_state.limits.max_chunk_bytes {
            return Err(CallerUploadError::State);
        }
        let wire = self.source_state.limits.wire;
        let maximum = self.client.mms().runner().file_response_pdu_limit();
        let (id, mut turn) = match self.client.mms().accept_file_request::<E>(wire) {
            Ok((id, request)) => (
                id,
                self.source_state
                    .prepare_reverse::<E>(request, read_budget)?,
            ),
            Err(error) => {
                self.source_state.discard();
                return Err(CallerUploadError::Client(CallerIedClientError::Mms(error)));
            }
        };
        if !turn.fit_response_pdu(id, maximum) {
            use crate::runner::{BorrowedMmsRunnerError, TypedMmsClientError};
            return Err(CallerUploadError::Client(CallerIedClientError::Mms(
                TypedMmsClientError::Runner(BorrowedMmsRunnerError::PduLimit(maximum)),
            )));
        }
        // The turn borrows only source state/bytes, never incoming protocol storage.
        self.client
            .mms_mut()
            .queue_file_response(id, turn.response(), wire)
            .map_err(|error| CallerUploadError::Client(CallerIedClientError::Mms(error)))?;
        let phase = turn.commit();
        self.packet_ready = false;
        Ok(phase)
    }
    /// Accept final original ObtainFile acknowledgement only after reverse EOF/Close.
    /// A matching ACK completes the declared peer outcome, not independent storage verification.
    /// # Errors
    /// Missing/early/wrong response, negative, deadline or original MMS validation.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        mut limits: MmsResponseLimits,
    ) -> Result<CallerUploadPhase, CallerUploadError<E>> {
        if !self.packet_ready
            || matches!(
                self.source_state.phase,
                CallerUploadPhase::Failed | CallerUploadPhase::Complete
            )
        {
            return Err(CallerUploadError::State);
        }
        let id = self.pending.ok_or(CallerUploadError::State)?;
        if now >= self.effective_deadline {
            self.cancel::<E>()?;
            return Err(CallerUploadError::Deadline);
        }
        limits.files = self.source_state.limits.wire;
        let outcome = (|| {
            let response = self
                .client
                .accept_response(now, limits)
                .map_err(|e| CallerUploadError::Client(CallerIedClientError::Mms(e)))?;
            if response.invoke_id != id {
                return Err(CallerUploadError::Response);
            }
            match response.value {
                BorrowedMmsResponseValue::Negative(_) => Err(CallerUploadError::Negative),
                BorrowedMmsResponseValue::File(BorrowedFileResponse::Obtained)
                    if self.source_state.phase == CallerUploadPhase::Closed
                        && self.source_state.offset == self.source_state.bytes.len() =>
                {
                    Ok(())
                }
                _ => Err(CallerUploadError::Response),
            }
        })();
        if self.client.mms().pending_operation(id).is_none() {
            self.pending = None;
        }
        self.packet_ready = false;
        match outcome {
            Ok(()) => {
                self.source_state.phase = CallerUploadPhase::Complete;
                Ok(self.source_state.phase)
            }
            Err(e) => {
                self.source_state.phase = CallerUploadPhase::Failed;
                Err(e)
            }
        }
    }
    /// Retire local ObtainFile; remote destination writes are not rolled back or replayed.
    /// # Errors
    /// Original cancellation rejection preserves pending metadata.
    pub fn cancel<E>(&mut self) -> Result<(), CallerUploadError<E>> {
        if self.source_state.phase == CallerUploadPhase::Complete {
            return Ok(());
        }
        self.source_state.phase = CallerUploadPhase::Failed;
        self.packet_ready = false;
        if let Some(id) = self.pending {
            if self.client.mms().pending_operation(id).is_some() {
                self.client
                    .mms_mut()
                    .cancel(id)
                    .map_err(|e| CallerUploadError::Client(CallerIedClientError::Mms(e)))?;
            }
            self.pending = None;
        }
        Ok(())
    }
    /// Recover original client and explicit destination uncertainty; no implicit cancellation/I/O.
    pub fn into_client(self) -> (CallerIedClient<'p, 'm, 'o, 'r>, CallerUploadRecovery) {
        let recovery = self.recovery();
        (self.client, recovery)
    }
}
