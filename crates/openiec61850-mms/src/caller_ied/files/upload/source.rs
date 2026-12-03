//! Shared immutable source and exclusive reverse-response admission turns.
use super::{
    BorrowedFileName, BorrowedFileRequest, BorrowedFileResponse, CallerUploadError,
    CallerUploadLimits, CallerUploadPhase, Infallible,
};
use crate::file_service::{FileAttributes, FileOpenResponse, FileReadResponse};

/// Immutable source/reverse lifecycle for an external exclusive association owner.
/// The owner admits ObtainFile once, correlates incoming/outgoing IDs separately, enforces
/// deadlines, validates final acknowledgement and owns transport/cancellation/reconciliation.
/// No allocation, filesystem, protocol I/O, implicit replay or destructor cleanup.
pub struct CallerUploadSource<'n, 'b> {
    pub(super) name: BorrowedFileName<'n>,
    pub(super) bytes: &'b [u8],
    handle: i32,
    pub(super) limits: CallerUploadLimits,
    pub(super) phase: CallerUploadPhase,
    pub(super) admitted: bool,
    pub(super) offset: usize,
    chunks: usize,
    pub(super) source_opened: bool,
    pub(super) source_close_queued: bool,
}
pub(super) fn valid(bytes: &[u8], limits: CallerUploadLimits) -> bool {
    bytes.len() <= limits.max_bytes
        && u32::try_from(bytes.len()).is_ok()
        && limits.max_chunks != 0
        && limits.max_chunk_bytes != 0
        && limits.max_chunk_bytes <= limits.wire.max_read_size
}
impl<'n, 'b> CallerUploadSource<'n, 'b> {
    /// Preflight exact component filename, immutable source and explicit byte/chunk/handle policy.
    /// # Errors
    /// Filename profile, source does not fit unsigned32/byte quota or invalid chunk budgets.
    pub fn new(
        name: BorrowedFileName<'n>,
        bytes: &'b [u8],
        handle: i32,
        limits: CallerUploadLimits,
    ) -> Result<Self, CallerUploadError<Infallible>> {
        name.validate(limits.wire)
            .map_err(CallerUploadError::Name)?;
        if !valid(bytes, limits) {
            return Err(CallerUploadError::Limit);
        }
        Ok(Self {
            name,
            bytes,
            handle,
            limits,
            phase: CallerUploadPhase::AwaitOpen,
            admitted: false,
            offset: 0,
            chunks: 0,
            source_opened: false,
            source_close_queued: false,
        })
    }
    /// Current locally acknowledged reverse/final lifecycle.
    pub const fn phase(&self) -> CallerUploadPhase {
        self.phase
    }
    /// Locally admitted source bytes/Read responses; neither proves destination commit.
    pub const fn progress(&self) -> (usize, usize) {
        (self.offset, self.chunks)
    }
    /// Exact immutable filename; component boundaries are significant for authorization.
    pub const fn name(&self) -> BorrowedFileName<'n> {
        self.name
    }
    /// Application-selected signed reverse handle, including zero.
    pub const fn handle(&self) -> i32 {
        self.handle
    }
    /// Immutable source length.
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }
    /// Whether an empty-file EOF response is required.
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    /// Whether ObtainFile was admitted; failed operations require remote reconciliation.
    pub const fn is_admitted(&self) -> bool {
        self.admitted
    }
    /// Reverse Open/Close responses admitted locally, not proof of delivery.
    pub const fn history(&self) -> (bool, bool) {
        (self.source_opened, self.source_close_queued)
    }
    /// Record one successful original-owner ObtainFile admission. No request ID is guessed.
    /// # Errors
    /// Already admitted or failed/completed lifecycle.
    pub fn admitted(&mut self) -> Result<(), CallerUploadError<Infallible>> {
        if self.admitted || self.phase != CallerUploadPhase::AwaitOpen {
            return Err(CallerUploadError::State);
        }
        self.admitted = true;
        Ok(())
    }
    /// Authorize and prepare one exact reverse reply, without advancing counters/history.
    /// The exclusive returned turn must be committed only after original-owner queue admission.
    /// Dropping it on queue/PDU pressure preserves state for explicit smaller-budget retry.
    /// Unauthorized requests/chunk-count exhaustion fail the source; invalid read budgets
    /// are nonterminal. Incoming request storage is not retained by the turn.
    /// # Errors
    /// Inactive source, invalid budget, source/position/handle/order mismatch or chunk quota.
    pub fn prepare_reverse<E>(
        &mut self,
        request: BorrowedFileRequest<'_>,
        read_budget: usize,
    ) -> Result<CallerUploadSourceTurn<'_, 'n, 'b>, CallerUploadError<E>> {
        use CallerUploadPhase as P;
        if !self.admitted || matches!(self.phase, P::Failed | P::Complete) {
            return Err(CallerUploadError::State);
        }
        if read_budget == 0 || read_budget > self.limits.max_chunk_bytes {
            return Err(CallerUploadError::State);
        }
        let (response, phase, offset, chunks) = match request {
            BorrowedFileRequest::Open { name, position: 0 }
                if self.phase == P::AwaitOpen && name == self.name =>
            {
                (
                    BorrowedFileResponse::Open(FileOpenResponse {
                        frsm_id: self.handle,
                        attributes: FileAttributes {
                            size: u32::try_from(self.bytes.len())
                                .map_err(|_| CallerUploadError::Limit)?,
                            last_modified: None,
                        },
                    }),
                    P::Reading,
                    self.offset,
                    self.chunks,
                )
            }
            BorrowedFileRequest::Read(handle)
                if self.phase == P::Reading && handle == self.handle =>
            {
                if self.chunks >= self.limits.max_chunks {
                    self.phase = P::Failed;
                    return Err(CallerUploadError::Limit);
                }
                let end = self.offset + (self.bytes.len() - self.offset).min(read_budget);
                (
                    BorrowedFileResponse::Read(FileReadResponse {
                        data: &self.bytes[self.offset..end],
                        more_follows: end < self.bytes.len(),
                    }),
                    if end == self.bytes.len() {
                        P::Eof
                    } else {
                        P::Reading
                    },
                    end,
                    self.chunks + 1,
                )
            }
            BorrowedFileRequest::Close(handle)
                if matches!(self.phase, P::Reading | P::Eof) && handle == self.handle =>
            {
                (
                    BorrowedFileResponse::Closed,
                    P::Closed,
                    self.offset,
                    self.chunks,
                )
            }
            _ => {
                self.phase = P::Failed;
                return Err(CallerUploadError::Unauthorized);
            }
        };
        Ok(CallerUploadSourceTurn {
            source: self,
            response,
            phase,
            offset,
            chunks,
        })
    }
    /// Mark a validated original ObtainFile success only after the complete reverse lifecycle.
    /// Early success refusal preserves state for owner-controlled packet handling.
    /// # Errors
    /// Unadmitted, failed, unfinished reverse lifecycle or incomplete source bytes.
    pub fn finish(&mut self) -> Result<CallerUploadPhase, CallerUploadError<Infallible>> {
        if !self.admitted
            || self.phase != CallerUploadPhase::Closed
            || self.offset != self.bytes.len()
        {
            return Err(CallerUploadError::Response);
        }
        self.phase = CallerUploadPhase::Complete;
        Ok(self.phase)
    }
    /// Stop unfinished source service without forgetting admitted bytes/history or assuming rollback.
    /// An external pending request must still be explicitly cancelled or reconciled by its owner.
    pub fn discard(&mut self) {
        if self.phase != CallerUploadPhase::Complete {
            self.phase = CallerUploadPhase::Failed;
        }
    }
}
/// Exclusive source-state turn; cannot be cloned/replayed or outlive its original source owner.
/// A prepared reply borrows immutable source bytes only, never incoming packet storage.
/// Dropping this turn performs no I/O and leaves phase/offset/count/history unchanged.
pub struct CallerUploadSourceTurn<'t, 'n, 'b> {
    source: &'t mut CallerUploadSource<'n, 'b>,
    response: BorrowedFileResponse<'b>,
    phase: CallerUploadPhase,
    offset: usize,
    chunks: usize,
}
impl<'b> CallerUploadSourceTurn<'_, '_, 'b> {
    /// Encode/queue this response using the separately correlated incoming request ID.
    pub const fn response(&self) -> BorrowedFileResponse<'b> {
        self.response
    }
    /// Fit a prepared FileRead to a complete encoded PDU limit without advancing the source.
    /// Returns false if even the smallest permitted chunk cannot fit.
    pub fn fit_read_pdu(&mut self, id: u32, maximum: usize) -> bool {
        let BorrowedFileResponse::Read(read) = self.response else {
            return true;
        };
        let remaining = self.source.bytes.len() - self.source.offset;
        let Ok(Some(count)) = crate::file_service::fit_file_read_payload(
            id,
            read.data,
            remaining,
            self.source.limits.wire,
            maximum,
        ) else {
            return false;
        };
        if count < read.data.len() {
            self.response = BorrowedFileResponse::Read(FileReadResponse {
                data: &read.data[..count],
                more_follows: true,
            });
            self.phase = CallerUploadPhase::Reading;
            self.offset = self.source.offset + count;
        }
        true
    }

    /// Fit a reverse response to the complete PDU budget. Read data may be
    /// shortened. Open and Close must fit in full. Source progress is unchanged.
    pub fn fit_response_pdu(&mut self, id: u32, maximum: usize) -> bool {
        if matches!(self.response, BorrowedFileResponse::Read(_)) {
            return self.fit_read_pdu(id, maximum);
        }
        crate::file_service::measure_file_response(id, self.response, self.source.limits.wire)
            .is_ok_and(|length| length <= maximum)
    }
    /// Release the exclusive turn after queue refusal, without changing source state.
    pub fn abandon(self) {}
    /// Commit exactly once after successful queue admission, not after transport delivery.
    /// Queue rejection must drop the turn rather than commit; no replay/remote durability is inferred.
    pub fn commit(self) -> CallerUploadPhase {
        self.source.phase = self.phase;
        self.source.offset = self.offset;
        self.source.chunks = self.chunks;
        if self.phase == CallerUploadPhase::Reading {
            self.source.source_opened = true;
        }
        if self.phase == CallerUploadPhase::Closed {
            self.source.source_close_queued = true;
        }
        self.phase
    }
}
