//! Shared owner-coordinated whole-file staging without association or transport ownership.
use super::{
    BorrowedFileName, BorrowedFileRequest, BorrowedFileResponse, CallerDownloadError,
    CallerDownloadLimits, CallerDownloadPhase, Infallible, admit_read,
};

/// Download admission and optional whole-file storage for an external exclusive association
/// owner, including C arenas. External streaming mode acknowledges delivered chunks separately.
/// The owner correlates IDs, enforces deadlines and retires/cancels requests on the original
/// association. Prefer CallerDownload when Rust can enforce association ownership directly.
/// No allocation, I/O, replay or destructor cleanup. Only successful Close publishes bytes.
pub struct CallerDownloadRetention<'b> {
    buffer: &'b mut [u8],
    limits: CallerDownloadLimits,
    phase: CallerDownloadPhase,
    handle: Option<i32>,
    size: Option<usize>,
    length: usize,
    chunks: usize,
    outstanding: bool,
    open_uncertain: bool,
    streaming: bool,
}
impl<'b> CallerDownloadRetention<'b> {
    /// Validate all storage/chunk budgets without modifying destination bytes.
    /// # Errors
    /// Insufficient storage, zero chunk count or zero wire chunk budget.
    pub fn new(
        buffer: &'b mut [u8],
        limits: CallerDownloadLimits,
    ) -> Result<Self, CallerDownloadError<Infallible>> {
        if limits.max_bytes > buffer.len()
            || limits.max_chunks == 0
            || limits.wire.max_read_size == 0
        {
            return Err(CallerDownloadError::Limit);
        }
        Ok(Self {
            buffer,
            limits,
            phase: CallerDownloadPhase::Open,
            handle: None,
            size: None,
            length: 0,
            chunks: 0,
            outstanding: false,
            open_uncertain: false,
            streaming: false,
        })
    }
    /// Current acknowledgement/cleanup state.
    pub const fn phase(&self) -> CallerDownloadPhase {
        self.phase
    }
    /// Accepted bytes, advertised size and admitted Read count; partial bytes remain hidden.
    pub const fn progress(&self) -> (usize, Option<usize>, usize) {
        (self.length, self.size, self.chunks)
    }
    /// Known remote handle; failure does not erase cleanup obligations.
    pub const fn handle(&self) -> Option<i32> {
        self.handle
    }
    /// Admitted Open without a definitive positive/negative outcome.
    pub const fn open_uncertain(&self) -> bool {
        self.open_uncertain
    }
    /// An owner-admitted request still requires acknowledgement or explicit cancellation.
    pub const fn outstanding(&self) -> bool {
        self.outstanding
    }
    /// Complete file only after exact-size EOF and acknowledged Close.
    pub fn complete(&self) -> Option<&[u8]> {
        (!self.streaming && self.phase == CallerDownloadPhase::Complete)
            .then(|| &self.buffer[..self.length])
    }
    /// External-destination mode without whole-file storage. The exclusive owner copies
    /// each admitted Read to its destination, waits for that operation to finish and then
    /// calls accept_streamed_read. Publication remains external after acknowledged Close.
    /// # Errors
    /// Zero chunk count or wire payload budget.
    pub fn new_streaming(
        limits: CallerDownloadLimits,
    ) -> Result<Self, CallerDownloadError<Infallible>> {
        let mut retained = Self::new(
            &mut [],
            CallerDownloadLimits {
                max_bytes: 0,
                ..limits
            },
        )?;
        retained.limits = limits;
        retained.streaming = true;
        Ok(retained)
    }
    /// Whether chunk storage/publication belongs to an external destination.
    pub const fn is_streaming(&self) -> bool {
        self.streaming
    }
    /// Commit a fully validated Read after the external destination acknowledges it.
    /// No bytes are copied or offered again. Failure preserves state for explicit repair.
    /// # Errors
    /// Not streaming, wrong phase/shape, no outstanding Read or chunk/EOF refusal.
    pub fn accept_streamed_read(
        &mut self,
        response: BorrowedFileResponse<'_>,
    ) -> Result<CallerDownloadPhase, CallerDownloadError<Infallible>> {
        if !self.streaming {
            return Err(CallerDownloadError::State);
        }
        self.preflight(response)?;
        let BorrowedFileResponse::Read(read) = response else {
            return Err(CallerDownloadError::Response);
        };
        self.length = admit_read(self.length, self.size, self.limits, self.chunks, read)?;
        self.outstanding = false;
        if !read.more_follows {
            self.phase = CallerDownloadPhase::Close;
        }
        Ok(self.phase)
    }
    /// Preflight the next request without admission or mutation. Open starts at zero.
    /// The owner must queue it before calling admitted; names are never retained here.
    /// # Errors
    /// Wrong phase, outstanding request, name profile, exhausted chunk budget or absent handle.
    pub fn next_request<'n>(
        &self,
        name: BorrowedFileName<'n>,
    ) -> Result<BorrowedFileRequest<'n>, CallerDownloadError<Infallible>> {
        if self.outstanding {
            return Err(CallerDownloadError::State);
        }
        match self.phase {
            CallerDownloadPhase::Open => {
                name.validate(self.limits.wire)
                    .map_err(CallerDownloadError::Name)?;
                Ok(BorrowedFileRequest::Open { name, position: 0 })
            }
            CallerDownloadPhase::Read if self.chunks < self.limits.max_chunks => Ok(
                BorrowedFileRequest::Read(self.handle.ok_or(CallerDownloadError::State)?),
            ),
            CallerDownloadPhase::Read => Err(CallerDownloadError::Limit),
            CallerDownloadPhase::Close | CallerDownloadPhase::Cleanup => Ok(
                BorrowedFileRequest::Close(self.handle.ok_or(CallerDownloadError::State)?),
            ),
            _ => Err(CallerDownloadError::State),
        }
    }
    /// Record successful original-owner queue admission, once. Read admissions consume quota
    /// even if their replies fail; no replay/refund is implied.
    /// # Errors
    /// Wrong phase, already outstanding, exhausted chunk count or absent handle.
    pub fn admitted(&mut self) -> Result<(), CallerDownloadError<Infallible>> {
        if self.outstanding {
            return Err(CallerDownloadError::State);
        }
        match self.phase {
            CallerDownloadPhase::Open => self.open_uncertain = true,
            CallerDownloadPhase::Read => {
                if self.handle.is_none() {
                    return Err(CallerDownloadError::State);
                }
                self.chunks = self
                    .chunks
                    .checked_add(1)
                    .filter(|n| *n <= self.limits.max_chunks)
                    .ok_or(CallerDownloadError::Limit)?;
            }
            CallerDownloadPhase::Close | CallerDownloadPhase::Cleanup if self.handle.is_some() => {}
            _ => return Err(CallerDownloadError::State),
        }
        self.outstanding = true;
        Ok(())
    }
    /// Nonmutating shape/chunk/EOF admission. The owner validates correlation before retirement.
    /// Open always passes shape admission: accept remembers its remote handle even when the
    /// advertised size exceeds the byte budget, then fails with a known cleanup obligation.
    /// # Errors
    /// Wrong phase/shape, no outstanding request, stalled/oversized chunk or inconsistent EOF.
    pub fn preflight(
        &self,
        response: BorrowedFileResponse<'_>,
    ) -> Result<(), CallerDownloadError<Infallible>> {
        if !self.outstanding {
            return Err(CallerDownloadError::State);
        }
        match (self.phase, response) {
            (CallerDownloadPhase::Read, BorrowedFileResponse::Read(read)) => {
                admit_read(self.length, self.size, self.limits, self.chunks, read).map(|_| ())
            }
            (CallerDownloadPhase::Open, BorrowedFileResponse::Open(_))
            | (
                CallerDownloadPhase::Close | CallerDownloadPhase::Cleanup,
                BorrowedFileResponse::Closed,
            ) => Ok(()),
            _ => Err(CallerDownloadError::Response),
        }
    }
    /// Commit one owner-correlated acknowledgement and copy one fully admitted chunk.
    /// Read/shape refusals preserve all bytes/state for explicit response repair. Oversized
    /// Open is a definitive resource observation and enters Failed with its known handle.
    /// # Errors
    /// Same preflight refusal, streaming Read requires explicit destination acknowledgment,
    /// or advertised size exceeds the whole-file budget.
    pub fn accept(
        &mut self,
        response: BorrowedFileResponse<'_>,
    ) -> Result<CallerDownloadPhase, CallerDownloadError<Infallible>> {
        self.preflight(response)?;
        match response {
            BorrowedFileResponse::Open(open) => {
                self.handle = Some(open.frsm_id);
                self.open_uncertain = false;
                self.outstanding = false;
                self.size = usize::try_from(open.attributes.size).ok();
                if self
                    .size
                    .is_none_or(|size| size > self.limits.maximum_download_bytes())
                {
                    self.phase = CallerDownloadPhase::Failed;
                    return Err(CallerDownloadError::Limit);
                }
                self.phase = CallerDownloadPhase::Read;
            }
            BorrowedFileResponse::Read(read) => {
                if self.streaming {
                    return Err(CallerDownloadError::State);
                }
                let total = admit_read(self.length, self.size, self.limits, self.chunks, read)?;
                self.buffer[self.length..total].copy_from_slice(read.data);
                self.length = total;
                self.outstanding = false;
                if !read.more_follows {
                    self.phase = CallerDownloadPhase::Close;
                }
            }
            BorrowedFileResponse::Closed => {
                self.handle = None;
                self.outstanding = false;
                self.phase = if self.phase == CallerDownloadPhase::Cleanup {
                    CallerDownloadPhase::Aborted
                } else {
                    CallerDownloadPhase::Complete
                };
            }
            _ => return Err(CallerDownloadError::Response),
        }
        Ok(self.phase)
    }
    /// A definitive correlated negative hides staging. Only a negative Open resolves its
    /// unknown-handle uncertainty; failed Read/Close preserve known cleanup obligations.
    /// # Errors
    /// No owner-admitted request awaiting acknowledgement.
    pub fn negative(&mut self) -> Result<(), CallerDownloadError<Infallible>> {
        if !self.outstanding {
            return Err(CallerDownloadError::State);
        }
        self.open_uncertain = false;
        self.outstanding = false;
        self.phase = CallerDownloadPhase::Failed;
        Ok(())
    }
    /// Hide unfinished staging without cancelling any external request or forgetting handles.
    pub fn discard(&mut self) {
        if !matches!(
            self.phase,
            CallerDownloadPhase::Complete | CallerDownloadPhase::Aborted
        ) {
            self.phase = CallerDownloadPhase::Failed;
        }
    }
    /// Record successful local cancellation/retirement. Unknown Open remains uncertain;
    /// known handles require explicit cleanup or closure of the external transport.
    pub fn cancelled(&mut self) {
        self.discard();
        self.outstanding = false;
    }
    /// Start explicit cleanup of a known handle after owner cancellation. This does not
    /// publish bytes or choose a new deadline; the original owner supplies that policy.
    /// # Errors
    /// Not failed, still outstanding, unknown Open outcome or absent known handle.
    pub fn begin_cleanup(&mut self) -> Result<(), CallerDownloadError<Infallible>> {
        if self.phase != CallerDownloadPhase::Failed
            || self.outstanding
            || self.open_uncertain
            || self.handle.is_none()
        {
            return Err(CallerDownloadError::State);
        }
        self.phase = CallerDownloadPhase::Cleanup;
        Ok(())
    }
    /// Recover caller storage (empty in streaming mode). Partial/stale bytes are not a file
    /// and are not erased; no external destination buffer is owned here.
    pub fn into_storage(self) -> &'b mut [u8] {
        self.buffer
    }
}
