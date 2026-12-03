//! Shared owner-coordinated directory retention, independent of association ownership.
use super::{
    BorrowedFileName, CallerDirectoryError, CallerDirectoryLimits, CallerDirectoryPhase,
    CallerDirectorySlot, CallerDirectorySnapshot, Infallible, admit,
    decode_file_directory_response_borrowed,
};
/// Bounded copied pages for an external exclusive association owner (including a C arena).
/// This object checks directory content/storage only. Its owner must correlate the original
/// request ID, preserve one deadline and coordinate pending requests and transport lifetime.
/// Prefer CallerDirectoryScan when Rust can enforce association ownership directly.
pub struct CallerDirectoryRetention<'s, 'b> {
    slots: &'s mut [CallerDirectorySlot<'b>],
    limits: CallerDirectoryLimits,
    phase: CallerDirectoryPhase,
    usage: (usize, usize, usize, usize),
    work: (usize, usize),
}
impl<'s, 'b> CallerDirectoryRetention<'s, 'b> {
    /// Validate the complete bounded slot prefix before changing slot metadata; bytes are untouched.
    /// # Errors
    /// Invalid zero budgets, insufficient slots or empty active slot storage.
    pub fn new(
        slots: &'s mut [CallerDirectorySlot<'b>],
        limits: CallerDirectoryLimits,
    ) -> Result<Self, CallerDirectoryError<Infallible>> {
        if limits.max_pages == 0
            || limits.max_pages > slots.len()
            || limits.max_entries == 0
            || limits.max_name_bytes == 0
            || limits.max_pdu_bytes == 0
            || limits.wire.max_directory_entries == 0
            || limits.wire.max_name_components == 0
            || limits.wire.max_component_length == 0
            || slots[..limits.max_pages].iter().any(|s| s.bytes.is_empty())
        {
            return Err(CallerDirectoryError::Limit);
        }
        let slots = &mut slots[..limits.max_pages];
        for slot in slots.iter_mut() {
            slot.length = 0;
        }
        Ok(Self {
            slots,
            limits,
            phase: CallerDirectoryPhase::Scanning,
            usage: (0, 0, 0, 0),
            work: (0, 0),
        })
    }
    /// Current retained state; admission failures preserve Scanning and all prior pages.
    pub const fn phase(&self) -> CallerDirectoryPhase {
        self.phase
    }
    /// Accepted pages/entries/name bytes/PDU bytes, without publishing partial records.
    pub const fn progress(&self) -> (usize, usize, usize, usize) {
        self.usage
    }
    /// Accepted pair comparisons and conservative full-name byte charge.
    /// Preflight/refused candidates do not consume these retained quotas; each invocation
    /// is bounded by the remaining quota. Repeated caller retries remain caller work.
    pub const fn comparison_work(&self) -> (usize, usize) {
        self.work
    }
    /// Exact last retained FileName, without joining/sorting/normalization.
    /// # Errors
    /// Inactive store or unexpected retained codec invariant failure.
    pub fn next_marker(
        &self,
    ) -> Result<Option<BorrowedFileName<'_>>, CallerDirectoryError<Infallible>> {
        if self.phase != CallerDirectoryPhase::Scanning {
            return Err(CallerDirectoryError::State);
        }
        if self.usage.0 == 0 {
            return Ok(None);
        }
        let slot = &self.slots[self.usage.0 - 1];
        let (_, page) =
            decode_file_directory_response_borrowed(&slot.bytes[..slot.length], self.limits.wire)
                .map_err(CallerDirectoryError::Name)?;
        Ok(page.entries.iter().last().map(|entry| entry.name))
    }
    /// Validate a complete candidate with the same quotas/duplicates/cycles as the bound scan.
    /// Returns its wire ID for owner correlation; no ID retirement or storage mutation occurs.
    /// # Errors
    /// State, codec, page/storage/entry/name/PDU quotas, duplicate/cycle or stalled continuation.
    pub fn preflight(&self, payload: &[u8]) -> Result<u32, CallerDirectoryError<Infallible>> {
        if self.phase != CallerDirectoryPhase::Scanning {
            return Err(CallerDirectoryError::State);
        }
        let (id, page) = decode_file_directory_response_borrowed(payload, self.limits.wire)
            .map_err(CallerDirectoryError::Name)?;
        admit(
            &self.slots[..self.usage.0],
            self.slots.get(self.usage.0),
            self.limits,
            self.usage,
            self.work,
            payload.len(),
            page,
        )?;
        Ok(id)
    }
    /// Revalidate and copy one owner-correlated immutable payload. No allocation or protocol I/O.
    /// The owner must accept only its original pending operation before committing this payload.
    /// # Errors
    /// Same refusal as preflight; every failure preserves counters, pages and destination bytes.
    pub fn accept_page(&mut self, payload: &[u8]) -> Result<u32, CallerDirectoryError<Infallible>> {
        if self.phase != CallerDirectoryPhase::Scanning {
            return Err(CallerDirectoryError::State);
        }
        let (id, page) = decode_file_directory_response_borrowed(payload, self.limits.wire)
            .map_err(CallerDirectoryError::Name)?;
        let next = admit(
            &self.slots[..self.usage.0],
            self.slots.get(self.usage.0),
            self.limits,
            self.usage,
            self.work,
            payload.len(),
            page,
        )?;
        let slot = &mut self.slots[self.usage.0];
        slot.bytes[..payload.len()].copy_from_slice(payload);
        slot.length = payload.len();
        self.usage = next.usage;
        self.work = next.work;
        if !page.more_follows {
            self.phase = CallerDirectoryPhase::Complete;
        }
        Ok(id)
    }
    /// Whole complete immutable view; partial pages never become records.
    pub fn complete(&self) -> Option<CallerDirectorySnapshot<'_, 'b>> {
        (self.phase == CallerDirectoryPhase::Complete).then(|| CallerDirectorySnapshot {
            slots: &self.slots[..self.usage.0],
            wire: self.limits.wire,
            entries: self.usage.1,
        })
    }
    /// Hide retained results without clearing bytes or touching an external pending request.
    pub fn discard(&mut self) {
        self.phase = CallerDirectoryPhase::Failed;
    }
    /// Recover the original active slot prefix; stale bytes are not a directory snapshot.
    pub fn into_storage(self) -> &'s mut [CallerDirectorySlot<'b>] {
        self.slots
    }
}
