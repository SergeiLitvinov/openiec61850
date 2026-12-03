//! Complete ReadJournal collection over original caller storage and traversal rules.
use super::{CallerIedClient, CallerIedClientError};
use crate::{
    journal::{
        BorrowedJournalEntry, BorrowedJournalPage, CallerJournalTraversal,
        CallerJournalTraversalState, CallerJournalTraversalUsage, JournalLimits, JournalStop,
        decode_read_journal_borrowed,
    },
    runner::{
        BorrowedMmsRequest, BorrowedMmsResponseValue, CallerMmsPollError, CallerMmsPollTurn,
        MmsPhase, MmsResponseLimits,
    },
    variable_access::VariableAccessError,
};
use core::{convert::Infallible, fmt};
use openiec61850_platform::{ByteStream, OperationContext};
mod checkpoint;
pub use checkpoint::CallerLogQueryCheckpoint;
mod retained;
pub use retained::{
    CallerHistoryLogQuery, CallerLogAssociationToken, CallerLogHistoryBinding,
    CallerLogHistoryEvidence, CallerLogHistoryObservation, CallerLogHistoryStage,
    CallerLogResumeError, CallerRetainedLogQuery,
};

/// One independent buffer retaining a complete validated MMS page.
pub struct CallerLogPageSlot<'a> {
    bytes: &'a mut [u8],
    length: usize,
}
impl<'a> CallerLogPageSlot<'a> {
    /// Initialize unused metadata without clearing bytes.
    pub const fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, length: 0 }
    }
    /// Return raw storage; partial bytes are not a complete query result.
    pub fn into_storage(self) -> (&'a mut [u8], usize) {
        (self.bytes, self.length)
    }
}
/// Query lifecycle; a failed/cancelled query exposes no partial entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerLogQueryPhase {
    /// Another page may be admitted on the original association.
    Active,
    /// Complete retained result available.
    Complete,
    /// Terminal peer/stop/cancellation failure; explicit recovery required.
    Failed,
}
/// Original identity/deadline and whole-query accepted usage without exposing entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerLogQueryRecovery {
    /// Local lifecycle.
    pub phase: CallerLogQueryPhase,
    /// First admitted page request.
    pub initial_invoke_id: Option<u32>,
    /// Most recently admitted page request.
    pub invoke_id: Option<u32>,
    /// Still registered request, if any.
    pub pending: Option<u32>,
    /// Original absolute deadline.
    pub deadline_ms: u64,
    /// Fully admitted pages/entries/bytes/comparisons.
    pub usage: CallerJournalTraversalUsage,
    /// Admitted requests, including unanswered ones; failures before admission consume none.
    pub requested_pages: usize,
    /// Optional request budget frozen after first admission, independent of accepted-page bounds.
    pub request_limit: Option<usize>,
}
/// Caller storage, original client or traversal admission failure.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerLogQueryError<E> {
    /// Original MMS client error.
    Client(CallerIedClientError<E>),
    /// Original query/page/cursor/whole-query validation error.
    Journal(VariableAccessError),
    /// Busy/nonassociated owner, reused traversal or wrong phase.
    State,
    /// No retained page slot or insufficient complete-PDU capacity.
    Capacity,
    /// Original deadline reached.
    Deadline,
    /// Confirmed peer error/reject; no partial result is published.
    Negative,
    /// Original admitted-request budget is exhausted; no new ID or request was consumed.
    RequestLimit,
}
impl<E: fmt::Display> fmt::Display for CallerLogQueryError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(e) => e.fmt(f),
            Self::Journal(e) => e.fmt(f),
            Self::State => f.write_str("caller journal state"),
            Self::Capacity => f.write_str("caller journal page capacity"),
            Self::Deadline => f.write_str("caller journal deadline"),
            Self::Negative => f.write_str("caller journal negative response"),
            Self::RequestLimit => f.write_str("caller journal request limit"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CallerLogQueryError<E> {}

/// Complete immutable pages, independent of client and cursor-history destruction.
pub struct CallerLogSnapshot<'s, 'a> {
    slots: &'s [CallerLogPageSlot<'a>],
    wire: JournalLimits,
    entries: usize,
}
impl CallerLogSnapshot<'_, '_> {
    /// Number of retained pages, including an empty terminal page.
    pub const fn pages(&self) -> usize {
        self.slots.len()
    }
    /// Number of complete retained entries.
    pub const fn len(&self) -> usize {
        self.entries
    }
    /// Whether the complete result contains no entries.
    pub const fn is_empty(&self) -> bool {
        self.entries == 0
    }
    /// Decode a retained immutable page.
    /// # Panics
    /// Only if internal validated immutable storage invariants are broken.
    pub fn page(&self, index: usize) -> Option<BorrowedJournalPage<'_>> {
        self.slots.get(index).map(|slot| {
            decode_read_journal_borrowed(&slot.bytes[..slot.length], self.wire)
                .expect("validated retained journal page")
                .1
        })
    }
    /// Traverse complete entries in received order, without allocation.
    /// # Panics
    /// Only if internal validated immutable storage invariants are broken.
    pub fn entries(&self) -> impl Iterator<Item = BorrowedJournalEntry<'_>> + '_ {
        self.slots.iter().flat_map(|slot| {
            decode_read_journal_borrowed(&slot.bytes[..slot.length], self.wire)
                .expect("validated retained journal page")
                .1
                .entries
                .iter()
        })
    }
}

/// Owns the original facade and existing whole-query traversal; every retained page is
/// caller-owned. Admission checks storage before history/ID retirement. No filesystem,
/// allocation, replay, reconnect or Drop I/O. Explicitly cancel pending work before reuse.
pub struct CallerLogQuery<'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    traversal: CallerJournalTraversal<'q, 'h, 'b>,
    slots: &'s mut [CallerLogPageSlot<'a>],
    phase: CallerLogQueryPhase,
    initial_id: Option<u32>,
    last_id: Option<u32>,
    pending: Option<u32>,
    pages: usize,
    requests: usize,
    request_limit: Option<usize>,
}
/// Failed attachment preserves every original owner and page byte/metadata.
pub struct CallerLogAttachError<'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a> {
    client: CallerIedClient<'p, 'm, 'o, 'r>,
    traversal: CallerJournalTraversal<'q, 'h, 'b>,
    slots: &'s mut [CallerLogPageSlot<'a>],
    reason: CallerLogQueryError<Infallible>,
}
impl fmt::Debug for CallerLogAttachError<'_, '_, '_, '_, '_, '_, '_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerLogAttachError")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl<'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a> CallerLogAttachError<'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a> {
    /// Inspect failed preflight.
    pub const fn reason(&self) -> &CallerLogQueryError<Infallible> {
        &self.reason
    }
    /// Recover unchanged original owners.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        CallerJournalTraversal<'q, 'h, 'b>,
        &'s mut [CallerLogPageSlot<'a>],
    ) {
        (self.client, self.traversal, self.slots)
    }
}
impl<'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a> CallerLogQuery<'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a> {
    /// Attach fresh traversal to the original idle associated client; no I/O.
    /// # Errors
    /// Busy/nonassociated client, reused/expired traversal or absent page storage.
    #[allow(
        clippy::result_large_err,
        reason = "Return original caller owners without allocation"
    )]
    pub fn new(
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        traversal: CallerJournalTraversal<'q, 'h, 'b>,
        slots: &'s mut [CallerLogPageSlot<'a>],
        now: u64,
    ) -> Result<Self, CallerLogAttachError<'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a>> {
        let reason = if client.mms().phase() != MmsPhase::Associated
            || client.mms().pending_count() != 0
            || traversal.usage().pages != 0
        {
            Some(CallerLogQueryError::State)
        } else if slots.is_empty() {
            Some(CallerLogQueryError::Capacity)
        } else {
            traversal.query(now).err().map(CallerLogQueryError::Journal)
        };
        if let Some(reason) = reason {
            return Err(CallerLogAttachError {
                client,
                traversal,
                slots,
                reason,
            });
        }
        for slot in slots.iter_mut() {
            slot.length = 0;
        }
        Ok(Self {
            client,
            traversal,
            slots,
            phase: CallerLogQueryPhase::Active,
            initial_id: None,
            last_id: None,
            pending: None,
            pages: 0,
            requests: 0,
            request_limit: None,
        })
    }
    /// Pure metadata copy; original deadline never changes.
    pub const fn recovery(&self) -> CallerLogQueryRecovery {
        CallerLogQueryRecovery {
            phase: self.phase,
            initial_invoke_id: self.initial_id,
            invoke_id: self.last_id,
            pending: self.pending,
            deadline_ms: self.traversal.deadline_ms(),
            usage: self.traversal.usage(),
            requested_pages: self.requests,
            request_limit: self.request_limit,
        }
    }
    /// Inspect original client without parallel mutation.
    pub const fn client(&self) -> &CallerIedClient<'p, 'm, 'o, 'r> {
        &self.client
    }
    /// Set an explicit admitted-request budget before the first request. Existing ordinary
    /// traversal defaults remain unchanged; once admitted, cancellation/repair cannot refresh it.
    /// # Errors
    /// Zero limit, inactive query or an already admitted/pending request; preserves old budget.
    pub fn set_request_limit(
        &mut self,
        maximum: usize,
    ) -> Result<(), CallerLogQueryError<Infallible>> {
        if maximum == 0
            || self.phase != CallerLogQueryPhase::Active
            || self.requests != 0
            || self.pending.is_some()
        {
            return Err(CallerLogQueryError::State);
        }
        self.request_limit = Some(maximum);
        Ok(())
    }
    /// Replace only the next unused page buffer, returning its original storage.
    /// A retained response can then be accepted again without another wire request.
    /// Accepted pages, history, quotas, pending ID and deadline stay unchanged.
    /// # Errors
    /// Inactive query, missing next slot or empty replacement: returns the supplied
    /// buffer unchanged. No storage is cleared and no transport callback runs.
    pub fn replace_next_page_storage(
        &mut self,
        bytes: &'a mut [u8],
    ) -> Result<&'a mut [u8], &'a mut [u8]> {
        if self.phase != CallerLogQueryPhase::Active
            || self.pages >= self.slots.len()
            || bytes.is_empty()
        {
            return Err(bytes);
        }
        Ok(core::mem::replace(&mut self.slots[self.pages].bytes, bytes))
    }
    /// Move accepted page owners to a fresh bank without copying payload bytes.
    /// Returns the old bank containing unused replacement slots. Original pending
    /// response, IDs, deadline, accepted pages and whole-query budgets are preserved.
    /// # Errors
    /// Inactive query, empty/too-small bank or populated replacement slots; returns
    /// the supplied bank unchanged without modifying either bank.
    pub fn replace_page_slots(
        &mut self,
        slots: &'s mut [CallerLogPageSlot<'a>],
    ) -> Result<&'s mut [CallerLogPageSlot<'a>], &'s mut [CallerLogPageSlot<'a>]> {
        if self.phase != CallerLogQueryPhase::Active
            || slots.is_empty()
            || slots.len() < self.pages
            || slots.iter().any(|slot| slot.length != 0)
        {
            return Err(slots);
        }
        for (old, new) in self.slots[..self.pages].iter_mut().zip(slots.iter_mut()) {
            core::mem::swap(old, new);
        }
        Ok(core::mem::replace(&mut self.slots, slots))
    }
    /// Number of retained cursors, including any original continuation.
    pub const fn history_len(&self) -> usize {
        self.traversal.history_len()
    }
    /// Replace the cursor bank through the original traversal, without changing its policy.
    /// # Errors
    /// Inactive query or original history preflight failure; input is returned unchanged.
    pub fn replace_history_slots(
        &mut self,
        slots: &'h mut [crate::journal::CallerJournalCursorSlot<'b>],
    ) -> Result<
        &'h mut [crate::journal::CallerJournalCursorSlot<'b>],
        &'h mut [crate::journal::CallerJournalCursorSlot<'b>],
    > {
        if self.phase != CallerLogQueryPhase::Active {
            return Err(slots);
        }
        self.traversal.replace_history_slots(slots)
    }
    /// Replace an unused cursor buffer through the original traversal.
    /// # Errors
    /// Inactive query or invalid replacement; returns the supplied bytes unchanged.
    pub fn replace_cursor_storage(
        &mut self,
        index: usize,
        bytes: &'b mut [u8],
    ) -> Result<&'b mut [u8], &'b mut [u8]> {
        if self.phase != CallerLogQueryPhase::Active {
            return Err(bytes);
        }
        self.traversal.replace_cursor_storage(index, bytes)
    }
    /// Admit one fresh page request. Failed admission preserves query/history/ID policy.
    /// # Errors
    /// Wrong phase, pending request, exhausted storage, expired query or original queue failure.
    pub fn advance<E>(&mut self, now: u64) -> Result<u32, CallerLogQueryError<E>> {
        self.advance_inner(now, false)
    }

    fn advance_inner<E>(
        &mut self,
        now: u64,
        recoverable: bool,
    ) -> Result<u32, CallerLogQueryError<E>> {
        if self.phase != CallerLogQueryPhase::Active || self.pending.is_some() {
            return Err(CallerLogQueryError::State);
        }
        if now >= self.traversal.effective_deadline_ms() {
            self.cancel::<E>()?;
            return Err(CallerLogQueryError::Deadline);
        }
        if self.pages >= self.slots.len() {
            return Err(CallerLogQueryError::Capacity);
        }
        let requests = self
            .requests
            .checked_add(1)
            .filter(|n| self.request_limit.is_none_or(|limit| *n <= limit))
            .ok_or(CallerLogQueryError::RequestLimit)?;
        let mut query = self
            .traversal
            .query(now)
            .map_err(CallerLogQueryError::Journal)?;
        if recoverable
            && self.traversal.usage().entries != 0
            && self.recovery_entry_start().is_some()
        {
            query.start = None;
        }
        let limits = self.client.limits;
        let id = self
            .client
            .mms_mut()
            .queue_next(
                self.traversal.effective_deadline_ms(),
                BorrowedMmsRequest::ReadJournal {
                    query,
                    limits: self.traversal.page_limits(),
                },
                limits,
            )
            .map_err(|e| CallerLogQueryError::Client(CallerIedClientError::Mms(e)))?;
        self.initial_id.get_or_insert(id);
        self.last_id = Some(id);
        self.pending = Some(id);
        self.requests = requests;
        Ok(id)
    }
    /// One injected turn. Report routing and explicit stop recovery remain application-owned.
    /// # Errors
    /// Original transport/checkpoint/protocol failure; pending ownership remains available.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        let context = self.traversal.cap_poll_context(context);
        context.checkpoint().map_err(|stop| {
            CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(stop))
        })?;
        self.client.poll_next(stream, context)
    }
    /// Route a current unsolicited report without accepting a journal page.
    /// # Errors
    /// Original report/router/pressure failure.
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
    /// Validate retention/cursor/whole-query admission before retiring the original ID.
    /// Rejected positive pages preserve pending ID, all caller bytes and accepted usage.
    /// # Errors
    /// Deadline, wrong state/correlation, peer negative, malformed page, cycles or storage quotas.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
    ) -> Result<CallerLogQueryPhase, CallerLogQueryError<E>> {
        self.accept_response_inner(now, false)
    }

    fn validate_recovery_selectors<E>(
        &self,
        page: crate::journal::BorrowedJournalPage<'_>,
    ) -> Result<(), CallerLogQueryError<E>> {
        let original = self.traversal.original_query();
        if self.traversal.usage().entries == 0
            && let Some(start) = self.recovery_entry_start()
            && page
                .entries
                .cursors()
                .next()
                .is_some_and(|cursor| cursor.entry_id != start)
        {
            return Err(CallerLogQueryError::Journal(
                VariableAccessError::MissingField("journal recovery start entry"),
            ));
        }
        if let Some(crate::journal::JournalStart::Time(begin)) = original.start
            && !crate::journal::recovery_times_match(
                begin,
                match original.stop {
                    Some(JournalStop::Time(end)) => Some(end),
                    _ => None,
                },
                page.entries.cursors().map(|cursor| cursor.time),
            )
        {
            return Err(CallerLogQueryError::Journal(
                VariableAccessError::MissingField("journal entry outside recovery time range"),
            ));
        }
        let filters = original.variables;
        if !filters.is_empty()
            && page.entries.iter().any(|entry| {
                entry.variables.is_empty()
                    || entry
                        .variables
                        .iter()
                        .any(|variable| !filters.iter().any(|filter| filter == variable.tag))
            })
        {
            return Err(CallerLogQueryError::Journal(
                VariableAccessError::MissingField("journal entry does not match recovery filter"),
            ));
        }
        Ok(())
    }

    fn recovery_entry_start(&self) -> Option<&[u8]> {
        let query = self.traversal.original_query();
        crate::journal::entry_start_recovery_id(query.start, query.stop, query.after.is_some())
    }

    fn accept_response_inner<E>(
        &mut self,
        now: u64,
        validate_selectors: bool,
    ) -> Result<CallerLogQueryPhase, CallerLogQueryError<E>> {
        if self.phase != CallerLogQueryPhase::Active {
            return Err(CallerLogQueryError::State);
        }
        let id = self.pending.ok_or(CallerLogQueryError::State)?;
        if now >= self.traversal.effective_deadline_ms() {
            self.cancel::<E>()?;
            return Err(CallerLogQueryError::Deadline);
        }
        let client_error = |e| CallerLogQueryError::Client(CallerIedClientError::Mms(e));
        let payload = self
            .client
            .mms()
            .received_payload::<E>()
            .map_err(client_error)?;
        if matches!(payload.first(), Some(0xa2 | 0xa4)) {
            if self
                .client
                .mms()
                .response_invoke_id::<E>()
                .map_err(client_error)?
                != id
            {
                return Err(CallerLogQueryError::State);
            }
            let response = self
                .client
                .mms_mut()
                .accept_response(now, MmsResponseLimits::default())
                .map_err(client_error)?;
            if matches!(response.value, BorrowedMmsResponseValue::Negative(_)) {
                self.pending = None;
                self.phase = CallerLogQueryPhase::Failed;
                self.traversal.cancel();
                return Err(CallerLogQueryError::Negative);
            }
        }
        let payload = self
            .client
            .mms()
            .received_payload::<E>()
            .map_err(client_error)?;
        let page = self
            .traversal
            .response_page(id, now, payload)
            .map_err(CallerLogQueryError::Journal)?;
        let plan = self
            .traversal
            .plan_page(now, page)
            .map_err(CallerLogQueryError::Journal)?;
        if validate_selectors {
            self.validate_recovery_selectors(page)?;
        }
        let length = payload.len();
        let requested_end = matches!(self.traversal.query(now).map_err(CallerLogQueryError::Journal)?.stop,
            Some(JournalStop::Entries(n)) if usize::try_from(n.unsigned_abs()).ok() == Some(page.entries.len()));
        if self.pages >= self.slots.len()
            || length > self.slots[self.pages].bytes.len()
            || (page.more_follows && !requested_end && self.pages + 1 >= self.slots.len())
        {
            return Err(CallerLogQueryError::Capacity);
        }
        // The retained frame and traversal are unchanged since preflight.
        self.client
            .mms_mut()
            .accept_planned_journal_response::<E>(id, now, &mut self.traversal, plan)
            .map_err(client_error)?;
        let payload = self
            .client
            .mms()
            .received_payload::<E>()
            .map_err(client_error)?;
        self.slots[self.pages].bytes[..length].copy_from_slice(payload);
        self.slots[self.pages].length = length;
        self.pages += 1;
        self.pending = None;
        if self.traversal.state() == CallerJournalTraversalState::Complete {
            self.phase = CallerLogQueryPhase::Complete;
        }
        Ok(self.phase)
    }
    /// Complete immutable view only; no partial-result publication.
    pub fn complete(&self) -> Option<CallerLogSnapshot<'_, 'a>> {
        (self.phase == CallerLogQueryPhase::Complete).then(|| CallerLogSnapshot {
            slots: &self.slots[..self.pages],
            wire: self.traversal.page_limits(),
            entries: self.traversal.usage().entries,
        })
    }
    /// Retire only the original local page, then cancel traversal; no protocol Cancel or Drop I/O.
    /// # Errors
    /// Original local cancellation failure; pending metadata remains available.
    pub fn cancel<E>(&mut self) -> Result<(), CallerLogQueryError<E>> {
        if self.phase == CallerLogQueryPhase::Complete {
            return Ok(());
        }
        if let Some(id) = self.pending {
            if self.client.mms().pending_operation(id).is_some() {
                self.client
                    .mms_mut()
                    .cancel(id)
                    .map_err(|e| CallerLogQueryError::Client(CallerIedClientError::Mms(e)))?;
            }
            self.pending = None;
        }
        self.traversal.cancel();
        self.phase = CallerLogQueryPhase::Failed;
        Ok(())
    }
    /// Detach the complete result, preserving original client and cursor history owners.
    /// Failure returns the unchanged continuation for explicit cleanup.
    /// # Errors
    /// Query not complete; returns its original owner without modifying any storage.
    #[allow(clippy::result_large_err, reason = "Preserve original caller owners")]
    pub fn into_snapshot(
        self,
    ) -> Result<
        (
            CallerIedClient<'p, 'm, 'o, 'r>,
            CallerJournalTraversal<'q, 'h, 'b>,
            CallerLogSnapshot<'s, 'a>,
        ),
        Self,
    > {
        if self.phase != CallerLogQueryPhase::Complete {
            return Err(self);
        }
        let snapshot = CallerLogSnapshot {
            slots: &self.slots[..self.pages],
            wire: self.traversal.page_limits(),
            entries: self.traversal.usage().entries,
        };
        Ok((self.client, self.traversal, snapshot))
    }
    /// Recover all original owners and raw retained bytes; no implicit cancellation/publication.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        CallerJournalTraversal<'q, 'h, 'b>,
        &'s mut [CallerLogPageSlot<'a>],
        CallerLogQueryRecovery,
    ) {
        let recovery = self.recovery();
        (self.client, self.traversal, self.slots, recovery)
    }
}
