//! Whole-query budgets and retained cursors in caller memory.
use super::{
    BorrowedJournalCursor, BorrowedJournalPage, BorrowedJournalQuery, Error, JournalLimits,
    JournalStop, borrowed, decode_read_journal_borrowed, encode_read_journal_into,
};

/// Independent caller buffer retaining a time/identity tuple for cycle detection.
pub struct CallerJournalCursorSlot<'a> {
    bytes: &'a mut [u8],
    time_length: usize,
    length: usize,
}

impl core::fmt::Debug for CallerJournalCursorSlot<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerJournalCursorSlot")
            .field("length", &self.length)
            .field("capacity", &self.bytes.len())
            .finish_non_exhaustive()
    }
}
impl<'a> CallerJournalCursorSlot<'a> {
    /// Start unused without clearing caller bytes.
    pub const fn new(bytes: &'a mut [u8]) -> Self {
        Self {
            bytes,
            time_length: 0,
            length: 0,
        }
    }
    /// Retained identity, independent of response storage.
    pub fn cursor(&self) -> Option<BorrowedJournalCursor<'_>> {
        (self.time_length != 0).then(|| BorrowedJournalCursor {
            time: &self.bytes[..self.time_length],
            entry_id: &self.bytes[self.time_length..self.length],
        })
    }
    /// Recover original bytes and used prefix length without clearing them.
    pub fn into_storage(self) -> (&'a mut [u8], usize) {
        (self.bytes, self.length)
    }
    fn fits(&self, cursor: BorrowedJournalCursor<'_>) -> bool {
        cursor
            .time
            .len()
            .checked_add(cursor.entry_id.len())
            .is_some_and(|length| length <= self.bytes.len())
    }
    fn retain(&mut self, cursor: BorrowedJournalCursor<'_>) {
        self.time_length = cursor.time.len();
        self.length = self.time_length + cursor.entry_id.len();
        self.bytes[..self.time_length].copy_from_slice(cursor.time);
        self.bytes[self.time_length..self.length].copy_from_slice(cursor.entry_id);
    }
}
/// Whole-query bounds, independent of per-page codec limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerJournalTraversalLimits {
    /// Per-page request/response limits and explicit variable encoding.
    pub page: JournalLimits,
    /// Maximum accepted pages, including the terminal page.
    pub max_pages: usize,
    /// Maximum accepted entries across all pages.
    pub max_entries: usize,
    /// Maximum complete accepted response bytes across all pages.
    pub max_bytes: usize,
    /// Maximum logical cursor comparisons charged by accepted pages across the whole query.
    /// Preflight/commit can repeat the same bounded scan; rejected pages do not consume usage.
    pub max_cursor_comparisons: usize,
}
impl Default for CallerJournalTraversalLimits {
    fn default() -> Self {
        Self {
            page: JournalLimits::default(),
            max_pages: 256,
            max_entries: 4096,
            max_bytes: 16 * 1024 * 1024,
            max_cursor_comparisons: 1_000_000,
        }
    }
}
/// Local traversal state; no transport association is owned or closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerJournalTraversalState {
    /// Another request can be encoded or its response accepted.
    Active,
    /// Peer end or the original requested count was reached.
    Complete,
    /// Application cancelled locally; protocol cancellation remains external.
    Cancelled,
}
/// Usage from successfully accepted pages; failure leaves all counters unchanged.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CallerJournalTraversalUsage {
    /// Accepted pages.
    pub pages: usize,
    /// Accepted entries.
    pub entries: usize,
    /// Accepted complete response bytes.
    pub bytes: usize,
    /// Cursor comparisons charged by accepted pages.
    pub cursor_comparisons: usize,
}
pub(crate) struct JournalPagePlan {
    usage: CallerJournalTraversalUsage,
    end: usize,
    complete: bool,
}
/// Fixed query fields/deadline and caller-owned cursor history, without entry aggregation.
/// Entries borrow response bytes and must be consumed before their reuse. This helper does not
/// validate normative range ordering, bind an association, queue requests or retire client operations.
/// Caller transport correlation remains required. Errors permit explicit retry/cancellation.
pub struct CallerJournalTraversal<'query, 'slots, 'memory> {
    query: BorrowedJournalQuery<'query>,
    slots: &'slots mut [CallerJournalCursorSlot<'memory>],
    used: usize,
    requested: usize,
    limits: CallerJournalTraversalLimits,
    deadline_ms: u64,
    effective_deadline_ms: u64,
    state: CallerJournalTraversalState,
    usage: CallerJournalTraversalUsage,
}

impl core::fmt::Debug for CallerJournalTraversal<'_, '_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerJournalTraversal")
            .field("state", &self.state)
            .field("usage", &self.usage)
            .field("deadline_ms", &self.deadline_ms)
            .field("used", &self.used)
            .finish_non_exhaustive()
    }
}
impl<'query, 'slots, 'memory> CallerJournalTraversal<'query, 'slots, 'memory> {
    /// Validate the original query and initialize history metadata without allocation.
    /// Initial continuation is copied into the first slot and participates in cycle detection.
    /// Every failure preserves all slot bytes/metadata; success resets unused metadata only.
    /// # Errors
    /// Invalid query/zero budgets or insufficient initial cursor storage.
    pub fn new(
        query: BorrowedJournalQuery<'query>,
        limits: CallerJournalTraversalLimits,
        deadline_ms: u64,
        slots: &'slots mut [CallerJournalCursorSlot<'memory>],
    ) -> Result<Self, Error> {
        crate::writer::measured(|writer| borrowed::encode_request(0, query, limits.page, writer))?;
        if limits.max_pages == 0
            || limits.max_entries == 0
            || limits.max_bytes == 0
            || limits.max_cursor_comparisons == 0
        {
            return Err(invalid("nonzero journal traversal budgets"));
        }
        if let Some(cursor) = query.after
            && !slots.first().is_some_and(|slot| slot.fits(cursor))
        {
            return Err(invalid("initial journal cursor storage"));
        }
        let requested = match query.stop {
            Some(JournalStop::Entries(n)) => {
                usize::try_from(n.unsigned_abs()).map_err(|_| invalid("journal count width"))?
            }
            _ => usize::MAX,
        };
        for slot in slots.iter_mut() {
            slot.time_length = 0;
            slot.length = 0;
        }
        let used = if let Some(cursor) = query.after {
            slots[0].retain(cursor);
            1
        } else {
            0
        };
        Ok(Self {
            query,
            slots,
            used,
            requested,
            limits,
            deadline_ms,
            effective_deadline_ms: deadline_ms,
            state: CallerJournalTraversalState::Active,
            usage: CallerJournalTraversalUsage::default(),
        })
    }
    /// Current local state.
    pub const fn state(&self) -> CallerJournalTraversalState {
        self.state
    }
    /// Usage from accepted pages only.
    pub const fn usage(&self) -> CallerJournalTraversalUsage {
        self.usage
    }
    /// Original absolute application clock deadline, unchanged across all pages.
    pub const fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }
    pub(crate) const fn effective_deadline_ms(&self) -> u64 {
        self.effective_deadline_ms
    }
    pub(crate) fn cap_poll_context<'a>(
        &mut self,
        context: openiec61850_platform::OperationContext<'a>,
    ) -> openiec61850_platform::OperationContext<'a> {
        let context = context.with_deadline(self.effective_deadline_ms);
        self.effective_deadline_ms = context.deadline_ms();
        context
    }
    /// Retained cursors, including the original continuation when supplied.
    pub const fn history_len(&self) -> usize {
        self.used
    }
    /// Exact immutable original selectors, including the initial lower cursor and whole count.
    /// This is historical metadata, not the next wire query or a new allowance.
    pub const fn original_query(&self) -> BorrowedJournalQuery<'query> {
        self.query
    }
    /// Last cursor from a fully admitted nonempty response, never the initial lower cursor alone.
    /// Retained metadata survives local cancellation/completion and does not certify remote history.
    pub fn accepted_cursor(&self) -> Option<BorrowedJournalCursor<'_>> {
        if self.usage.entries == 0 {
            None
        } else {
            self.used
                .checked_sub(1)
                .and_then(|i| self.slots[i].cursor())
        }
    }
    pub(crate) fn first_accepted_cursor(&self) -> Option<BorrowedJournalCursor<'_>> {
        if self.usage.entries == 0 {
            return None;
        }
        self.slots
            .get(usize::from(self.query.after.is_some()))?
            .cursor()
    }
    /// Move retained cursor owners into a fresh slot bank without copying bytes.
    /// Returns the old bank holding unused replacement slots; query, cursor order,
    /// usage, deadline and configured budgets are unchanged.
    /// # Errors
    /// Inactive traversal, empty/too-small bank or populated replacement slots.
    /// Failure returns the supplied bank unchanged and preserves both banks.
    pub fn replace_history_slots(
        &mut self,
        slots: &'slots mut [CallerJournalCursorSlot<'memory>],
    ) -> Result<
        &'slots mut [CallerJournalCursorSlot<'memory>],
        &'slots mut [CallerJournalCursorSlot<'memory>],
    > {
        if self.state != CallerJournalTraversalState::Active
            || slots.is_empty()
            || slots.len() < self.used
            || slots
                .iter()
                .any(|slot| slot.length != 0 || slot.time_length != 0)
        {
            return Err(slots);
        }
        for (old, new) in self.slots[..self.used].iter_mut().zip(slots.iter_mut()) {
            core::mem::swap(old, new);
        }
        Ok(core::mem::replace(&mut self.slots, slots))
    }
    /// Replace one unused cursor buffer, returning its unchanged original bytes.
    /// Retained history cannot be modified; no query budgets are increased.
    /// # Errors
    /// Inactive traversal, retained/missing slot or empty buffer; returns input unchanged.
    pub fn replace_cursor_storage(
        &mut self,
        index: usize,
        bytes: &'memory mut [u8],
    ) -> Result<&'memory mut [u8], &'memory mut [u8]> {
        if self.state != CallerJournalTraversalState::Active
            || index < self.used
            || index >= self.slots.len()
            || bytes.is_empty()
        {
            return Err(bytes);
        }
        Ok(core::mem::replace(&mut self.slots[index].bytes, bytes))
    }
    /// Cancel locally without changing retained cursors or the transport.
    pub fn cancel(&mut self) {
        if self.state == CallerJournalTraversalState::Active {
            self.state = CallerJournalTraversalState::Cancelled;
        }
    }
    /// Only the retained caller owner can reactivate the identical cancelled traversal.
    /// No counters, selectors, cursor bytes or deadline are reset.
    pub(crate) fn resume_retained(&mut self) {
        if self.state == CallerJournalTraversalState::Cancelled {
            self.state = CallerJournalTraversalState::Active;
        }
    }
    /// Recover original slots and their retained metadata without clearing bytes.
    pub fn into_slots(self) -> &'slots mut [CallerJournalCursorSlot<'memory>] {
        self.slots
    }
    /// Current request, preserving the original range/filter and remaining signed count.
    /// # Errors
    /// Complete/cancelled traversal, expired original deadline or unrepresentable count.
    pub fn query(&self, now_ms: u64) -> Result<BorrowedJournalQuery<'_>, Error> {
        self.active(now_ms)?;
        let stop = match self.query.stop {
            Some(JournalStop::Entries(n)) => {
                let remaining = i64::try_from(self.requested - self.usage.entries)
                    .map_err(|_| invalid("journal count width"))?;
                let signed = if n < 0 { -remaining } else { remaining };
                Some(JournalStop::Entries(
                    i32::try_from(signed).map_err(|_| invalid("journal count width"))?,
                ))
            }
            other => other,
        };
        Ok(BorrowedJournalQuery {
            stop,
            after: self
                .used
                .checked_sub(1)
                .and_then(|i| self.slots[i].cursor()),
            ..self.query
        })
    }
    /// Encode the current request; admission retries do not change usage/history.
    /// # Errors
    /// Inactive/expired traversal, codec validation or insufficient output.
    pub fn encode_request(&self, id: u32, now_ms: u64, output: &mut [u8]) -> Result<usize, Error> {
        encode_read_journal_into(id, self.query(now_ms)?, self.limits.page, output)
    }
    /// Fully validate and atomically account a response, exposing entries borrowed from input.
    /// Every Result error preserves state/counters and all cursor bytes/metadata. Expected ID
    /// must come from the outstanding caller operation; this helper does not retire that operation.
    /// # Errors
    /// Inactive/expired query, wrong ID, malformed page, exhausted whole-query budgets,
    /// duplicate/cycling cursors or insufficient history slots/bytes.
    pub fn accept_response<'page>(
        &mut self,
        expected_id: u32,
        now_ms: u64,
        input: &'page [u8],
    ) -> Result<BorrowedJournalPage<'page>, Error> {
        let page = self.response_page(expected_id, now_ms, input)?;
        let plan = self.plan_page(now_ms, page)?;
        self.commit_page(page, plan);
        Ok(page)
    }
    /// Validate complete page admission without changing history or counters.
    /// Use before retiring a transport operation; immutable request/history can be rechecked on commit.
    /// # Errors
    /// Same page/state/quota/storage errors as `accept_response`.
    pub fn validate_response<'page>(
        &self,
        expected_id: u32,
        now_ms: u64,
        input: &'page [u8],
    ) -> Result<BorrowedJournalPage<'page>, Error> {
        let page = self.response_page(expected_id, now_ms, input)?;
        self.plan_page(now_ms, page)?;
        Ok(page)
    }
    pub(crate) fn response_page<'page>(
        &self,
        expected_id: u32,
        now_ms: u64,
        input: &'page [u8],
    ) -> Result<BorrowedJournalPage<'page>, Error> {
        self.active(now_ms)?;
        let (id, page) = decode_read_journal_borrowed(input, self.limits.page)?;
        if id != expected_id {
            return Err(invalid("journal response invoke ID"));
        }
        Ok(page)
    }
    pub(crate) const fn page_limits(&self) -> JournalLimits {
        self.limits.page
    }
    pub(crate) fn plan_response(
        &self,
        expected_id: u32,
        now_ms: u64,
        input: &[u8],
    ) -> Result<JournalPagePlan, Error> {
        self.plan_page(now_ms, self.response_page(expected_id, now_ms, input)?)
    }
    // The runner may retire its invocation between planning and committing, but
    // the page bytes and the traversal must remain the same.
    pub(crate) fn commit_page(
        &mut self,
        page: BorrowedJournalPage<'_>,
        JournalPagePlan {
            usage,
            end,
            complete,
        }: JournalPagePlan,
    ) {
        for (slot, cursor) in self.slots[self.used..end]
            .iter_mut()
            .zip(page.entries.cursors())
        {
            slot.retain(cursor);
        }
        self.used = end;
        self.usage = usage;
        if complete {
            self.state = CallerJournalTraversalState::Complete;
        }
    }
    pub(crate) fn plan_page(
        &self,
        now_ms: u64,
        page: BorrowedJournalPage<'_>,
    ) -> Result<JournalPagePlan, Error> {
        // A small stack block lets each earlier wire cursor serve several comparisons.
        const BLOCK: usize = 8;
        self.active(now_ms)?;
        let mut usage = self.usage;
        usage.pages = add(
            usage.pages,
            1,
            self.limits.max_pages,
            "journal traversal pages",
        )?;
        usage.entries = add(
            usage.entries,
            page.entries.len(),
            self.limits.max_entries.min(self.requested),
            "journal traversal entries",
        )?;
        usage.bytes = add(
            usage.bytes,
            page.encoded_size,
            self.limits.max_bytes,
            "journal traversal bytes",
        )?;
        let complete = !page.more_follows || usage.entries == self.requested;
        if !complete
            && (usage.pages == self.limits.max_pages
                || usage.entries == self.limits.max_entries
                || usage.bytes == self.limits.max_bytes)
        {
            return Err(invalid("journal continuation exceeds remaining budget"));
        }
        let end = self
            .used
            .checked_add(page.entries.len())
            .filter(|end| *end <= self.slots.len())
            .ok_or(invalid("journal cursor slots"))?;
        // Each entry is compared with all retained cursors and its page prefix.
        // Reserve the full cost before rescanning any of the encoded entries.
        usage.cursor_comparisons =
            (self.used..end).try_fold(usage.cursor_comparisons, |used, comparisons| {
                add(
                    used,
                    comparisons,
                    self.limits.max_cursor_comparisons,
                    "journal cursor comparisons",
                )
            })?;
        // The logical comparison budget is independent of the block width.
        let mut block = [BorrowedJournalCursor {
            time: &[],
            entry_id: &[],
        }; BLOCK];
        let mut cursors = page.entries.cursors();
        for offset in (0..page.entries.len()).step_by(BLOCK) {
            let count = (page.entries.len() - offset).min(BLOCK);
            let current = &mut block[..count];
            let first = self.used + offset;
            for ((slot, cursor), storage) in current
                .iter_mut()
                .zip(cursors.by_ref())
                .zip(&self.slots[first..first + count])
            {
                if !storage.fits(cursor) {
                    return Err(invalid("journal cursor bytes"));
                }
                *slot = cursor;
            }
            for prior in self.slots[..self.used]
                .iter()
                .filter_map(CallerJournalCursorSlot::cursor)
                .chain(page.entries.cursors().take(offset))
            {
                if current.contains(&prior) {
                    return Err(invalid("duplicate journal cursor"));
                }
            }
            for (index, cursor) in current.iter().enumerate() {
                if current[..index].contains(cursor) {
                    return Err(invalid("duplicate journal cursor"));
                }
            }
        }
        Ok(JournalPagePlan {
            usage,
            end,
            complete,
        })
    }
    fn active(&self, now_ms: u64) -> Result<(), Error> {
        if self.state != CallerJournalTraversalState::Active {
            return Err(invalid("active journal traversal"));
        }
        if now_ms >= self.effective_deadline_ms {
            return Err(invalid("journal traversal deadline"));
        }
        Ok(())
    }
}
fn invalid(message: &'static str) -> Error {
    Error::MissingField(message)
}
fn add(
    value: usize,
    amount: usize,
    maximum: usize,
    resource: &'static str,
) -> Result<usize, Error> {
    value
        .checked_add(amount)
        .filter(|value| *value <= maximum)
        .ok_or(Error::ResourceLimitExceeded {
            resource,
            limit: maximum,
        })
}
