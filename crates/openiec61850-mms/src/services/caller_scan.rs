//! Caller-owned whole GetNameList observation, using the shared borrowed codec.
use super::{
    BorrowedNameListResponse, GetNameListRequest, NameListLimits, ObjectClass, ObjectScope,
    ServiceError, decode_get_name_list_response_borrowed_with_limits,
};
/// Identifier storage index. Only the scan writes offsets/lengths; no receive pointers are retained.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CallerNameListSlot {
    offset: usize,
    length: usize,
}
impl CallerNameListSlot {
    /// Unused slot; constructor does not write caller storage.
    pub const EMPTY: Self = Self {
        offset: 0,
        length: 0,
    };
}
/// Whole-scan policy, independent of per-page codec limits. No limits are silently clamped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerNameListScanLimits {
    /// Maximum accepted pages; a continuing final permitted page is rejected atomically.
    pub max_pages: usize,
    /// Maximum stored identifiers; storage must cover this declared limit.
    pub max_identifiers: usize,
    /// Maximum total copied identifier bytes; storage must cover this declared limit.
    pub max_name_bytes: usize,
    /// Maximum cumulative exact duplicate comparisons on accepted pages.
    /// Validation retries repeat the work without consuming this accepted-page accounting.
    pub max_name_comparisons: usize,
    /// Per-page identifier/length quotas.
    pub page: NameListLimits,
}
impl Default for CallerNameListScanLimits {
    fn default() -> Self {
        Self {
            max_pages: 256,
            max_identifiers: 4096,
            max_name_bytes: 1024 * 1024,
            max_name_comparisons: 16 * 1024 * 1024,
            page: NameListLimits::default(),
        }
    }
}
/// Local traversal state, never a remote snapshot/version assertion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerNameListScanState {
    /// May request/accept the next page before the original deadline.
    Active,
    /// Final page committed; exact stored names are available.
    Complete,
    /// Explicit cancellation/terminal association discarded partial names.
    Cancelled,
}
/// Accepted pages, stored names/bytes and bounded duplicate comparison work.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CallerNameListScanUsage {
    /// Accepted pages only.
    pub pages: usize,
    /// Stored identifiers.
    pub identifiers: usize,
    /// Copied identifier bytes.
    pub name_bytes: usize,
    /// Exact identifier comparisons on accepted pages only.
    pub name_comparisons: usize,
}
/// Scoped full traversal in caller slots/bytes. The scope borrows query storage; names
/// and continuation are copied out of the receive buffer. No allocation or I/O.
/// Duplicate/progress/storage/quota failures preserve state and all supplied storage.
/// The peer supplies no version token, so completion observes several pages and cannot
/// detect every concurrent directory insertion/deletion or prove a remote atomic snapshot.
pub struct CallerNameListScan<'query, 'memory> {
    class: ObjectClass,
    scope: ObjectScope<'query>,
    limits: CallerNameListScanLimits,
    deadline: u64,
    slots: &'memory mut [CallerNameListSlot],
    bytes: &'memory mut [u8],
    usage: CallerNameListScanUsage,
    state: CallerNameListScanState,
}
impl<'q, 'm> CallerNameListScan<'q, 'm> {
    /// Build a fresh scan without writing caller storage. All policy limits must be
    /// nonzero and declared name/byte maxima must fit the supplied slots/bytes.
    /// Scope/class encoding is validated when the shared client queues the first page.
    /// # Errors
    /// Zero limits or insufficient declared aggregate storage capacity.
    pub fn new(
        class: ObjectClass,
        scope: ObjectScope<'q>,
        limits: CallerNameListScanLimits,
        deadline: u64,
        slots: &'m mut [CallerNameListSlot],
        bytes: &'m mut [u8],
    ) -> Result<Self, ServiceError> {
        if limits.max_pages == 0
            || limits.max_identifiers == 0
            || limits.max_name_bytes == 0
            || limits.max_name_comparisons == 0
            || limits.page.max_identifiers == 0
            || limits.page.max_identifier_length == 0
        {
            return Err(ServiceError::MissingField(
                "nonzero caller name-scan limits",
            ));
        }
        if limits.max_identifiers > slots.len() {
            return Err(limit("caller name slots", slots.len()));
        }
        if limits.max_name_bytes > bytes.len() {
            return Err(limit("caller name bytes", bytes.len()));
        }
        Ok(Self {
            class,
            scope,
            limits,
            deadline,
            slots,
            bytes,
            usage: CallerNameListScanUsage::default(),
            state: CallerNameListScanState::Active,
        })
    }
    /// Current local state.
    pub const fn state(&self) -> CallerNameListScanState {
        self.state
    }
    /// Accepted aggregate usage. Rejected pages do not change this metadata.
    pub const fn usage(&self) -> CallerNameListScanUsage {
        self.usage
    }
    /// Original absolute deadline.
    pub const fn deadline_ms(&self) -> u64 {
        self.deadline
    }
    /// Start a new observation in the same storage after completion or cancellation.
    /// The scope and quotas remain unchanged; old names and continuation become inaccessible.
    /// Raw bytes are not zeroized. Retire any outstanding client operation before rebinding;
    /// this local reset neither cancels a wire request nor resets its invoke-ID policy.
    /// # Errors
    /// Active scan or a new absolute deadline that has already elapsed. Failure changes nothing.
    pub fn restart(&mut self, now: u64, deadline: u64) -> Result<(), ServiceError> {
        if self.state == CallerNameListScanState::Active || deadline <= now {
            return Err(ServiceError::MissingField(
                "terminal scan and future deadline",
            ));
        }
        self.reset_observation(deadline);
        Ok(())
    }
    pub(crate) fn reset_observation(&mut self, deadline: u64) {
        self.deadline = deadline;
        self.usage = CallerNameListScanUsage::default();
        self.state = CallerNameListScanState::Active;
    }
    /// Original object class, unchanged after completion/cancellation.
    pub const fn object_class(&self) -> ObjectClass {
        self.class
    }
    /// Original query scope, unchanged after completion/cancellation.
    pub const fn object_scope(&self) -> ObjectScope<'q> {
        self.scope
    }
    /// Original whole-query policy.
    pub const fn limits(&self) -> CallerNameListScanLimits {
        self.limits
    }
    /// Original per-page decode policy.
    pub const fn page_limits(&self) -> NameListLimits {
        self.limits.page
    }
    /// Next exact-marker request. No lexical sorting or implicit retries are imposed.
    /// # Errors
    /// Completed/cancelled scan or original deadline reached.
    pub fn request(&self, now: u64) -> Result<GetNameListRequest<'_>, ServiceError> {
        if self.state != CallerNameListScanState::Active || now >= self.deadline {
            return Err(ServiceError::MissingField(
                "active unexpired caller name scan",
            ));
        }
        let marker = if self.usage.pages == 0 {
            None
        } else {
            Some(self.name(self.usage.identifiers - 1))
        };
        Ok(GetNameListRequest {
            object_class: self.class,
            object_scope: self.scope,
            continue_after: marker,
        })
    }
    fn name(&self, index: usize) -> &[u8] {
        let slot = self.slots[index];
        &self.bytes[slot.offset..slot.offset + slot.length]
    }
    /// Stored name after full completion, borrowing caller memory. No partial-name accessor.
    /// # Errors
    /// Incomplete/cancelled scan or out-of-range identifier index.
    pub fn identifier(&self, index: usize) -> Result<&[u8], ServiceError> {
        if self.state != CallerNameListScanState::Complete || index >= self.usage.identifiers {
            return Err(ServiceError::MissingField(
                "completed caller name-scan identifier",
            ));
        }
        Ok(self.name(index))
    }
    /// Cancel unfinished state; completed results remain readable. No wire operation is cancelled.
    /// Retained raw storage is not zeroized; discarded offsets/names are no longer exposed.
    pub fn cancel(&mut self) {
        if self.state == CallerNameListScanState::Active {
            self.state = CallerNameListScanState::Cancelled;
            self.usage = CallerNameListScanUsage::default();
        }
    }
    /// Fully preflight correlation/codec/progress/duplicate and aggregate bounds, without writes.
    /// # Errors
    /// Invalid state/deadline/ID, malformed page, empty/repeated names or bounded resource failure.
    pub fn validate_response(&self, id: u32, now: u64, bytes: &[u8]) -> Result<(), ServiceError> {
        self.plan_response(id, now, bytes).map(|_| ())
    }
    fn response_page<'page>(
        &self,
        id: u32,
        now: u64,
        bytes: &'page [u8],
    ) -> Result<BorrowedNameListResponse<'page>, ServiceError> {
        self.request(now)?;
        let (actual, page) =
            decode_get_name_list_response_borrowed_with_limits(bytes, self.limits.page)?;
        if actual != id {
            return Err(ServiceError::MissingField("original name-scan invoke ID"));
        }
        Ok(page)
    }
    /// Atomically accept one correlated page through the shared codec. No receive pointers retained.
    /// # Errors
    /// Same preflight failures as validate_response; all memory/metadata remain unchanged.
    pub fn accept_response(&mut self, id: u32, now: u64, bytes: &[u8]) -> Result<(), ServiceError> {
        let page = self.response_page(id, now, bytes)?;
        let usage = self.validate_page(now, page)?;
        self.commit_page(page, usage);
        Ok(())
    }
    pub(crate) fn plan_response(
        &self,
        id: u32,
        now: u64,
        bytes: &[u8],
    ) -> Result<CallerNameListScanUsage, ServiceError> {
        self.validate_page(now, self.response_page(id, now, bytes)?)
    }
    // The runner may retire the invocation between planning and committing.
    // No change to the scan or page bytes is allowed in between.
    pub(crate) fn commit_page(
        &mut self,
        page: BorrowedNameListResponse<'_>,
        usage: CallerNameListScanUsage,
    ) {
        let mut offset = self.usage.name_bytes;
        for (index, name) in page.identifiers.iter().enumerate() {
            self.bytes[offset..offset + name.len()].copy_from_slice(name);
            self.slots[self.usage.identifiers + index] = CallerNameListSlot {
                offset,
                length: name.len(),
            };
            offset += name.len();
        }
        self.usage = usage;
        if !page.more_follows {
            self.state = CallerNameListScanState::Complete;
        }
    }
    pub(crate) fn validate_page(
        &self,
        now: u64,
        page: BorrowedNameListResponse<'_>,
    ) -> Result<CallerNameListScanUsage, ServiceError> {
        self.request(now)?;
        if page.more_follows && page.identifiers.is_empty() {
            return Err(ServiceError::MissingField("progressing caller name page"));
        }
        let mut usage = self.usage;
        usage.pages = usage
            .pages
            .checked_add(1)
            .filter(|count| *count <= self.limits.max_pages)
            .ok_or_else(|| limit("whole name-scan pages", self.limits.max_pages))?;
        if page.more_follows && usage.pages == self.limits.max_pages {
            return Err(limit("whole name-scan pages", self.limits.max_pages));
        }
        usage.identifiers = usage
            .identifiers
            .checked_add(page.identifiers.len())
            .filter(|count| *count <= self.limits.max_identifiers)
            .ok_or_else(|| limit("whole name-scan identifiers", self.limits.max_identifiers))?;
        for (index, name) in page.identifiers.iter().enumerate() {
            if name.is_empty() {
                return Err(ServiceError::InvalidIdentifier);
            }
            usage.name_bytes = usage
                .name_bytes
                .checked_add(name.len())
                .filter(|count| *count <= self.limits.max_name_bytes)
                .ok_or_else(|| limit("whole name-scan bytes", self.limits.max_name_bytes))?;
            for other in (0..self.usage.identifiers)
                .map(|index| self.name(index))
                .chain(page.identifiers.iter().take(index))
            {
                usage.name_comparisons = usage
                    .name_comparisons
                    .checked_add(1)
                    .filter(|count| *count <= self.limits.max_name_comparisons)
                    .ok_or_else(|| {
                        limit(
                            "whole name-scan comparisons",
                            self.limits.max_name_comparisons,
                        )
                    })?;
                if name == other {
                    return Err(ServiceError::MissingField(
                        "duplicate/cycling caller name scan",
                    ));
                }
            }
        }
        Ok(usage)
    }
}
fn limit(resource: &'static str, limit: usize) -> ServiceError {
    ServiceError::ResourceLimitExceeded { resource, limit }
}
