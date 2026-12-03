//! Explicit trusted application permission for immutable caller journal pages.
use super::{BorrowedJournalCursor, BorrowedJournalEntry, Error, LogHistoryProfile};
use crate::journal::BorrowedJournalQuery;
use crate::variable_access::ObjectName;

/// Complete preflighted page request. Bind authenticated association context in the policy.
#[derive(Clone, Copy, Debug)]
pub struct CallerJournalReadAccess<'a> {
    /// Exact requested name, range, filters and continuation cursor.
    pub query: BorrowedJournalQuery<'a>,
    /// Number of records in this response after page quotas.
    pub entries: usize,
    /// Whether another page is available under the local selection policy.
    pub more_follows: bool,
    /// Complete preflighted response bytes, including invoke ID envelope.
    pub encoded_size: usize,
}
/// One retained record selected for this page, before publication.
#[derive(Clone, Copy, Debug)]
pub struct CallerJournalEntryAccess<'a> {
    /// Original query including variable filters; permission must cover the emitted selection.
    pub query: BorrowedJournalQuery<'a>,
    /// Position in response order, including reverse traversal.
    pub index: usize,
    /// Position in retained append order.
    pub retained_index: usize,
    /// Application clock key associated with this record.
    pub time_key: u64,
    /// Complete retained record for trusted policy inspection. Variable filters still determine
    /// emitted variables; fields excluded by the query are not automatically authorized.
    pub entry: BorrowedJournalEntry<'a>,
}
/// Aggregate authorization context for a snapshot of the entire retained window.
#[derive(Clone, Copy, Debug)]
pub struct CallerJournalHistoryAccess<'a> {
    /// Exact journal scope and name.
    pub journal: ObjectName<'a>,
    /// Requested anchor, whether retained or absent.
    pub cursor: BorrowedJournalCursor<'a>,
    /// Requested history contract.
    pub profile: LogHistoryProfile,
    /// Number of retained records whose positions the snapshot describes.
    pub retained_entries: usize,
}
/// Aggregate and per-entry permission for immutable journal data or history metadata.
/// Defaults deny. Callbacks follow complete query/page/output preflight; both must permit.
/// No authenticated principal is inferred from journal names. Side effects of the clock converter
/// and policy callbacks are not rolled back; retained records/output remain atomic on Result errors.
pub trait CallerJournalAccessPolicy {
    /// Permit the entire query/page, including empty responses and continuation metadata.
    fn authorize_read(&mut self, _request: CallerJournalReadAccess<'_>) -> bool {
        false
    }
    /// Permit one selected record in emitted order. Denial rejects the entire page, without
    /// skipping records or changing cursor/pagination semantics.
    fn authorize_entry(&mut self, _request: CallerJournalEntryAccess<'_>) -> bool {
        false
    }
    /// Permit history metadata for the whole retention window, including an empty store.
    /// Each retained entry must also pass `authorize_entry` for an unfiltered forward view.
    fn authorize_history(&mut self, _request: CallerJournalHistoryAccess<'_>) -> bool {
        false
    }
    /// Check the asserted source identity and history namespace before exposing positions.
    /// Bind the authenticated principal in the policy and compare these bytes against its
    /// trusted source metadata. The default delegates to the existing aggregate policy.
    fn authorize_history_source(
        &mut self,
        request: CallerJournalHistoryAccess<'_>,
        _source: &[u8],
        _history: &[u8],
    ) -> bool {
        self.authorize_history(request)
    }
}
/// Explicit denying policy for protected journal reads.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallerJournalDenyAll;
impl CallerJournalAccessPolicy for CallerJournalDenyAll {}

/// Protected journal read failure; no normative MMS error mapping is inferred.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerJournalAccessError {
    /// Query, selection, codec, quota or output preflight failed.
    Validation(Error),
    /// Whole-history/aggregate denial (`None`) or selected response entry denial (`Some(index)`).
    AccessDenied {
        /// Response position; absent for aggregate denial.
        index: Option<usize>,
    },
}
impl From<Error> for CallerJournalAccessError {
    fn from(error: Error) -> Self {
        Self::Validation(error)
    }
}
impl core::fmt::Display for CallerJournalAccessError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Validation(error) => error.fmt(f),
            Self::AccessDenied { index: None } => f.write_str("journal read access denied"),
            Self::AccessDenied { index: Some(index) } => {
                write!(f, "journal entry {index} access denied")
            }
        }
    }
}
impl core::error::Error for CallerJournalAccessError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Validation(error) => Some(error),
            Self::AccessDenied { .. } => None,
        }
    }
}
