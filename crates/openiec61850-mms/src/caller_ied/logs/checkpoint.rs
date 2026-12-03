//! Borrow-only original caller query/cursor metadata, with no cross-association admission.
use super::{CallerLogQuery, CallerLogQueryRecovery};
use crate::{
    journal::{
        BorrowedJournalCursor, BorrowedJournalQuery, BorrowedLogHistorySnapshot,
        LogHistoryAssessment, LogHistoryReason, LogHistoryStatus, supports_recovery_selectors,
    },
    variable_access::ObjectName,
};

/// Readonly metadata from the latest fully accepted nonempty page. It borrows the original
/// query/history and cannot outlive their owners or coexist with their mutation in safe Rust.
/// No partial entries, association token or gap-free source proof is exposed.
/// Mutation cannot invalidate a still-used checkpoint:
/// ```compile_fail
/// use core::convert::Infallible;
/// use openiec61850_mms::caller_ied::logs::CallerLogQuery;
/// fn cannot_advance(q: &mut CallerLogQuery<'_, '_, '_, '_, '_, '_, '_, '_, '_>) {
///     let checkpoint = q.checkpoint().unwrap();
///     q.advance::<Infallible>(1).unwrap();
///     let _ = checkpoint.cursor();
/// }
/// ```
#[derive(Clone, Copy)]
pub struct CallerLogQueryCheckpoint<'a> {
    query: BorrowedJournalQuery<'a>,
    cursor: BorrowedJournalCursor<'a>,
    recovery: CallerLogQueryRecovery,
    entry_start_verified: bool,
}
impl<'a> CallerLogQueryCheckpoint<'a> {
    /// Original selectors, not a resumed query or remaining per-association count.
    pub const fn original_query(&self) -> BorrowedJournalQuery<'a> {
        self.query
    }
    /// Last accepted opaque time/ID pair.
    pub const fn cursor(&self) -> BorrowedJournalCursor<'a> {
        self.cursor
    }
    /// Original deadline, accepted usage and admitted-request accounting at capture.
    pub const fn recovery(&self) -> CallerLogQueryRecovery {
        self.recovery
    }
    /// Check external metadata applicability to this exact journal/cursor and supported
    /// forward query. Filters and inclusive time starts require the ordinary retained-anchor
    /// profile. Uses the shared history evaluator without allocation or I/O.
    /// Association/source authentication remains external; a positive assessment grants no
    /// ability to attach used traversal storage to a new client or publish partial entries.
    pub fn assess_history(
        &self,
        snapshot: Option<BorrowedLogHistorySnapshot<'_>>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> LogHistoryAssessment {
        let unknown = |reason| LogHistoryAssessment {
            status: LogHistoryStatus::Unverifiable,
            reason,
        };
        let Some(snapshot) = snapshot else {
            return unknown(LogHistoryReason::NoEvidence);
        };
        if !supports_recovery_selectors(
            snapshot.profile,
            self.query.start,
            self.query.stop,
            !self.query.variables.is_empty(),
            self.query.after.is_some(),
        ) || matches!(self.query.name, ObjectName::AssociationSpecific(_))
        {
            return LogHistoryAssessment {
                status: LogHistoryStatus::Unsupported,
                reason: LogHistoryReason::QueryUnsupported,
            };
        }
        if let Err(error) = snapshot.validate(now_ms, maximum_age_ms) {
            return error;
        }
        if matches!(
            self.query.start,
            Some(crate::journal::JournalStart::Entry(_))
        ) && !self.entry_start_verified
        {
            return unknown(LogHistoryReason::ContextChanged);
        }
        if snapshot.journal != self.query.name || snapshot.cursor != self.cursor {
            return unknown(LogHistoryReason::ContextChanged);
        }
        if snapshot.anchor_position.is_none() {
            return unknown(LogHistoryReason::AnchorAbsent);
        }
        snapshot.assess_resume(Some(snapshot), now_ms, maximum_age_ms)
    }
}
impl CallerLogQuery<'_, '_, '_, '_, '_, '_, '_, '_, '_> {
    /// Capture borrowed metadata from a fully accepted page, including after local failure.
    /// No initial request cursor alone creates a checkpoint. This does not detach/rebind owners.
    pub fn checkpoint(&self) -> Option<CallerLogQueryCheckpoint<'_>> {
        self.traversal
            .accepted_cursor()
            .map(|cursor| CallerLogQueryCheckpoint {
                query: self.traversal.original_query(),
                cursor,
                recovery: self.recovery(),
                entry_start_verified: self.recovery_entry_start().is_some_and(|start| {
                    self.traversal
                        .first_accepted_cursor()
                        .is_some_and(|cursor| cursor.entry_id == start)
                }),
            })
    }
}
