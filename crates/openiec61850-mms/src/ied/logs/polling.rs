//! Bounded association-owned ReadJournal traversal without waiting.
use super::LogQueryLimits;
use crate::ied::ClientIdentity as Arc;
use crate::{
    client::{MmsClientEvent, MmsClientState, ServiceResult},
    ied::{IedClient, blocking::IedError},
    journal::{
        JournalCursor, JournalEntry, JournalName, JournalPage, JournalQuery, JournalStart,
        JournalStop,
    },
    variable_access::{ObjectName, information_report::OwnedInformationReport},
};
use alloc::vec::Vec;
use core::marker::PhantomData;
use openiec61850_platform::{ByteStream, OperationContext};
mod checkpoint;
pub use checkpoint::LogQueryCheckpoint;
mod recovery;
use super::history::OwnedLogHistoryAnchor;
pub use recovery::{
    LogQueryHistoryEvidence, LogQueryHistoryStage, LogQueryRecoveryState, LogQueryResumeError,
    LogRecoveredQuery,
};

/// One nonblocking log traversal turn.
pub enum LogQueryEvent {
    /// No transport progress is available.
    WouldBlock,
    /// Transport or one page advanced; entries remain private.
    Progress,
    /// Forward to the application's bounded report handler.
    InformationReport(OwnedInformationReport),
    /// Complete owned result, emitted once; not an atomic changing-log snapshot.
    Complete(Vec<JournalEntry>),
}
/// Read-only lifecycle; failures never publish partial entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogQueryOutcome {
    /// Original traversal still active.
    InProgress,
    /// Complete validated result emitted once.
    Confirmed,
    /// Peer, quota, protocol, transport or operation-stop failure.
    Failed,
    /// Explicit abandonment on the original client.
    Abandoned,
}
/// Detached progress from fully admitted pages, not a coherent changing-log snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogQueryRecovery {
    /// Original page identity.
    pub initial_invoke_id: u32,
    /// Last admitted page request identity.
    pub invoke_id: u32,
    /// Unchanged absolute deadline.
    pub deadline_ms: u64,
    /// Page requests admitted locally, including an unanswered final request.
    pub requested_pages: usize,
    /// Fully validated pages admitted before failure/completion.
    pub accepted_pages: usize,
    /// Entries from fully admitted pages; these do not expose a partial result.
    pub accepted_entries: usize,
    /// Complete encoded bytes of fully admitted pages.
    pub accepted_bytes: usize,
    /// Current/terminal lifecycle.
    pub outcome: LogQueryOutcome,
}

#[derive(Clone)]
enum Start {
    Time(Vec<u8>),
    Entry(Vec<u8>),
}
#[derive(Clone)]
enum Stop {
    Time(Vec<u8>),
    Entries(i32),
}
/// Owned query, original association and deadline, and whole-query budgets.
/// Exclusively drive this continuation until terminal. Abandon unfinished state
/// on its original client before dropping it, or destroy that client; Drop alone
/// cannot cancel a queued request.
pub struct LogQueryContinuation<E> {
    identity: Arc<()>,
    association: Arc<()>,
    initial_id: u32,
    invoke_id: u32,
    deadline: u64,
    limits: LogQueryLimits,
    name: JournalName,
    start: Option<Start>,
    stop: Option<Stop>,
    variables: Vec<Vec<u8>>,
    initial_cursor: Option<JournalCursor>,
    accepted_cursor: Option<JournalCursor>,
    // Sorted cursor indexes into entries; retained entries keep the same append order.
    seen: Vec<usize>,
    entries: Vec<JournalEntry>,
    pages: usize,
    bytes: usize,
    requested: usize,
    terminal: bool,
    error: PhantomData<E>,
    accepted_pages: usize,
    accepted_entries: usize,
    accepted_bytes: usize,
    outcome: LogQueryOutcome,
    retain_recovery: bool,
    clock_floor_ms: u64,
    history: Option<OwnedLogHistoryAnchor>,
}
impl<S: ByteStream> IedClient<S> {
    /// Validate and queue the first page without I/O, owning all borrowed selectors.
    /// Signed entry counts apply to the whole query, retaining their direction.
    /// # Errors
    /// Zero aggregate limits, suspended control, invalid query or queue failure.
    pub fn begin_query_log(
        &mut self,
        query: JournalQuery<'_>,
        limits: LogQueryLimits,
        deadline_ms: u64,
    ) -> Result<LogQueryContinuation<S::Error>, IedError<S::Error>> {
        if limits.max_pages == 0
            || limits.max_entries == 0
            || limits.max_bytes == 0
            || self.has_suspended_control()
        {
            return Err(IedError::Invalid("invalid log limits or suspended control"));
        }
        self.mms_mut().preflight_read_journal(query, limits.page)?;
        let copy = |value: &[u8]| checkpoint::copy_octets(value).map_err(IedError::Invalid);
        let name = match query.name {
            ObjectName::VmdSpecific(v) => JournalName::Vmd(copy(v)?),
            ObjectName::DomainSpecific { domain_id, item_id } => {
                JournalName::Domain(copy(domain_id)?, copy(item_id)?)
            }
            ObjectName::AssociationSpecific(v) => JournalName::Association(copy(v)?),
        };
        let requested = match query.stop {
            Some(JournalStop::Entries(count)) => {
                usize::try_from(count.unsigned_abs()).unwrap_or(usize::MAX)
            }
            _ => usize::MAX,
        };
        let start = match query.start {
            Some(JournalStart::Time(value)) => Some(Start::Time(copy(value)?)),
            Some(JournalStart::Entry(value)) => Some(Start::Entry(copy(value)?)),
            None => None,
        };
        let stop = match query.stop {
            Some(JournalStop::Time(value)) => Some(Stop::Time(copy(value)?)),
            Some(JournalStop::Entries(count)) => Some(Stop::Entries(count)),
            None => None,
        };
        let mut variables = Vec::new();
        variables
            .try_reserve_exact(query.variables.len())
            .map_err(|_| IedError::Invalid("journal filter allocation failed"))?;
        for value in query.variables {
            variables.push(copy(value)?);
        }
        let initial_cursor = query
            .after
            .map(checkpoint::copy_cursor)
            .transpose()
            .map_err(IedError::Invalid)?;
        let invoke_id = self
            .mms_mut()
            .read_journal(query, limits.page, deadline_ms)?;
        Ok(LogQueryContinuation {
            identity: self.control_identity.clone(),
            association: self.client.identity.clone(),
            initial_id: invoke_id,
            invoke_id,
            deadline: deadline_ms,
            limits,
            name,
            start,
            stop,
            variables,
            initial_cursor,
            accepted_cursor: None,
            seen: Vec::new(),
            entries: Vec::new(),
            pages: 1,
            bytes: 0,
            requested,
            terminal: false,
            error: PhantomData,
            accepted_pages: 0,
            accepted_entries: 0,
            accepted_bytes: 0,
            outcome: LogQueryOutcome::InProgress,
            retain_recovery: false,
            clock_floor_ms: 0,
            history: None,
        })
    }
}
impl<E> LogQueryContinuation<E> {
    /// Original request ID; subsequent pages have their own internal IDs.
    pub fn initial_invoke_id(&self) -> u32 {
        self.initial_id
    }
    /// Requests queued, entries retained and cumulative encoded response bytes.
    pub fn progress(&self) -> (usize, usize, usize) {
        (self.pages, self.entries.len(), self.bytes)
    }
    /// Pure allocation-free metadata copy, preserved after terminal source/result destruction.
    pub const fn recovery(&self) -> LogQueryRecovery {
        LogQueryRecovery {
            initial_invoke_id: self.initial_id,
            invoke_id: self.invoke_id,
            deadline_ms: self.deadline,
            requested_pages: self.pages,
            accepted_pages: self.accepted_pages,
            accepted_entries: self.accepted_entries,
            accepted_bytes: self.accepted_bytes,
            outcome: self.outcome,
        }
    }
    fn discard(&mut self) {
        self.terminal = true;
        if !self.retain_recovery {
            self.entries.clear();
            self.seen.clear();
            self.bytes = 0;
            self.history = None;
        }
    }
    /// Dispose unfinished traversal and transport. Terminal abandonment is a no-op.
    /// # Errors
    /// Wrong original client, without modifying either association.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity)
            || !Arc::ptr_eq(&self.association, &client.client.identity)
        {
            return Err("different log client");
        }
        if !self.terminal {
            client.disconnect();
            self.retain_recovery = false;
            self.discard();
            self.outcome = LogQueryOutcome::Abandoned;
        }
        Ok(())
    }
    /// Poll once and queue at most one next page. Caller cannot extend the deadline.
    /// Quota, duplicate cursor and empty continued page failures discard all entries.
    /// Completed negative/quota responses preserve the association; cancellation,
    /// malformed wire and transport failures dispose it.
    /// Explicit recoverable mode retains private accepted pages only on supported transport
    /// loss; observed stop/protocol/quota failures remain final and never publish partial data.
    /// # Errors
    /// Identity, terminal state, peer failure, limits, cancellation or transport error.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<LogQueryEvent, IedError<E>> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity)
            || !Arc::ptr_eq(&self.association, &client.client.identity)
            || self.terminal
        {
            return Err(IedError::Invalid("wrong or completed log continuation"));
        }
        let context = context.with_deadline(self.deadline);
        let turn = if self.retain_recovery && now_ms < self.clock_floor_ms {
            match context.checkpoint() {
                Ok(()) => return Err(IedError::Invalid("log recovery clock regressed")),
                Err(error) => Err(crate::client::MmsClientError::Stopped(error)),
            }
        } else {
            client.poll(context, now_ms)
        };
        let event = match turn {
            Ok(event) => event,
            Err(error) => {
                if !recovery::is_transport_loss(&error) {
                    self.retain_recovery = false;
                } else if self.retain_recovery {
                    self.clock_floor_ms = self.clock_floor_ms.max(now_ms).max(context.now_ms());
                }
                client.disconnect();
                self.discard();
                self.outcome = LogQueryOutcome::Failed;
                return Err(error.into());
            }
        };
        let result = (|| {
            let remaining = context
                .remaining_ms()
                .map_err(crate::client::MmsClientError::Stopped)?;
            if self.retain_recovery {
                self.clock_floor_ms = now_ms.max(context.deadline_ms() - remaining);
            }
            match event {
                MmsClientEvent::WouldBlock => Ok(LogQueryEvent::WouldBlock),
                MmsClientEvent::Progress => Ok(LogQueryEvent::Progress),
                MmsClientEvent::InformationReport(report) => {
                    Ok(LogQueryEvent::InformationReport(report))
                }
                MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                    Err(IedError::Negative(result))
                }
                MmsClientEvent::Service {
                    invoke_id,
                    result: ServiceResult::Journal(page),
                } if invoke_id == self.invoke_id => self.page(client, page),
                _ => {
                    client.disconnect();
                    Err(IedError::Invalid("unexpected log response"))
                }
            }
        })();
        if result.is_err() {
            self.retain_recovery = false;
            if matches!(result, Err(IedError::Client(_))) || client.state() != MmsClientState::Ready
            {
                client.disconnect();
            }
            self.discard();
            self.outcome = LogQueryOutcome::Failed;
        }
        result
    }
    fn validate_recovery_selectors(&self, page: &JournalPage) -> Result<(), IedError<E>> {
        if self.accepted_entries == 0
            && let Some(start) = self.recovery_entry_start()
            && page
                .entries
                .first()
                .is_some_and(|entry| entry.cursor.entry_id != start)
        {
            return Err(IedError::Invalid("journal recovery start entry"));
        }
        if let Some(Start::Time(begin)) = &self.start
            && !crate::journal::recovery_times_match(
                begin,
                match &self.stop {
                    Some(Stop::Time(end)) => Some(end),
                    _ => None,
                },
                page.entries
                    .iter()
                    .map(|entry| entry.cursor.time.as_slice()),
            )
        {
            return Err(IedError::Invalid(
                "journal entry outside recovery time range",
            ));
        }
        if !self.variables.is_empty()
            && page.entries.iter().any(|entry| {
                entry.variables.is_empty()
                    || entry
                        .variables
                        .iter()
                        .any(|variable| !self.variables.contains(&variable.tag))
            })
        {
            return Err(IedError::Invalid(
                "journal entry does not match recovery filter",
            ));
        }
        Ok(())
    }

    fn recovery_entry_start(&self) -> Option<&[u8]> {
        let Some(Start::Entry(id)) = &self.start else {
            return None;
        };
        let stop = match &self.stop {
            Some(Stop::Entries(n)) => Some(JournalStop::Entries(*n)),
            Some(Stop::Time(time)) => Some(JournalStop::Time(time)),
            None => None,
        };
        crate::journal::entry_start_recovery_id(
            Some(JournalStart::Entry(id)),
            stop,
            self.initial_cursor.is_some(),
        )
    }
    fn page<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        page: JournalPage,
    ) -> Result<LogQueryEvent, IedError<E>> {
        if page.more_follows && page.entries.is_empty() {
            return Err(IedError::Invalid("empty continued journal page"));
        }
        if page.entries.len() > self.requested.saturating_sub(self.entries.len()) {
            return Err(IedError::Invalid(
                "journal response exceeds remaining requested count",
            ));
        }
        let bytes = self
            .bytes
            .checked_add(page.encoded_size)
            .filter(|n| *n <= self.limits.max_bytes)
            .ok_or(IedError::Invalid("log byte budget exceeded"))?;
        let entries = self
            .entries
            .len()
            .checked_add(page.entries.len())
            .filter(|n| *n <= self.limits.max_entries)
            .ok_or(IedError::Invalid("log entry budget exceeded"))?;
        let complete = !page.more_follows || entries == self.requested;
        if !complete && self.pages == self.limits.max_pages {
            return Err(IedError::Invalid("log page budget exceeded"));
        }
        if !complete && bytes == self.limits.max_bytes {
            return Err(IedError::Invalid(
                "log byte budget exhausted before continuation",
            ));
        }
        if self.retain_recovery {
            self.validate_recovery_selectors(&page)?;
        }
        self.entries
            .try_reserve(page.entries.len())
            .map_err(|_| IedError::Invalid("log entry storage allocation failed"))?;
        let mut variables = Vec::new();
        if !complete {
            variables
                .try_reserve_exact(self.variables.len())
                .map_err(|_| IedError::Invalid("journal filter allocation failed"))?;
            variables.extend(self.variables.iter().map(Vec::as_slice));
        }
        let accepted_cursor = page
            .entries
            .last()
            .map(|last| checkpoint::copy_cursor(&last.cursor))
            .transpose()
            .map_err(IedError::Invalid)?;
        index_page(
            &mut self.seen,
            &self.entries,
            &page.entries,
            self.initial_cursor.as_ref(),
        )
        .map_err(IedError::Invalid)?;
        // Cursor admission succeeded. Commit the page's values and counters.
        self.bytes = bytes;
        if let Some(cursor) = accepted_cursor {
            self.history = None;
            self.accepted_cursor = Some(cursor);
        }
        self.entries.extend(page.entries);
        self.accepted_pages += 1;
        self.accepted_entries = entries;
        self.accepted_bytes = bytes;
        if complete {
            self.history = None;
            self.terminal = true;
            self.outcome = LogQueryOutcome::Confirmed;
            self.seen.clear();
            return Ok(LogQueryEvent::Complete(core::mem::take(&mut self.entries)));
        }
        self.invoke_id = client.mms_mut().read_journal(
            self.next_page_query(&variables)?,
            self.limits.page,
            self.deadline,
        )?;
        self.pages += 1;
        Ok(LogQueryEvent::Progress)
    }

    fn next_page_query<'a>(
        &'a self,
        variables: &'a [&'a [u8]],
    ) -> Result<JournalQuery<'a>, IedError<E>> {
        let name = match &self.name {
            JournalName::Vmd(v) => ObjectName::VmdSpecific(v),
            JournalName::Domain(domain_id, item_id) => {
                ObjectName::DomainSpecific { domain_id, item_id }
            }
            JournalName::Association(v) => ObjectName::AssociationSpecific(v),
        };
        let start = if self.retain_recovery
            && self.accepted_entries != 0
            && self.recovery_entry_start().is_some()
        {
            None
        } else {
            self.start.as_ref().map(|v| match v {
                Start::Time(v) => JournalStart::Time(v),
                Start::Entry(v) => JournalStart::Entry(v),
            })
        };
        let stop = match &self.stop {
            Some(Stop::Time(v)) => Some(JournalStop::Time(v)),
            Some(Stop::Entries(count)) => {
                let remaining = i64::try_from(self.requested - self.entries.len())
                    .map_err(|_| IedError::Invalid("journal count exceeds integer width"))?;
                let signed = if *count < 0 { -remaining } else { remaining };
                Some(JournalStop::Entries(i32::try_from(signed).map_err(
                    |_| IedError::Invalid("invalid remaining journal count"),
                )?))
            }
            None => None,
        };
        Ok(JournalQuery {
            name,
            start,
            stop,
            variables,
            after: self.accepted_cursor.as_ref(),
        })
    }
}

fn index_page(
    seen: &mut Vec<usize>,
    entries: &[JournalEntry],
    page: &[JournalEntry],
    initial: Option<&JournalCursor>,
) -> Result<(), &'static str> {
    seen.try_reserve(page.len())
        .map_err(|_| "journal cursor index allocation failed")?;
    let base = entries.len();
    for (offset, entry) in page.iter().enumerate() {
        let position = seen.binary_search_by(|&index| {
            let previous = if index < base {
                &entries[index]
            } else {
                &page[index - base]
            };
            previous.cursor.cmp(&entry.cursor)
        });
        match position {
            Err(position) if initial != Some(&entry.cursor) => {
                seen.insert(position, base + offset);
            }
            _ => {
                // Only indexes belonging to the uncommitted page are removed.
                seen.retain(|&index| index < base);
                return Err("duplicate/cycling journal continuation");
            }
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use openiec61850_alloc_profile::fail_after;

    fn entry(id: u8) -> JournalEntry {
        JournalEntry {
            cursor: JournalCursor {
                time: alloc::vec![0; 4],
                entry_id: alloc::vec![id],
            },
            originating_application: Vec::new(),
            event: None,
            variables: Vec::new(),
            annotation: None,
        }
    }

    #[test]
    fn journal_cursor_index_preserves_accepted_entries_on_refusal() {
        let entries = [entry(7)];
        let initial = entry(9);
        let duplicate = [entry(2), entry(2)];
        let original = [entry(2), entry(9)];
        let page = [entry(8), entry(3)];
        let mut seen = Vec::from([0]);

        assert_eq!(
            fail_after(0, || index_page(&mut seen, &entries, &page, None)),
            Err("journal cursor index allocation failed")
        );
        assert_eq!(seen, [0]);
        for refused in [&duplicate, &original] {
            assert_eq!(
                index_page(&mut seen, &entries, refused, Some(&initial.cursor)),
                Err("duplicate/cycling journal continuation")
            );
            assert_eq!(seen, [0]);
        }

        index_page(&mut seen, &entries, &page, Some(&initial.cursor)).unwrap();
        assert_eq!(seen, [2, 0, 1]);
    }

    #[test]
    fn journal_cursor_index_accepts_reused_id_at_new_time_but_refuses_cycle() {
        let mut entries = Vec::from([entry(7), entry(3)]);
        let initial = entry(9);
        let mut seen = Vec::from([1, 0]);
        let mut later = entry(7);
        later.cursor.time[3] = 1;
        let mut later_initial_id = entry(9);
        later_initial_id.cursor.time[3] = 1;
        let page = [later_initial_id, later];
        index_page(&mut seen, &entries, &page, Some(&initial.cursor)).unwrap();
        entries.extend(page);
        assert_eq!(seen, [1, 0, 3, 2]);

        // A later page first inserts a distinct cursor, then cycles back two pages.
        let cycle = [entry(5), entry(7)];
        assert_eq!(
            index_page(&mut seen, &entries, &cycle, Some(&initial.cursor)),
            Err("duplicate/cycling journal continuation")
        );
        assert_eq!(seen, [1, 0, 3, 2]);
        index_page(&mut seen, &entries, &cycle[..1], Some(&initial.cursor)).unwrap();
        assert_eq!(seen, [1, 4, 0, 3, 2]);
    }
}
