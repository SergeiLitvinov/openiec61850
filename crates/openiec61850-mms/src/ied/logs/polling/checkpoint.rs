//! Detached accepted-page checkpoint; it never certifies remote journal continuity.
use super::{
    Arc, ByteStream, IedClient, JournalCursor, JournalName, JournalStart, JournalStop,
    LogQueryContinuation, LogQueryRecovery, Start, Stop, Vec,
};

const ALLOCATION_FAILURE: &str = "log checkpoint allocation failed";

pub(super) fn copy_octets(bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    crate::runner::try_copy_octets(bytes).map_err(|_| ALLOCATION_FAILURE)
}

pub(super) fn copy_cursor(cursor: &JournalCursor) -> Result<JournalCursor, &'static str> {
    Ok(JournalCursor {
        time: copy_octets(&cursor.time)?,
        entry_id: copy_octets(&cursor.entry_id)?,
    })
}

/// Owned journal/query context and the last cursor from a fully admitted page.
/// Fields cannot be replaced independently. This retains exact opaque bytes and original
/// local association identity, not a device identity, epoch, snapshot or gap-free history proof.
/// A new association requires independent source/history admission before claiming continuity.
pub struct LogQueryCheckpoint {
    identity: Arc<()>,
    association: Arc<()>,
    name: JournalName,
    start: Option<Start>,
    stop: Option<Stop>,
    variables: Vec<Vec<u8>>,
    cursor: JournalCursor,
    initial_after: Option<JournalCursor>,
    entry_start_verified: bool,
    recovery: LogQueryRecovery,
    limits: super::LogQueryLimits,
}
impl LogQueryCheckpoint {
    pub(in crate::ied::logs) const fn entry_start_verified(&self) -> bool {
        self.entry_start_verified
    }
    pub(super) fn mark_pending(&mut self) {
        self.recovery.outcome = super::LogQueryOutcome::InProgress;
    }
    /// Exact scoped journal name retained from the original query.
    pub fn journal(&self) -> &JournalName {
        &self.name
    }
    /// Opaque TimeOfDay/EntryID pair. No numeric EntryID ordering is implied.
    pub fn cursor(&self) -> &JournalCursor {
        &self.cursor
    }
    /// Original exclusive lower cursor, if supplied before traversal began.
    pub fn initial_after(&self) -> Option<&JournalCursor> {
        self.initial_after.as_ref()
    }
    /// Original inclusive start, retained independently of the exclusive cursor.
    pub fn start(&self) -> Option<JournalStart<'_>> {
        self.start.as_ref().map(|s| match s {
            Start::Time(v) => JournalStart::Time(v),
            Start::Entry(v) => JournalStart::Entry(v),
        })
    }
    /// Original query stop/count, not a refreshed allowance for another traversal.
    pub fn stop(&self) -> Option<JournalStop<'_>> {
        self.stop.as_ref().map(|s| match s {
            Stop::Time(v) => JournalStop::Time(v),
            Stop::Entries(v) => JournalStop::Entries(*v),
        })
    }
    /// Exact original ordered variable-tag filters; empty is not substituted for unknown filters.
    pub fn filters(&self) -> &[Vec<u8>] {
        &self.variables
    }
    /// Accepted-page/request accounting at capture, including the original absolute deadline.
    pub const fn recovery(&self) -> LogQueryRecovery {
        self.recovery
    }
    /// Original whole-query and wire-page limits; a checkpoint grants no fresh budget.
    pub const fn limits(&self) -> super::LogQueryLimits {
        self.limits
    }
    /// Compare the original local client/association token only; does not authenticate a device
    /// or establish that the retained journal entries still exist on that peer.
    pub fn is_original_client<S: ByteStream>(&self, client: &IedClient<S>) -> bool {
        Arc::ptr_eq(&self.identity, &client.control_identity)
            && Arc::ptr_eq(&self.association, &client.client.identity)
    }
}
impl<E> LogQueryContinuation<E> {
    /// Capture an owned checkpoint from the last fully admitted nonempty page, including after
    /// completion/failure. A rejected page cannot advance it; an initial request cursor alone
    /// never creates one. Empty results with no accepted entry return `None`.
    /// No I/O, replay, device-identity inference or continuity claim occurs.
    /// `maximum_bytes` bounds copied journal/selector/filter/cursor octets, not allocator overhead.
    /// Capture does not refund/extend original page/entry/byte quotas or deadline.
    /// # Errors
    /// Zero byte allowance, checked-size overflow, copied-context byte quota or allocation refusal.
    pub fn checkpoint(
        &self,
        maximum_bytes: usize,
    ) -> Result<Option<LogQueryCheckpoint>, &'static str> {
        let Some((name, cursor)) = self.checkpoint_identity(maximum_bytes)? else {
            return Ok(None);
        };
        let mut variables = Vec::new();
        variables
            .try_reserve_exact(self.variables.len())
            .map_err(|_| ALLOCATION_FAILURE)?;
        for filter in &self.variables {
            variables.push(copy_octets(filter)?);
        }
        Ok(Some(LogQueryCheckpoint {
            identity: self.identity.clone(),
            association: self.association.clone(),
            name: match name {
                JournalName::Vmd(item) => JournalName::Vmd(copy_octets(item)?),
                JournalName::Association(item) => JournalName::Association(copy_octets(item)?),
                JournalName::Domain(domain, item) => {
                    JournalName::Domain(copy_octets(domain)?, copy_octets(item)?)
                }
            },
            start: match &self.start {
                Some(Start::Time(value)) => Some(Start::Time(copy_octets(value)?)),
                Some(Start::Entry(value)) => Some(Start::Entry(copy_octets(value)?)),
                None => None,
            },
            stop: match &self.stop {
                Some(Stop::Time(value)) => Some(Stop::Time(copy_octets(value)?)),
                Some(Stop::Entries(count)) => Some(Stop::Entries(*count)),
                None => None,
            },
            variables,
            cursor: copy_cursor(cursor)?,
            initial_after: self.initial_cursor.as_ref().map(copy_cursor).transpose()?,
            entry_start_verified: self.retain_recovery && self.recovery_entry_start().is_some(),
            recovery: self.recovery(),
            limits: self.limits,
        }))
    }

    /// Borrow the journal and accepted cursor after the same context quota check as
    /// `checkpoint`, without copying query selectors or filters.
    /// # Errors
    /// Zero byte allowance, checked-size overflow or copied-context byte quota exceeded.
    pub fn checkpoint_identity(
        &self,
        maximum_bytes: usize,
    ) -> Result<Option<(&JournalName, &JournalCursor)>, &'static str> {
        if maximum_bytes == 0 {
            return Err("log checkpoint byte limit");
        }
        let Some(cursor) = &self.accepted_cursor else {
            return Ok(None);
        };
        let mut bytes = 0usize;
        let mut add = |n: usize| -> Result<(), &'static str> {
            bytes = bytes
                .checked_add(n)
                .filter(|n| *n <= maximum_bytes)
                .ok_or("log checkpoint byte limit")?;
            Ok(())
        };
        match &self.name {
            JournalName::Vmd(v) | JournalName::Association(v) => add(v.len())?,
            JournalName::Domain(domain, item) => {
                add(domain.len())?;
                add(item.len())?;
            }
        }
        if let Some(Start::Time(v) | Start::Entry(v)) = &self.start {
            add(v.len())?;
        }
        if let Some(Stop::Time(v)) = &self.stop {
            add(v.len())?;
        }
        if matches!(self.stop, Some(Stop::Entries(_))) {
            add(core::mem::size_of::<i32>())?;
        }
        for filter in &self.variables {
            add(filter.len())?;
        }
        add(cursor.time.len())?;
        add(cursor.entry_id.len())?;
        if let Some(initial) = &self.initial_cursor {
            add(initial.time.len())?;
            add(initial.entry_id.len())?;
        }
        Ok(Some((&self.name, cursor)))
    }
}
