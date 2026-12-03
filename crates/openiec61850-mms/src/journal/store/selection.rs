//! Explicit inclusive-range/exclusive-cursor local selection, without time/identity guessing.
use super::{
    CallerJournalAccessError, CallerJournalAccessPolicy, CallerJournalEntryAccess,
    CallerJournalReadAccess, CallerJournalStore, Error, decode_entry, invalid,
};
use crate::{
    journal::{
        BorrowedJournalFilters, BorrowedJournalQuery, JournalLimits, JournalStart, JournalStop,
        borrowed,
    },
    writer::{self, Writer},
};

#[derive(Clone, Copy)]
struct Selection<'a> {
    reverse: bool,
    lower: usize,
    upper: usize,
    start_time: Option<u64>,
    stop_time: Option<u64>,
    filters: BorrowedJournalFilters<'a>,
    requested: usize,
}
impl CallerJournalStore<'_, '_, '_> {
    /// Encode a bounded ReadJournal page using an explicit local selection policy.
    /// Start is inclusive, cursor exclusive; negative counts traverse records in reverse append order.
    /// Time selectors require an application conversion to the same ordered keys used on append.
    /// The converter is called once per time selector, before sizing/output; no clock interpretation
    /// is inferred. Filters select matching records and only matching variables in each data entry.
    /// Unfiltered pages preserve complete retained entry BER; filtered Data is canonically encoded.
    /// Page byte quota trims the page; short output buffers produce an error without changing output.
    /// Every Result failure preserves the whole output and all record bytes/metadata. Store admission,
    /// clock mapping, authorization and normative selection acceptance remain application responsibilities.
    /// # Errors
    /// Wrong journal name, invalid query, unknown start/cursor, unavailable time conversion,
    /// incompatible variable encoding, selected output quotas or insufficient output.
    /// # Panics
    /// Only if internal immutable validated record invariants are violated.
    pub fn encode_read_response_into(
        &self,
        id: u32,
        query: BorrowedJournalQuery<'_>,
        time_key: impl FnMut(&[u8]) -> Option<u64>,
        limits: JournalLimits,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let (selection, count, more, _) =
            self.prepare_page(id, query, time_key, limits, output.len())?;
        writer::encode_into(output, |writer| {
            self.encode_page(id, selection, count, more, limits, writer)
        })
    }
    /// Preflight a page/output completely, require query and every selected entry permission,
    /// then encode using the same immutable selection. Clock conversion runs once per selector.
    /// Empty pages require aggregate permission. Denial preserves all output and retained records;
    /// policy/converter side effects may change. Bind authenticated context in the policy.
    /// # Errors
    /// Complete query/page/capacity preflight or aggregate/indexed response entry denial.
    /// # Panics
    /// Only if internal immutable validated record invariants are violated.
    pub fn encode_read_response_authorized_into(
        &self,
        id: u32,
        query: BorrowedJournalQuery<'_>,
        time_key: impl FnMut(&[u8]) -> Option<u64>,
        limits: JournalLimits,
        policy: &mut impl CallerJournalAccessPolicy,
        output: &mut [u8],
    ) -> Result<usize, CallerJournalAccessError> {
        let (selection, count, more, length) =
            self.prepare_page(id, query, time_key, limits, output.len())?;
        if !policy.authorize_read(CallerJournalReadAccess {
            query,
            entries: count,
            more_follows: more,
            encoded_size: length,
        }) {
            return Err(CallerJournalAccessError::AccessDenied { index: None });
        }
        for (index, retained_index) in self.selected(selection).take(count).enumerate() {
            if !policy.authorize_entry(CallerJournalEntryAccess {
                query,
                index,
                retained_index,
                time_key: self.slots[retained_index].time_key,
                entry: self
                    .entry_at(retained_index)
                    .expect("preflighted journal entry"),
            }) {
                return Err(CallerJournalAccessError::AccessDenied { index: Some(index) });
            }
        }
        writer::encode_into(output, |writer| {
            self.encode_page(id, selection, count, more, limits, writer)
        })
        .map_err(CallerJournalAccessError::Validation)
    }
    fn prepare_page<'a>(
        &self,
        id: u32,
        query: BorrowedJournalQuery<'a>,
        mut time_key: impl FnMut(&[u8]) -> Option<u64>,
        limits: JournalLimits,
        capacity: usize,
    ) -> Result<(Selection<'a>, usize, bool, usize), Error> {
        writer::measured(|writer| borrowed::encode_request(id, query, limits, writer))?;
        if query.name != self.name {
            return Err(invalid("registered journal name"));
        }
        if limits.encoding != self.limits.entries.encoding {
            return Err(invalid("journal variable encoding matches store"));
        }
        let selection = self.selection(query, &mut time_key)?;
        let mut selected = self
            .selected(selection)
            .take(selection.requested)
            .peekable();
        if limits.max_entries == 0 && selected.peek().is_some() {
            return Err(invalid("nonzero journal page entry budget"));
        }
        let page_too_large = || Error::ResourceLimitExceeded {
            resource: "journal page bytes",
            limit: limits.max_pdu_size,
        };
        let mut count = 0;
        let mut more = false;
        let mut entries_bytes: usize = 0;
        let mut length = borrowed::measure_read_journal_pdu(id, 0, false)?;
        while count < limits.max_entries {
            let Some(index) = selected.next() else {
                break;
            };
            let next_bytes = entries_bytes
                .checked_add(self.measure_selected_entry(index, selection, limits)?)
                .ok_or_else(page_too_large)?;
            let next_more = selected.peek().is_some();
            let next_length = borrowed::measure_read_journal_pdu(id, next_bytes, next_more)?;
            if next_length > limits.max_pdu_size {
                if count == 0 {
                    return Err(page_too_large());
                }
                break;
            }
            count += 1;
            entries_bytes = next_bytes;
            more = next_more;
            length = next_length;
        }
        if length > limits.max_pdu_size {
            return Err(page_too_large());
        }
        if capacity < length {
            return Err(
                openiec61850_ber::SliceEncodeError::BufferTooSmall { required: length }.into(),
            );
        }
        Ok((selection, count, more, length))
    }
    fn measure_selected_entry(
        &self,
        index: usize,
        selection: Selection<'_>,
        limits: JournalLimits,
    ) -> Result<usize, Error> {
        if selection.filters.is_empty() {
            let encoded = self.slots[index].encoded();
            decode_entry(encoded, limits)?;
            Ok(encoded.len())
        } else {
            writer::measured(|writer| self.encode_selected_entry(index, selection, limits, writer))
        }
    }
    fn selection<'a>(
        &self,
        query: BorrowedJournalQuery<'a>,
        time_key: &mut impl FnMut(&[u8]) -> Option<u64>,
    ) -> Result<Selection<'a>, Error> {
        let reverse = matches!(query.stop, Some(JournalStop::Entries(n)) if n < 0);
        let mut selected = Selection {
            reverse,
            lower: 0,
            upper: self.count,
            start_time: None,
            stop_time: None,
            filters: query.variables,
            requested: match query.stop {
                Some(JournalStop::Entries(n)) => {
                    usize::try_from(n.unsigned_abs()).map_err(|_| invalid("journal count width"))?
                }
                _ => usize::MAX,
            },
        };
        match query.start {
            Some(JournalStart::Time(time)) => {
                selected.start_time =
                    Some(time_key(time).ok_or(invalid("journal time conversion"))?);
            }
            Some(JournalStart::Entry(id)) => {
                let index = self.find_id(id).ok_or(invalid("retained start entry"))?;
                if reverse {
                    selected.upper = index + 1;
                } else {
                    selected.lower = index;
                }
            }
            None => {}
        }
        if let Some(JournalStop::Time(time)) = query.stop {
            selected.stop_time = Some(time_key(time).ok_or(invalid("journal time conversion"))?);
        }
        if let Some(cursor) = query.after {
            let index = self
                .find_id(cursor.entry_id)
                .ok_or(invalid("retained continuation entry"))?;
            if self
                .entry_at(index)
                .expect("validated journal record")
                .cursor
                .time
                != cursor.time
            {
                return Err(invalid("matching journal continuation time"));
            }
            if reverse {
                selected.upper = selected.upper.min(index);
            } else {
                selected.lower = selected.lower.max(index + 1);
            }
        }
        Ok(selected)
    }
    fn find_id(&self, id: &[u8]) -> Option<usize> {
        (0..self.count).find(|index| {
            self.entry_at(*index)
                .is_some_and(|entry| entry.cursor.entry_id == id)
        })
    }
    fn selected(&self, selection: Selection<'_>) -> impl Iterator<Item = usize> + Clone {
        (selection.lower..selection.upper)
            .map(move |index| {
                if selection.reverse {
                    selection.upper - 1 - (index - selection.lower)
                } else {
                    index
                }
            })
            .filter(move |index| {
                let key = self.slots[*index].time_key;
                selection.start_time.is_none_or(|start| {
                    if selection.reverse {
                        key <= start
                    } else {
                        key >= start
                    }
                }) && selection.stop_time.is_none_or(|stop| {
                    if selection.reverse {
                        key >= stop
                    } else {
                        key <= stop
                    }
                }) && (selection.filters.is_empty()
                    || self
                        .entry_at(*index)
                        .expect("validated journal record")
                        .variables
                        .iter()
                        .any(|variable| selection.filters.iter().any(|tag| tag == variable.tag)))
            })
    }
    fn encode_page(
        &self,
        id: u32,
        selection: Selection<'_>,
        count: usize,
        more: bool,
        limits: JournalLimits,
        writer: &mut Writer<'_>,
    ) -> Result<(), Error> {
        borrowed::encode_response_with_entries(id, more, writer, |writer| {
            for index in self.selected(selection).take(count) {
                self.encode_selected_entry(index, selection, limits, writer)?;
            }
            Ok(())
        })
    }
    fn encode_selected_entry(
        &self,
        index: usize,
        selection: Selection<'_>,
        limits: JournalLimits,
        writer: &mut Writer<'_>,
    ) -> Result<(), Error> {
        if selection.filters.is_empty() {
            // Page preflight validated these immutable bytes against the output limits.
            Ok(writer.raw(self.slots[index].encoded())?)
        } else {
            borrowed::encode_filtered_entry(
                self.entry_at(index).expect("validated journal record"),
                selection.filters,
                limits,
                writer,
            )
        }
    }
}
