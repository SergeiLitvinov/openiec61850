//! Exclusive multiple-entry reservation over the same original journal and encoding policy.
use super::{
    Admission, BorrowedJournalDataEntry, CallerJournalStore, Error, borrowed, decode_entry,
    decode_read_journal_borrowed, invalid, total, writer,
};

/// Opaque append metadata for caller scratch. Use None slots; no input pointer is retained.
#[derive(Clone, Copy, Debug)]
pub struct CallerJournalAppendState {
    length: usize,
    time_key: u64,
}

/// Several fully copied entries reserved in original unused slots. Retained slot lengths,
/// counts/bytes and time keys stay unchanged until consuming commit. Dropping cancels the entire
/// reservation, clears participating scratch and may leave unpublished spare bytes modified.
/// A failed push leaves earlier accepted staging intact; drop this object to abort all of it.
#[must_use = "commit all reserved records, or drop the batch to preserve original retained history"]
pub struct CallerJournalPreparedBatch<'store, 'work, 'name, 'slots, 'memory> {
    store: &'store mut CallerJournalStore<'name, 'slots, 'memory>,
    scratch: &'work mut [Option<CallerJournalAppendState>],
    count: usize,
    bytes: usize,
}
impl Drop for CallerJournalPreparedBatch<'_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        self.scratch[..self.count].fill(None);
    }
}
impl CallerJournalPreparedBatch<'_, '_, '_, '_, '_> {
    /// Number of accepted unpublished records.
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Whether no unpublished record has been accepted.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Original retained record count, excluding every staged append.
    pub const fn retained_count(&self) -> usize {
        self.store.count
    }
    /// Inspect accepted copied bytes independently of the original source lifetime.
    pub fn encoded(&self, index: usize) -> Option<&[u8]> {
        if index >= self.count {
            return None;
        }
        let pending = self.scratch[index]?;
        Some(&self.store.slots[self.store.count + index].bytes[..pending.length])
    }
    /// Add one data-form entry using the original codec and aggregate journal admission.
    /// # Errors
    /// Scratch/storage/byte/count limits, Data grammar, repeated ID or decreasing time key,
    /// including conflicts with earlier records in this same batch. Earlier staging is preserved.
    pub fn push(
        &mut self,
        entry: BorrowedJournalDataEntry<'_>,
        time_key: u64,
    ) -> Result<(), Error> {
        self.stage_values(
            entry.entry_id,
            entry.time,
            &entry.variables.iter(),
            time_key,
        )
    }
    /// Copy an exact data/event/annotation entry from a validated one-entry terminal response.
    /// # Errors
    /// Invalid/nonterminal/multiple-entry response or the same aggregate append admission failure.
    pub fn push_response(&mut self, input: &[u8], time_key: u64) -> Result<(), Error> {
        let (_, page) = decode_read_journal_borrowed(input, self.store.limits.entries)?;
        if page.more_follows || page.entries.len() != 1 {
            return Err(invalid("one terminal journal entry"));
        }
        let entry = page.entries.iter().next().ok_or(invalid("journal entry"))?;
        let encoded = page.entries.encoded();
        let index = self.admit(entry.cursor.entry_id, time_key, encoded.len())?;
        self.store.slots[index].bytes[..encoded.len()].copy_from_slice(encoded);
        self.accept(time_key, encoded.len());
        Ok(())
    }
    pub(crate) fn stage_values<'a>(
        &mut self,
        id: &[u8],
        occurrence: &[u8],
        values: &(impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone),
        time_key: u64,
    ) -> Result<(), Error> {
        self.stage_values_with_reasons(
            id,
            occurrence,
            &values.clone().map(|(t, v)| (t, v, None)),
            time_key,
        )
    }
    pub(crate) fn stage_values_with_reasons<'a>(
        &mut self,
        id: &[u8],
        occurrence: &[u8],
        values: &(impl Iterator<Item = (&'a [u8], &'a [u8], Option<u8>)> + Clone),
        time_key: u64,
    ) -> Result<(), Error> {
        let encode = |w: &mut writer::Writer<'_>| {
            borrowed::encode_data_entry(id, occurrence, values, self.store.limits.entries, w)
        };
        let length = writer::measured(encode)?;
        let index = self.admit(id, time_key, length)?;
        writer::encode_into(self.store.slots[index].bytes, encode)?;
        self.accept(time_key, length);
        Ok(())
    }
    fn admit(&self, id: &[u8], key: u64, length: usize) -> Result<usize, Error> {
        if self.count == self.scratch.len() {
            return Err(invalid("journal batch scratch"));
        }
        let index = self
            .store
            .count
            .checked_add(self.count)
            .ok_or(invalid("journal record counter"))?;
        let previous = if self.count == 0 {
            self.store
                .count
                .checked_sub(1)
                .map(|i| self.store.slots[i].time_key)
        } else {
            self.scratch[self.count - 1].map(|state| state.time_key)
        };
        let bytes = total(
            self.store.bytes,
            self.bytes,
            self.store.limits.max_total_bytes,
        )?;
        self.store.admit_at(
            id,
            key,
            length,
            Admission {
                index,
                bytes,
                previous,
            },
        )?;
        for i in 0..self.count {
            let encoded = self.encoded(i).ok_or(invalid("journal batch state"))?;
            if decode_entry(encoded, self.store.limits.entries)?
                .cursor
                .entry_id
                == id
            {
                return Err(invalid("unique retained journal entry IDs"));
            }
        }
        Ok(index)
    }
    fn accept(&mut self, time_key: u64, length: usize) {
        self.scratch[self.count] = Some(CallerJournalAppendState { length, time_key });
        self.count += 1;
        self.bytes += length;
    }
    /// Publish the entire accepted prefix without allocation, callbacks or further refusal.
    /// # Panics
    /// Only if private exclusive staging invariants are violated.
    pub fn commit(self) -> usize {
        for slot in &mut self.scratch[..self.count] {
            let state = slot.take().expect("admitted journal batch record");
            self.store.commit(state.time_key, state.length);
        }
        self.count
    }
}
impl<'name, 'slots, 'memory> CallerJournalStore<'name, 'slots, 'memory> {
    /// Reserve several future records through one exclusive original-store borrow. Scratch must
    /// contain only None. No retained metadata changes before the consuming batch commit.
    /// # Errors
    /// Occupied scratch; the store and scratch are unchanged on refusal.
    pub fn prepare_batch<'store, 'work>(
        &'store mut self,
        scratch: &'work mut [Option<CallerJournalAppendState>],
    ) -> Result<CallerJournalPreparedBatch<'store, 'work, 'name, 'slots, 'memory>, Error> {
        if scratch.iter().any(Option::is_some) {
            return Err(invalid("empty journal batch scratch"));
        }
        Ok(CallerJournalPreparedBatch {
            store: self,
            scratch,
            count: 0,
            bytes: 0,
        })
    }
}
