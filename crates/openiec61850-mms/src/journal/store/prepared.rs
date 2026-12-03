//! Exclusive staged append; only its consuming commit changes retained journal metadata.
use super::{BorrowedJournalDataEntry, CallerJournalStore, Error};

/// A completely encoded/admitted entry, exclusively borrowing its original journal.
/// Preparation can write an unused record buffer, but no retained entry/count/byte metadata
/// changes until `commit`. Dropping this value discards the unpublished append without scrubbing
/// spare bytes. No source pointer is retained, and no I/O, callback, eviction or allocation occurs.
#[must_use = "commit the staged journal entry, or drop it to leave retained history unchanged"]
pub struct CallerJournalPreparedAppend<'store, 'name, 'slots, 'memory> {
    store: &'store mut CallerJournalStore<'name, 'slots, 'memory>,
    time_key: u64,
    length: usize,
}
impl<'store, 'name, 'slots, 'memory> CallerJournalPreparedAppend<'store, 'name, 'slots, 'memory> {
    pub(super) const fn new(
        store: &'store mut CallerJournalStore<'name, 'slots, 'memory>,
        time_key: u64,
        length: usize,
    ) -> Self {
        Self {
            store,
            time_key,
            length,
        }
    }
    /// Complete staged entry TLV bytes, independent of original entry input lifetimes.
    pub fn encoded(&self) -> &[u8] {
        &self.store.slots[self.store.count].bytes[..self.length]
    }
    /// Existing retained entry count; the staged append is not included.
    pub const fn retained_count(&self) -> usize {
        self.store.count
    }
    /// Publish the already encoded entry with no further validation, callback or possible refusal.
    /// The exclusive borrow prevents journal changes between admission and this commit.
    pub fn commit(self) {
        self.store.commit(self.time_key, self.length);
    }
}
impl<'name, 'slots, 'memory> CallerJournalStore<'name, 'slots, 'memory> {
    /// Fully validate, encode and admit one data-form entry without publishing it.
    /// Identity/time/label/Data/byte/count limits use the existing journal codec and store policy.
    /// Source spans need live only for this call. Drop the returned exclusive object to abort,
    /// or consume it through `commit` after all other participants have admitted their data.
    /// An aborted prepared entry may leave unpublished spare bytes; retained history is unchanged.
    /// # Errors
    /// The same grammar, ID/time order, quota or slot-capacity failures as normal append.
    pub fn prepare_append<'store>(
        &'store mut self,
        entry: BorrowedJournalDataEntry<'_>,
        time_key: u64,
    ) -> Result<CallerJournalPreparedAppend<'store, 'name, 'slots, 'memory>, Error> {
        self.prepare_values(
            entry.entry_id,
            entry.time,
            &entry.variables.iter(),
            time_key,
        )
    }
}
