//! Lossless storage relocation of the original logical history, without changing its lineage.
use super::{CallerBrcbHistory, CallerBrcbHistorySlot};
#[cfg(test)]
mod tests;

/// Replacement admission failure; both original and replacement storage remain unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerBrcbHistoryRelocationError {
    /// Replacement must contain at least one slot, all logically empty.
    Storage,
    /// Replacement cannot retain every original logical report without eviction.
    Slots {
        /// Original retained record count.
        required: usize,
        /// Replacement slot count.
        provided: usize,
    },
    /// One replacement slot cannot hold its corresponding chronological logical report.
    Bytes {
        /// Chronological record/replacement slot index.
        index: usize,
        /// Complete encoded logical record size.
        required: usize,
        /// Replacement byte capacity.
        provided: usize,
    },
}
impl core::fmt::Display for CallerBrcbHistoryRelocationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BRCB history relocation: {self:?}")
    }
}
impl core::error::Error for CallerBrcbHistoryRelocationError {}

impl<'slots, 'memory> CallerBrcbHistory<'slots, 'memory> {
    /// Number of complete logical-record slots, independent of each slot's byte capacity.
    pub const fn capacity(&self) -> usize {
        self.slots.len()
    }
    /// Complete encoded size at a chronological retained-record position, oldest first.
    /// None denotes a position outside retained history. No decoding or process read occurs.
    pub fn retained_record_size(&self, index: usize) -> Option<usize> {
        (index < self.count).then(|| self.at(index).length)
    }
    /// Copy every retained logical report into independent empty caller slots, then exchange
    /// slot ownership. On success replacement receives the emptied original slots for reuse;
    /// spare payload bytes are not erased. Supports growth, shrinkage without eviction and
    /// heterogeneous slot sizes. Every destination is checked before the first byte is copied.
    ///
    /// EntryIDs, times, ordering, next identity, loss/purge accounting, codec limits, existing
    /// cursors and admitted delivery receipts survive exactly. A pending segment need not be
    /// regenerated; local transport admission still controls its receipt commit. Exclusive
    /// Rust borrows prevent concurrent encoding/capture during this synchronous copy. No heap,
    /// callbacks, I/O, purge, identity reseeding or implicit change of engineering occurs.
    /// ```
    /// use openiec61850_mms::server::{CallerBrcbHistory, CallerBrcbHistorySlot};
    /// let mut original_bytes = [0; 512];
    /// let mut original = [CallerBrcbHistorySlot::new(&mut original_bytes)];
    /// let mut larger_bytes = [[0; 1024]; 4];
    /// let mut larger = larger_bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    /// let mut spare = larger.as_mut_slice();
    /// let mut history = CallerBrcbHistory::new(&mut original, 1, Default::default()).unwrap();
    /// history.relocate(&mut spare).unwrap();
    /// assert_eq!(history.capacity(), 4);
    /// assert_eq!(spare.len(), 1); // Emptied original slot, available for explicit reuse.
    /// ```
    /// # Errors
    /// Empty/nonempty replacement, too few slots or any short record buffer. Both slot owners,
    /// all bytes/metadata and original cursors/receipts remain unchanged on refusal.
    #[allow(
        clippy::mut_mut,
        reason = "Exchange the actual caller-owned slice and return retired slots without a second history owner"
    )]
    pub fn relocate(
        &mut self,
        replacement: &mut &'slots mut [CallerBrcbHistorySlot<'memory>],
    ) -> Result<(), CallerBrcbHistoryRelocationError> {
        use CallerBrcbHistoryRelocationError as Error;
        if replacement.is_empty() || replacement.iter().any(|slot| slot.length != 0) {
            return Err(Error::Storage);
        }
        if replacement.len() < self.count {
            return Err(Error::Slots {
                required: self.count,
                provided: replacement.len(),
            });
        }
        for (index, target) in replacement.iter().take(self.count).enumerate() {
            let required = self.at(index).length;
            if target.bytes.len() < required {
                return Err(Error::Bytes {
                    index,
                    required,
                    provided: target.bytes.len(),
                });
            }
        }
        for (index, target) in replacement.iter_mut().take(self.count).enumerate() {
            let source = self.at(index);
            target.bytes[..source.length].copy_from_slice(&source.bytes[..source.length]);
            target.length = source.length;
            target.serial = source.serial;
            target.time = source.time;
            target.provenance = source.provenance;
        }
        for slot in self.slots.iter_mut() {
            slot.length = 0;
            slot.serial = 0;
            slot.time = [0; 6];
            slot.provenance = None;
        }
        core::mem::swap(&mut self.slots, replacement);
        self.head = 0;
        Ok(())
    }
}
