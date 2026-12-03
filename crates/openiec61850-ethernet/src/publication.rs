//! Borrowed publisher transactions over the existing allocation-free state machines.
/// A prepared poll exclusively borrows its original publisher until commit/discard.
/// Dropping it discards candidate scheduler state; it cannot be applied to another publisher.
/// This guards scheduler metadata only, not external acquisition, output buffers or host I/O.
#[must_use = "Commit only after host acceptance, or discard/drop to preserve scheduler state"]
pub struct PreparedPublisherPoll<'a, S, T> {
    original: &'a mut S,
    candidate: S,
    transmission: Option<T>,
}
impl<'a, S, T> PreparedPublisherPoll<'a, S, T> {
    pub(crate) fn new(original: &'a mut S, candidate: S, transmission: Option<T>) -> Self {
        Self {
            original,
            candidate,
            transmission,
        }
    }
    /// Due metadata/sample, or None for a poll before the next deadline.
    pub fn transmission(&self) -> Option<&T> {
        self.transmission.as_ref()
    }
    /// Commit scheduler/counter/observed-clock state and return the prepared result.
    /// For a due frame, call this only after its host transport accepts it.
    /// A not-due poll can be committed to retain its observed clock without sending.
    pub fn commit(self) -> Option<T> {
        *self.original = self.candidate;
        self.transmission
    }
    /// Preserve the original scheduler. External callback effects and buffer writes remain.
    pub fn discard(self) {}
}
