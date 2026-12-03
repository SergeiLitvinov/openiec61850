//! Bounded caller-owned history preventing invoke ID reuse within an association.
/// Sorted IDs admitted by a typed client, retained after completion/cancellation/expiry.
/// Every admitted ID is fenced for this association, including valid completed operations.
/// No clock-based grace period or assumption about peer timing is used. Capacity is the total
/// operation budget per association, not just simultaneous requests. Reconnect on exhaustion.
/// Preserve this object when detaching/reattaching a live stack; create a fresh one only for a
/// new association. This type contains no global client identity and cannot validate raw escapes.
#[derive(Debug)]
pub struct CallerMmsInvokeHistory<'memory> {
    ids: &'memory mut [u32],
    count: usize,
}
impl<'memory> CallerMmsInvokeHistory<'memory> {
    /// Fresh history for a new association. Does not alter caller bytes.
    pub fn new(ids: &'memory mut [u32]) -> Self {
        Self { ids, count: 0 }
    }
    /// Number of admitted IDs, including operations no longer pending.
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Whether no ID has been admitted.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Total operation budget supplied by the caller.
    pub const fn capacity(&self) -> usize {
        self.ids.len()
    }
    /// Sorted admitted IDs; inactive storage has no meaning.
    pub fn ids(&self) -> &[u32] {
        &self.ids[..self.count]
    }
    /// Whether the ID was previously admitted on this history.
    pub fn contains(&self, id: u32) -> bool {
        self.ids().binary_search(&id).is_ok()
    }
    /// Recover complete storage, discarding fencing metadata. Do not reset a live association's
    /// history this way: previously admitted IDs must remain unavailable on that association.
    pub fn into_buffer(self) -> &'memory mut [u32] {
        self.ids
    }
    pub(super) fn record(&mut self, id: u32) {
        let index = self
            .ids()
            .binary_search(&id)
            .expect_err("preflighted unused invoke ID");
        self.ids.copy_within(index..self.count, index + 1);
        self.ids[index] = id;
        self.count += 1;
    }
}
