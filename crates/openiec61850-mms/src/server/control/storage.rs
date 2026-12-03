//! Explicit scheduled-command storage for the common control lifecycle.
use super::{ControlPolicy, ControlRuntime};
/// Backend for exactly one retained timed command, independent of protocol/model storage.
/// Implementations must copy both validated slices without truncation when they fit declared
/// capacities, expose the copied prefixes unchanged until store/clear, and clear used lengths
/// without performing control actuation. Only the core's schedule path calls store after preflight.
pub trait ControlStorage {
    /// Maximum encoded value bytes accepted by store, independent of current used length.
    fn value_capacity(&self) -> usize;
    /// Maximum origin identifier bytes accepted by store.
    fn origin_capacity(&self) -> usize;
    /// Copy preflighted value/origin into independent retained storage.
    fn store(&mut self, value: &[u8], origin: &[u8]);
    /// Original retained complete Data TLV.
    fn value(&self) -> &[u8];
    /// Original retained origin bytes.
    fn origin(&self) -> &[u8];
    /// Release logical prefixes without sending I/O or executing the command.
    fn clear(&mut self);
}
/// Caller-owned command buffers; bytes are never allocated, silently truncated or scrubbed.
#[derive(Debug)]
pub struct CallerControlStorage<'memory> {
    value: &'memory mut [u8],
    origin: &'memory mut [u8],
    value_length: usize,
    origin_length: usize,
}
impl<'memory> CallerControlStorage<'memory> {
    /// Attach unused command buffers without clearing original bytes.
    pub const fn new(value: &'memory mut [u8], origin: &'memory mut [u8]) -> Self {
        Self {
            value,
            origin,
            value_length: 0,
            origin_length: 0,
        }
    }
    /// Recover original buffers without scrubbing; no lifecycle or resumption token is returned.
    pub fn into_buffers(self) -> (&'memory mut [u8], &'memory mut [u8]) {
        (self.value, self.origin)
    }
}
impl ControlStorage for CallerControlStorage<'_> {
    fn value_capacity(&self) -> usize {
        self.value.len()
    }
    fn origin_capacity(&self) -> usize {
        self.origin.len()
    }
    fn store(&mut self, value: &[u8], origin: &[u8]) {
        self.value[..value.len()].copy_from_slice(value);
        self.origin[..origin.len()].copy_from_slice(origin);
        self.value_length = value.len();
        self.origin_length = origin.len();
    }
    fn value(&self) -> &[u8] {
        &self.value[..self.value_length]
    }
    fn origin(&self) -> &[u8] {
        &self.origin[..self.origin_length]
    }
    fn clear(&mut self) {
        self.value_length = 0;
        self.origin_length = 0;
    }
}
/// Allocator-free control object using the same lifecycle as the owned server adapter.
pub type CallerControlObject<'memory> = ControlRuntime<CallerControlStorage<'memory>>;
impl<'memory> ControlRuntime<CallerControlStorage<'memory>> {
    /// Start idle with explicit value/origin buffers for future scheduled operations.
    /// Empty buffers still permit immediate operations; scheduling then reports capacity refusal.
    pub const fn new(
        policy: ControlPolicy,
        value: &'memory mut [u8],
        origin: &'memory mut [u8],
    ) -> Self {
        Self::with_storage(policy, CallerControlStorage::new(value, origin))
    }
}
