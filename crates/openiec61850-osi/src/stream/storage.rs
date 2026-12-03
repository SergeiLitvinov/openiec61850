//! Internal logical buffers shared by the owned and caller-storage framers.
use core::ops::{Deref, DerefMut};
pub(crate) trait Buffer: DerefMut<Target = [u8]> {
    fn limit(&self) -> usize;
    fn resize(&mut self, length: usize, value: u8);
    fn truncate(&mut self, length: usize);
    fn clear(&mut self) {
        self.truncate(0);
    }
    fn extend_from_slice(&mut self, bytes: &[u8]);
    fn drain_prefix(&mut self, length: usize);
}
#[cfg(feature = "alloc")]
impl Buffer for alloc::vec::Vec<u8> {
    fn limit(&self) -> usize {
        usize::MAX
    }
    fn resize(&mut self, length: usize, value: u8) {
        self.resize(length, value);
    }
    fn truncate(&mut self, length: usize) {
        self.truncate(length);
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
    fn drain_prefix(&mut self, length: usize) {
        self.drain(..length);
    }
}
/// Internal borrowed storage. Construct through BorrowedTpktStream.
pub struct BorrowedBuffer<'a> {
    bytes: &'a mut [u8],
    length: usize,
}
impl core::fmt::Debug for BorrowedBuffer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedBuffer")
            .field("length", &self.length)
            .field("capacity", &self.bytes.len())
            .finish()
    }
}
impl<'a> BorrowedBuffer<'a> {
    pub(crate) fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, length: 0 }
    }
    pub(crate) fn into_inner(self) -> &'a mut [u8] {
        self.bytes
    }
}
impl Deref for BorrowedBuffer<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}
impl DerefMut for BorrowedBuffer<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.length]
    }
}
impl Buffer for BorrowedBuffer<'_> {
    fn limit(&self) -> usize {
        self.bytes.len()
    }
    fn resize(&mut self, length: usize, value: u8) {
        if length > self.length {
            self.bytes[self.length..length].fill(value);
        }
        self.length = length;
    }
    fn truncate(&mut self, length: usize) {
        self.length = self.length.min(length);
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.bytes[self.length..self.length + bytes.len()].copy_from_slice(bytes);
        self.length += bytes.len();
    }
    fn drain_prefix(&mut self, length: usize) {
        self.bytes.copy_within(length..self.length, 0);
        self.length -= length;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn debug_reports_bounds_without_disclosing_retained_or_unused_storage() {
        let mut bytes = [222; 32];
        let mut buffer = BorrowedBuffer::new(&mut bytes);
        buffer.extend_from_slice(&[221, 220]);
        let summary = std::format!("{buffer:?}");
        assert!(summary.contains("length: 2"));
        assert!(summary.contains("capacity: 32"));
        for byte in ["222", "221", "220"] {
            assert!(!summary.contains(byte));
        }
        assert!(!summary.contains('['));
    }
}
