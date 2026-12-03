//! Copied immutable service text; no input pointer survives installation.
use super::{OpenIec61850ArenaIdentifier, c_void, input};
pub(in crate::arena_client) struct Text {
    bytes: [u8; 129],
    length: usize,
}
impl Text {
    pub(in crate::arena_client) unsafe fn new(
        arena: *mut c_void,
        length: usize,
        value: OpenIec61850ArenaIdentifier,
        cap: usize,
    ) -> Option<Self> {
        if value.length == 0 {
            return None;
        }
        unsafe { Self::allow_empty(arena, length, value, cap) }
    }
    pub(in crate::arena_client) unsafe fn allow_empty(
        arena: *mut c_void,
        length: usize,
        value: OpenIec61850ArenaIdentifier,
        cap: usize,
    ) -> Option<Self> {
        if value.length > cap {
            return None;
        }
        let source = unsafe { input(arena, length, value.bytes, value.length) }?;
        core::str::from_utf8(source).ok()?;
        let mut out = Self {
            bytes: [0; 129],
            length: source.len(),
        };
        out.bytes[..source.len()].copy_from_slice(source);
        Some(out)
    }
    pub(in crate::arena_client) fn text(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.length]).expect("validated immutable RCB text")
    }
}
