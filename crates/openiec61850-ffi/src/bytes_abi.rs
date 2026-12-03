//! Shared immutable C byte span; no transport or protocol dependency.
/// Byte span; UTF-8 arguments need no trailing NUL. Empty spans may have a null pointer.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850Bytes {
    /// Readable pointer valid for length bytes during the call.
    pub data: *const u8,
    /// Span size in bytes.
    pub length: usize,
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<OpenIec61850Bytes>() == 2 * size_of::<usize>());
    assert!(align_of::<OpenIec61850Bytes>() == align_of::<usize>());
    assert!(offset_of!(OpenIec61850Bytes, data) == 0);
    assert!(offset_of!(OpenIec61850Bytes, length) == size_of::<usize>());
};
