//! Shared borrowed transport ABI; ownership and networking policy remain with the caller.
use core::ffi::c_void;
/// Read callback: positive byte count, 0=EOF, -1=would block, any other negative=fatal.
/// Returned byte count must not exceed capacity. Callback must not block or unwind.
pub type OpenIec61850ReadCallback =
    Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> isize>;
/// Write callback: positive accepted count, 0/-1=would block, other negative=fatal.
/// Partial transmission is supported; callback must not retain the borrowed data pointer.
pub type OpenIec61850WriteCallback =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> isize>;
