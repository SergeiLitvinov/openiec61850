//! Shared C boundary and memory validation, independent of SCL or application owners.
#[cfg(feature = "caller-mms")]
use crate::OPENIEC61850_STATUS_OK;
#[cfg(feature = "hosted")]
use crate::OPENIEC61850_STATUS_OPERATION_FAILED;
use crate::{ranges_overlap, valid_byte_range};
use core::mem::size_of;
#[cfg(feature = "hosted")]
pub(crate) fn boundary(f: impl FnOnce() -> Result<(), i32>) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .map_or(OPENIEC61850_STATUS_OPERATION_FAILED, |r| {
            r.err().unwrap_or(OPENIEC61850_STATUS_OK)
        })
}
#[cfg(all(feature = "caller-mms", not(feature = "hosted")))]
pub(crate) fn boundary(f: impl FnOnce() -> Result<(), i32>) -> i32 {
    f().err().unwrap_or(OPENIEC61850_STATUS_OK)
}
pub(crate) fn region<T>(pointer: *const T, count: usize) -> Option<(*const u8, usize)> {
    let bytes = count.checked_mul(size_of::<T>())?;
    ((count == 0 || pointer.is_aligned()) && valid_byte_range(pointer.cast(), bytes))
        .then_some((pointer.cast(), bytes))
}
pub(crate) fn separate(regions: &[(*const u8, usize)]) -> bool {
    regions.iter().enumerate().all(|(i, a)| {
        regions[i + 1..]
            .iter()
            .all(|b| !ranges_overlap(a.0, a.1, b.0, b.1))
    })
}
