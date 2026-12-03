//! Shared complete-region ownership rules for native log-only and mixed fair polling.
use core::ffi::c_void;
pub(in crate::arena_server) type Region = (*mut c_void, usize);
pub(in crate::arena_server) fn append(
    regions: &mut [Region],
    kinds: &mut [u8],
    count: &mut usize,
    region: Region,
    kind: u8,
) -> Result<(), i32> {
    if let Some(index) = regions[..*count].iter().position(|old| *old == region) {
        // Base/model and producer owners are exclusive; only same-kind serial scratch or
        // destinations can be shared. Partial overlaps are rejected by regions_valid later.
        if kind >= 2 && kinds[index] == kind {
            return Ok(());
        }
        return Err(crate::OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    *regions
        .get_mut(*count)
        .ok_or(crate::OPENIEC61850_STATUS_INVALID_ARGUMENT)? = region;
    *kinds
        .get_mut(*count)
        .ok_or(crate::OPENIEC61850_STATUS_INVALID_ARGUMENT)? = kind;
    *count += 1;
    Ok(())
}
