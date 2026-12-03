//! Preflight every complete group/connection/context/output region before original state access.
use super::{
    ARG, AdmissionError, AdmissionSnapshot, Config, Header, Layout, Member, MmsPhase, Region, Role,
    STATE, Slot, c_void, mem, slice,
};
pub(crate) fn layout(config: Config) -> Option<Layout> {
    if config.abi_version != crate::OPENIEC61850_ABI_VERSION_1
        || !(1..=64).contains(&config.capacity)
        || config.limits.max_connections > config.capacity
        || !config.limits.is_valid()
    {
        return None;
    }
    let alignment = mem::align_of::<Header>().max(mem::align_of::<Slot>());
    let offset = slot_offset()?;
    let bytes = offset.checked_add(config.capacity.checked_mul(mem::size_of::<Slot>())?)?;
    Some(Layout { bytes, alignment })
}
fn slot_offset() -> Option<usize> {
    let alignment = mem::align_of::<Slot>();
    mem::size_of::<Header>()
        .div_ceil(alignment)
        .checked_mul(alignment)
}
pub(super) fn arena_region(pointer: *mut c_void, length: usize) -> Option<Region> {
    let region = crate::abi_support::region(pointer.cast::<u8>(), length)?;
    (length >= mem::size_of::<Header>() && pointer.addr().is_multiple_of(mem::align_of::<Header>()))
        .then_some(region)
}
/// Caller supplies stable initialized storage of this build, exclusive until deinit.
pub(super) unsafe fn load<'a>(
    pointer: *mut c_void,
    length: usize,
    role: Role,
) -> Result<(&'a mut Header, &'a mut [Slot]), i32> {
    arena_region(pointer, length).ok_or(ARG)?;
    if unsafe { pointer.cast::<u64>().read() } != role.magic() {
        return Err(STATE);
    }
    let header = unsafe { &mut *pointer.cast::<Header>() };
    if header.length != length
        || layout(header.config).is_none_or(|layout| {
            layout.bytes > length || !pointer.addr().is_multiple_of(layout.alignment)
        })
    {
        return Err(STATE);
    }
    let offset = slot_offset().ok_or(ARG)?;
    let slots = unsafe {
        slice::from_raw_parts_mut(
            pointer.byte_add(offset).cast::<Slot>(),
            header.config.capacity,
        )
    };
    Ok((header, slots))
}
pub(super) fn member_regions(member: Member, role: Role) -> Result<[Region; 2], i32> {
    let arena = crate::abi_support::region(member.arena.cast::<u8>(), member.length).ok_or(ARG)?;
    let context = crate::abi_support::region(member.io.context.cast::<u8>(), member.context_bytes)
        .ok_or(ARG)?;
    if member.length < role.minimum()
        || member.io.receive.is_none()
        || member.io.transmit.is_none()
        || member.io.context.is_null() != (member.context_bytes == 0)
        || member
            .length
            .checked_add(member.context_bytes)
            .is_none_or(|minimum| member.buffered_octets < minimum)
        || !crate::abi_support::separate(&[arena, context])
    {
        return Err(ARG);
    }
    Ok([arena, context])
}
/// Validate disjoint metadata-backed regions before even borrowing an original connection State.
pub(super) unsafe fn preflight(
    slots: &[Slot],
    group: Region,
    output: Region,
    candidate: Option<Member>,
    role: Role,
) -> Result<(), i32> {
    if !crate::abi_support::separate(&[group, output]) {
        return Err(ARG);
    }
    for (index, slot) in slots.iter().enumerate().filter(|(_, slot)| slot.occupied) {
        let regions = member_regions(slot.member, role)?;
        if !crate::abi_support::separate(&[group, output, regions[0], regions[1]]) {
            return Err(ARG);
        }
        for other in slots[..index].iter().filter(|slot| slot.occupied) {
            let other = member_regions(other.member, role)?;
            if !crate::abi_support::separate(&[regions[0], regions[1], other[0], other[1]]) {
                return Err(ARG);
            }
        }
        if let Some(candidate) = candidate {
            let candidate = member_regions(candidate, role)?;
            if !crate::abi_support::separate(&[regions[0], regions[1], candidate[0], candidate[1]])
            {
                return Err(ARG);
            }
        }
    }
    if let Some(candidate) = candidate {
        let regions = member_regions(candidate, role)?;
        if !crate::abi_support::separate(&[group, output, regions[0], regions[1]]) {
            return Err(ARG);
        }
    }
    for slot in slots.iter().filter(|slot| slot.occupied) {
        unsafe { role.metadata(slot.member) }.ok_or(STATE)?;
    }
    if let Some(candidate) = candidate {
        let state = unsafe { role.metadata(candidate) }.ok_or(STATE)?;
        if state.stopped {
            return Err(STATE);
        }
    }
    Ok(())
}
pub(crate) fn out_region<T>(pointer: *mut T) -> Result<Region, i32> {
    if pointer.is_null() {
        return Err(ARG);
    }
    crate::abi_support::region(pointer, 1).ok_or(ARG)
}
pub(super) unsafe fn usage(
    slots: &[Slot],
    candidate: Option<Member>,
    role: Role,
) -> Result<AdmissionSnapshot, AdmissionError> {
    let mut result = AdmissionSnapshot {
        connections: 0,
        handshakes: 0,
        buffered_octets: 0,
    };
    for member in slots
        .iter()
        .filter(|slot| slot.occupied)
        .map(|slot| slot.member)
        .chain(candidate)
    {
        result.connections += 1;
        result.buffered_octets = result
            .buffered_octets
            .checked_add(member.buffered_octets)
            .ok_or(AdmissionError::BufferedOctetLimit)?;
        let state = unsafe { role.metadata(member) }.ok_or(AdmissionError::InvalidLimits)?;
        if matches!(state.phase, MmsPhase::Starting | MmsPhase::Requested) {
            result.handshakes += 1;
        }
    }
    Ok(result)
}
pub(super) unsafe fn slots_pointer(pointer: *mut c_void) -> *mut Slot {
    unsafe {
        pointer
            .byte_add(slot_offset().expect("validated group layout"))
            .cast::<Slot>()
    }
}
