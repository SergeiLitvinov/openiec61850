//! Transfer the original runtime into a new independent region without cross-region aliases.
use super::{
    ARGUMENT, CallerBrcbHistorySlot, CallerReportMember, EMPTY, HistoryState, MAGIC,
    OpenIec61850ArenaBrcbHistoryConfig, OpenIec61850ArenaBrcbHistoryRef, RESOURCE, STATE, ptr,
    ranges_overlap, reserve, slice, state, valid_byte_range,
};
/// Move original retained history/control into a fresh larger or smaller region, changing only
/// record-slot capacity. Query layout using the original config with maximum_records changed.
/// Every retained record must fit; no eviction or history purge occurs. On success the original
/// header is invalidated and its entire region can be reclaimed; the replacement owns every
/// remaining slot, payload and scratch reference. Update the caller's history reference.
///
/// Preserves EntryID range, records, loss/purge accounting, segment cursor, principal, reservation,
/// clocks and encoder quotas. No packets/remote ACK are inferred. Any admission failure preserves
/// both regions, including the replacement header/bytes. All checks precede construction/copy;
/// only infallible original-runtime relocation and ownership transfer remain afterwards.
/// # Safety
/// Original live exclusive source and independent exclusive writable replacement, correctly
/// aligned and zero first eight bytes. No outstanding aliases/views/callbacks into either region.
/// Serialize all calls; never move/copy an opaque live region with memcpy.
/// # Panics
/// Only if private fresh-storage construction contradicts complete relocation preflight.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_history_relocate(
    source: OpenIec61850ArenaBrcbHistoryRef,
    replacement: OpenIec61850ArenaBrcbHistoryRef,
    maximum_records: usize,
) -> i32 {
    if !valid_byte_range(source.arena.cast(), source.length)
        || !valid_byte_range(replacement.arena.cast(), replacement.length)
        || ranges_overlap(
            source.arena.cast(),
            source.length,
            replacement.arena.cast(),
            replacement.length,
        )
    {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(source) }) else {
        return STATE;
    };
    let config = OpenIec61850ArenaBrcbHistoryConfig {
        maximum_records,
        ..s.config
    };
    let Some((regions, offsets)) = reserve(config) else {
        return ARGUMENT;
    };
    let layout = regions.layout();
    if replacement.length < layout.bytes
        || !replacement.arena.addr().is_multiple_of(layout.alignment)
    {
        return ARGUMENT;
    }
    if unsafe { replacement.arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    if maximum_records < s.runtime.history().len() {
        return RESOURCE;
    }
    let base = replacement.arena.cast::<u8>();
    let slots = unsafe {
        replacement
            .arena
            .byte_add(offsets[0])
            .cast::<CallerBrcbHistorySlot<'static>>()
    };
    for index in 0..maximum_records {
        let bytes = unsafe {
            slice::from_raw_parts_mut(
                base.add(offsets[1] + index * config.maximum_record_bytes),
                config.maximum_record_bytes,
            )
        };
        unsafe {
            slots.add(index).write(CallerBrcbHistorySlot::new(bytes));
        }
    }
    let members = unsafe {
        replacement
            .arena
            .byte_add(offsets[2])
            .cast::<CallerReportMember<'static>>()
    };
    for index in 0..config.encoding.maximum_members {
        unsafe {
            members.add(index).write(EMPTY);
        }
    }
    let mut slots = unsafe { slice::from_raw_parts_mut(slots, maximum_records) };
    s.runtime
        .relocate_history(&mut slots)
        .expect("preflighted fresh slots with original byte capacity");
    // All original runtime references now point into replacement. The returned old slots are
    // not retained anywhere. Move the runtime once and invalidate its original owner first.
    s.magic = 0;
    let runtime = unsafe { ptr::read(&raw const s.runtime) };
    unsafe {
        replacement
            .arena
            .cast::<HistoryState>()
            .write(HistoryState {
                magic: MAGIC,
                length: replacement.length,
                config,
                runtime,
                members_offset: offsets[2],
                inclusion_offset: offsets[3],
                output_offset: offsets[4],
            });
    }
    0
}
