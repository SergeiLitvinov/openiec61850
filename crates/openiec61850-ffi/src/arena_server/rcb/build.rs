//! Copy-then-bind construction; only references into the caller's fixed region survive init.
use super::{
    CallerMmsRcbBinding, CallerMmsReportChangeBuffer, CallerMmsReportChangeSlot,
    CallerMmsReportCommand, CallerMmsReportRuntime, CallerRcbAttribute, CallerRcbReference, MAGIC,
    OpenIec61850ArenaServerRcbBinding, OpenIec61850ArenaServerRcbConfig,
    OpenIec61850ArenaServerRcbMember, RcbState, Regions, ReportOptions, UrcbAttribute, WriteResult,
    c_void, class, data_limits, printable, profile, reserve_capacity, slice, text,
};
fn strings<'a>(
    arena: *mut c_void,
    length: usize,
    b: OpenIec61850ArenaServerRcbBinding,
) -> Option<[&'a str; 5]> {
    Some([
        text(arena, length, b.domain, 64)?,
        text(arena, length, b.logical_node, 64)?,
        text(arena, length, b.name, 64)?,
        text(arena, length, b.report_id, 129)?,
        text(arena, length, b.data_set, 129)?,
    ])
}
pub(super) fn valid_inputs(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaServerRcbConfig,
    binding: OpenIec61850ArenaServerRcbBinding,
    members: &[OpenIec61850ArenaServerRcbMember],
) -> bool {
    let Some(values) = strings(arena, length, binding) else {
        return false;
    };
    if CallerRcbReference::new(
        values[0],
        values[1],
        values[2],
        class(c).expect("validated class"),
    )
    .is_err()
        || !printable(values[3])
        || !printable(values[4])
    {
        return false;
    }
    for member in members {
        if member.present > 1 || (member.present == 0 && member.reference.length != 0) {
            return false;
        }
        if member.present == 1 {
            let Some(value) = text(arena, length, member.reference, 129) else {
                return false;
            };
            if !printable(value) {
                return false;
            }
        } else if c.options[0] & 4 != 0 {
            return false;
        }
    }
    true
}
pub(super) unsafe fn copy_text(target: *mut u8, source: &str) -> &'static str {
    let copied = unsafe { slice::from_raw_parts_mut(target, source.len()) };
    copied.copy_from_slice(source.as_bytes());
    core::str::from_utf8(copied).expect("validated copied UTF-8")
}
pub(super) unsafe fn build(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaServerRcbConfig,
    binding: OpenIec61850ArenaServerRcbBinding,
    members: &[OpenIec61850ArenaServerRcbMember],
    capacity: usize,
) -> Option<RcbState> {
    let input = strings(arena, length, binding)?;
    let mut regions = Regions::new::<RcbState>();
    let offsets = reserve_capacity(&mut regions, c, capacity)?;
    let base = arena.cast::<u8>();
    let strings = unsafe { base.add(offsets[4]) };
    let mut copied = [""; 5];
    let mut offset = 0;
    for (index, capacity) in [64, 64, 64, 129, 129].into_iter().enumerate() {
        copied[index] = unsafe { copy_text(strings.add(offset), input[index]) };
        offset += capacity;
    }
    let [domain, ln, name, report_id, data_set] = copied;
    let slots = unsafe {
        arena
            .byte_add(offsets[0])
            .cast::<CallerMmsReportChangeSlot<'static, 'static>>()
    };
    for (index, member) in members.iter().enumerate() {
        let reference = if member.present == 1 {
            Some(unsafe {
                copy_text(
                    base.add(offsets[5] + index * 129),
                    text(arena, length, member.reference, 129)?,
                )
            })
        } else {
            None
        };
        let bytes = unsafe {
            slice::from_raw_parts_mut(
                base.add(offsets[6] + index * c.maximum_value_bytes),
                c.maximum_value_bytes,
            )
        };
        unsafe {
            slots
                .add(index)
                .write(CallerMmsReportChangeSlot::new(reference, bytes));
        }
    }
    let slots = unsafe { slice::from_raw_parts_mut(slots, c.members) };
    let changes = CallerMmsReportChangeBuffer::attach(
        slots,
        u64::from(c.buffer_time_ms),
        data_limits(c),
        c.members.max(1),
    )
    .ok()?;
    let runtime =
        CallerMmsReportRuntime::new(profile(c)?, u16::try_from(c.sequence).ok()?, changes).ok()?;
    let attributes = unsafe { arena.byte_add(offsets[1]).cast::<CallerRcbAttribute>() };
    let commands = unsafe { arena.byte_add(offsets[2]).cast::<CallerMmsReportCommand>() };
    let results = unsafe { arena.byte_add(offsets[3]).cast::<WriteResult>() };
    for index in 0..c.maximum_attributes {
        unsafe {
            attributes
                .add(index)
                .write(CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportId));
            commands
                .add(index)
                .write(CallerMmsReportCommand::Enable(false));
            results.add(index).write(WriteResult::Success);
        }
    }
    Some(RcbState {
        magic: MAGIC,
        length,
        config: c,
        capacity,
        bank: 0,
        source_namespace: 0,
        runtime,
        binding: CallerMmsRcbBinding {
            reference: CallerRcbReference::new(domain, ln, name, class(c)?).ok()?,
            report_id,
            data_set,
            options: ReportOptions::from_wire(c.options).ok()?,
            configuration_revision: c.configuration_revision,
        },
        attributes: unsafe { slice::from_raw_parts_mut(attributes, c.maximum_attributes) },
        commands: unsafe { slice::from_raw_parts_mut(commands, c.maximum_attributes) },
        results: unsafe { slice::from_raw_parts_mut(results, c.maximum_attributes) },
    })
}
