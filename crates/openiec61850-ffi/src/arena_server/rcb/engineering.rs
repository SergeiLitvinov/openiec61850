//! Inactive owned text/value banks for atomic native engineering.
use super::{
    ARGUMENT, CallerMmsRcbBinding, CallerMmsReportChangeBuffer, CallerMmsReportChangeSlot,
    CallerMmsReportRuntime, CallerRcbReference, OpenIec61850ArenaServerRcbBinding as Binding,
    OpenIec61850ArenaServerRcbConfig as Config, OpenIec61850ArenaServerRcbLayout,
    OpenIec61850ArenaServerRcbMember as Member, RcbState, Regions, ReportOptions, STATE,
    TEXT_BYTES, build, c_void, class, data_limits, external, layout_capacity, ptr,
    reserve_capacity, slice, state, text, valid_byte_range,
};
pub(in crate::arena_server) struct Prepared<'a> {
    pub runtime: &'a mut CallerMmsReportRuntime<'static, 'static, 'static>,
    pub binding: &'a mut CallerMmsRcbBinding<'static>,
    pub config: &'a mut Config,
    pub bank: &'a mut usize,
    pub proposed: CallerMmsRcbBinding<'static>,
    pub replacement: CallerMmsReportChangeBuffer<'static, 'static, 'static>,
}
/// All complete owners and used descriptors have been checked externally before this call.
/// Only inactive bytes change until the original Rust producer transaction commits.
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit owned arena, copied profile and caller reference scratch"
)]
pub(in crate::arena_server) unsafe fn prepare<'a>(
    arena: *mut c_void,
    length: usize,
    binding: Binding,
    members: &[Member],
    options: [u8; 2],
    revision: u32,
    references: &mut [Option<&'static str>],
) -> Result<Prepared<'a>, i32> {
    let owner = unsafe { state(arena, length) }.ok_or(STATE)?;
    if members.len() > owner.capacity || references.len() != members.len() {
        return Err(ARGUMENT);
    }
    let proposed_config = Config {
        members: members.len(),
        options,
        configuration_revision: revision,
        ..owner.config
    };
    if !build::valid_inputs(arena, length, proposed_config, binding, members)
        || ReportOptions::from_wire(options).is_err()
    {
        return Err(ARGUMENT);
    }
    let mut layout = Regions::new::<RcbState>();
    let offsets = reserve_capacity(&mut layout, owner.config, owner.capacity).ok_or(STATE)?;
    let bank = 1 - owner.bank;
    let base = arena.cast::<u8>();
    let inputs = [
        binding.domain,
        binding.logical_node,
        binding.name,
        binding.report_id,
        binding.data_set,
    ];
    let mut copied = [""; 5];
    let mut offset = offsets[4] + bank * TEXT_BYTES;
    for ((target, input), capacity) in copied.iter_mut().zip(inputs).zip([64, 64, 64, 129, 129]) {
        *target = unsafe {
            build::copy_text(
                base.add(offset),
                text(arena, length, input, capacity).ok_or(ARGUMENT)?,
            )
        };
        offset += capacity;
    }
    let slot_pointer = unsafe {
        arena
            .byte_add(offsets[0])
            .cast::<CallerMmsReportChangeSlot<'static, 'static>>()
            .add(bank * owner.capacity)
    };
    for (index, member) in members.iter().enumerate() {
        let reference = if member.present == 1 {
            Some(unsafe {
                build::copy_text(
                    base.add(offsets[5] + (bank * owner.capacity + index) * 129),
                    text(arena, length, member.reference, 129).ok_or(ARGUMENT)?,
                )
            })
        } else {
            None
        };
        references[index] = reference;
        let bytes = unsafe {
            slice::from_raw_parts_mut(
                base.add(
                    offsets[6] + (bank * owner.capacity + index) * owner.config.maximum_value_bytes,
                ),
                owner.config.maximum_value_bytes,
            )
        };
        unsafe {
            slot_pointer
                .add(index)
                .write(CallerMmsReportChangeSlot::new(reference, bytes));
        }
    }
    let replacement = CallerMmsReportChangeBuffer::attach(
        unsafe { slice::from_raw_parts_mut(slot_pointer, members.len()) },
        owner.runtime.changes().buffer_time(),
        data_limits(owner.config),
        owner.capacity.max(1),
    )
    .map_err(|_| STATE)?;
    let [domain, ln, name, report_id, data_set] = copied;
    let proposed = CallerMmsRcbBinding {
        reference: CallerRcbReference::new(domain, ln, name, class(owner.config).ok_or(STATE)?)
            .map_err(|_| ARGUMENT)?,
        report_id,
        data_set,
        options: ReportOptions::from_wire(options).map_err(|_| ARGUMENT)?,
        configuration_revision: revision,
    };
    Ok(Prepared {
        runtime: &mut owner.runtime,
        binding: &mut owner.binding,
        config: &mut owner.config,
        bank: &mut owner.bank,
        proposed,
        replacement,
    })
}
/// Query owned double-bank storage with explicit future member capacity, 0..1024.
/// Existing config.members is the initial active count and cannot exceed capacity.
/// # Safety
/// Writable aligned output; preserved on refusal.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_capacity_layout(
    config: super::OpenIec61850ArenaServerRcbConfig,
    capacity: usize,
    out: *mut OpenIec61850ArenaServerRcbLayout,
) -> i32 {
    if !external(ptr::null_mut(), 0, out, 1) {
        return ARGUMENT;
    }
    let Some(layout) = layout_capacity(config, capacity) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(layout);
    }
    0
}
/// Initialize original owned RCB banks with room for later member-count changes.
/// All source strings are copied; starts disabled/unreserved, without allocation or I/O.
/// # Safety
/// Stable exclusive aligned writable queried zero-header region; valid external input spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_capacity_init(
    arena: *mut c_void,
    length: usize,
    config: super::OpenIec61850ArenaServerRcbConfig,
    capacity: usize,
    binding: super::OpenIec61850ArenaServerRcbBinding,
    members: *const super::OpenIec61850ArenaServerRcbMember,
    count: usize,
) -> i32 {
    let Some(layout) = layout_capacity(config, capacity) else {
        return ARGUMENT;
    };
    if length < layout.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(layout.alignment)
        || count != config.members
        || !external(arena, length, members, count)
    {
        return ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let members = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(members, count) }
    };
    if !build::valid_inputs(arena, length, config, binding, members) {
        return ARGUMENT;
    }
    let Some(value) = (unsafe { build::build(arena, length, config, binding, members, capacity) })
    else {
        return ARGUMENT;
    };
    unsafe {
        arena.cast::<RcbState>().write(value);
    }
    0
}
