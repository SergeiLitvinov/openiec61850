//! Fixed-region native server RCB lifecycle/configuration over the shared caller runtime.
mod build;
mod ied;
mod scl;
pub(in crate::arena_server) use ied::ied_reports_overlap;
pub(in crate::arena_server) use ied::publication as setting_publication;
pub(in crate::arena_server) use ied::visit_ied_regions;
pub use ied::*;
pub(in crate::arena_server) use ied::{validate_ied_reports, with_ied_reports};
pub use scl::*;
pub(in crate::arena_server) mod engineering;
pub use engineering::{
    openiec61850_arena_server_rcb_capacity_init, openiec61850_arena_server_rcb_capacity_layout,
};
mod control;
mod dispatch;
mod lifecycle;
pub use lifecycle::*;
pub(in crate::arena_server) mod events;
mod publication;
use super::reports::outbox::Regions;
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OpenIec61850Bytes, c_void, mem, ptr, ranges_overlap, slice, valid_byte_range,
};
pub(in crate::arena_server) use control::decode as decode_command;
pub use control::*;
pub(in crate::arena_server) use dispatch::valid as valid_policy;
pub use dispatch::*;
pub use events::*;
use openiec61850_mms::{
    caller_ied::{
        rcb::{
            CallerRcbAttribute, CallerRcbReference, ReportOptions, TriggerOptions, UrcbAttribute,
        },
        report::ReportClass,
    },
    data::DataLimits,
    server::{
        CallerMmsRcbBinding, CallerMmsReportAssociation, CallerMmsReportChangeBuffer,
        CallerMmsReportChangeSlot, CallerMmsReportCommand, CallerMmsReportRuntime,
        CallerMmsReportSampleConfig, ServerServiceLimits,
    },
    variable_access::WriteResult,
};
pub(in crate::arena_server) use publication::validate_sampling;
pub use publication::*;
const MAGIC: u64 = 0x6185_0a00_2cb0_0003;
const TEXT_BYTES: usize = 64 * 3 + 129 * 2;
/// Fixed-region server RCB limits and initial scalar profile. No allocator/driver is installed.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerRcbConfig {
    /// 1 URCB eight-bit counter, 2 BRCB sixteen-bit counter. Retained BR history uses a
    /// separate ArenaBrcbHistory region attached through dispatch_rcb_history.
    pub class_: u32,
    /// Exact configured data-set positions, 0..=1024.
    pub members: usize,
    /// Copied projected value capacity per position, 1..=1048576.
    pub maximum_value_bytes: usize,
    /// Read/Write command/attribute slots, 1..=64.
    pub maximum_attributes: usize,
    /// Complete service PDU bound, 256..=1048576; negotiated server limit also applies.
    pub maximum_pdu: usize,
    /// Shared Data nesting bound, 1..=32.
    pub maximum_depth: usize,
    /// Shared Data nodes per value, 1..=65536.
    pub maximum_nodes: usize,
    /// Explicit unsigned32 first-event window in milliseconds.
    pub buffer_time_ms: u32,
    /// Unsigned32 integrity milliseconds; zero disables periodic snapshots.
    pub integrity_period_ms: u32,
    /// Shared TrgOps wire octet; reserved/padding bits must be zero.
    pub trigger_options: u32,
    /// Shared OptFlds two wire octets; padding/reserved bits must be zero.
    pub options: [u8; 2],
    /// Initial logical SqNum, URCB <=255/BRCB <=65535.
    pub sequence: u32,
    /// Explicit engineering ConfRev, no synthetic data-set rebind.
    pub configuration_revision: u32,
}
/// Transient engineering strings; init copies every byte into its own fixed region.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerRcbBinding {
    /// Conservative identifier, 1..=64 ASCII bytes.
    pub domain: OpenIec61850Bytes,
    /// Conservative LN identifier, with shared mapped-item suffix headroom.
    pub logical_node: OpenIec61850Bytes,
    /// Conservative RCB identifier, with shared mapped-item suffix headroom.
    pub name: OpenIec61850Bytes,
    /// Printable ASCII RptID, <=129 bytes.
    pub report_id: OpenIec61850Bytes,
    /// Printable ASCII DatSet, <=129 bytes; fixed engineering identity.
    pub data_set: OpenIec61850Bytes,
}
/// One transient fixed data-set reference; array position is its original index.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerRcbMember {
    /// Exactly zero/one; absent references require zero length.
    pub present: u32,
    /// Printable ASCII <=129 bytes, copied when present. Required by data-reference OptFlds.
    pub reference: OpenIec61850Bytes,
}
/// Exact opaque-region requirements for this binary, never a serialized Rust layout.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerRcbLayout {
    /// Minimum writable byte extent.
    pub bytes: usize,
    /// Fixed base alignment until deinit.
    pub alignment: usize,
}
#[repr(C)]
struct RcbState {
    magic: u64,
    length: usize,
    config: OpenIec61850ArenaServerRcbConfig,
    capacity: usize,
    bank: usize,
    source_namespace: u64,
    runtime: CallerMmsReportRuntime<'static, 'static, 'static>,
    binding: CallerMmsRcbBinding<'static>,
    attributes: &'static mut [CallerRcbAttribute],
    commands: &'static mut [CallerMmsReportCommand],
    results: &'static mut [WriteResult],
}
pub(in crate::arena_server) unsafe fn with_bound_runtime<R>(
    arena: *mut c_void,
    length: usize,
    call: impl FnOnce(
        &mut CallerMmsReportRuntime<'static, 'static, 'static>,
        CallerMmsRcbBinding<'static>,
    ) -> R,
) -> Result<R, i32> {
    let s = unsafe { state(arena, length) }.ok_or(STATE)?;
    Ok(call(&mut s.runtime, s.binding))
}
pub(in crate::arena_server) unsafe fn runtime_and_binding<'a>(
    arena: *mut c_void,
    length: usize,
) -> Result<
    (
        &'a mut CallerMmsReportRuntime<'static, 'static, 'static>,
        CallerMmsRcbBinding<'static>,
    ),
    i32,
> {
    let state = unsafe { state(arena, length) }.ok_or(STATE)?;
    Ok((&mut state.runtime, state.binding))
}
pub(in crate::arena_server) unsafe fn runtime<'a>(
    arena: *mut c_void,
    length: usize,
) -> Result<&'a mut CallerMmsReportRuntime<'static, 'static, 'static>, i32> {
    Ok(&mut unsafe { state(arena, length) }.ok_or(STATE)?.runtime)
}
fn class(c: OpenIec61850ArenaServerRcbConfig) -> Option<ReportClass> {
    match c.class_ {
        1 => Some(ReportClass::Unbuffered),
        2 => Some(ReportClass::Buffered),
        _ => None,
    }
}
fn profile(c: OpenIec61850ArenaServerRcbConfig) -> Option<CallerMmsReportSampleConfig> {
    let class = class(c)?;
    let sequence = u16::try_from(c.sequence).ok()?;
    if c.members > 1024
        || !(1..=1_048_576).contains(&c.maximum_value_bytes)
        || !(1..=64).contains(&c.maximum_attributes)
        || !(256..=1_048_576).contains(&c.maximum_pdu)
        || !(1..=32).contains(&c.maximum_depth)
        || !(1..=65536).contains(&c.maximum_nodes)
        || (class == ReportClass::Unbuffered && sequence > 255)
    {
        return None;
    }
    ReportOptions::from_wire(c.options).ok()?;
    Some(CallerMmsReportSampleConfig {
        class,
        triggers: TriggerOptions::from_wire(u8::try_from(c.trigger_options).ok()?).ok()?,
        integrity_period: (c.integrity_period_ms != 0).then_some(u64::from(c.integrity_period_ms)),
    })
}
fn data_limits(c: OpenIec61850ArenaServerRcbConfig) -> DataLimits {
    DataLimits {
        max_encoded_size: c.maximum_value_bytes,
        max_value_octets: c.maximum_value_bytes,
        max_depth: c.maximum_depth,
        max_values: c.maximum_nodes,
    }
}
fn limits(c: OpenIec61850ArenaServerRcbConfig) -> ServerServiceLimits {
    let mut limits = ServerServiceLimits {
        max_pdu_size: c.maximum_pdu,
        ..Default::default()
    };
    limits.negative.max_pdu_size = c.maximum_pdu;
    limits.services.variables.max_items = c.maximum_attributes;
    limits.services.variables.data = data_limits(c);
    limits
}
fn layout(c: OpenIec61850ArenaServerRcbConfig) -> Option<OpenIec61850ArenaServerRcbLayout> {
    layout_capacity(c, c.members)
}
fn layout_capacity(
    c: OpenIec61850ArenaServerRcbConfig,
    capacity: usize,
) -> Option<OpenIec61850ArenaServerRcbLayout> {
    profile(c)?;
    let mut r = Regions::new::<RcbState>();
    reserve_capacity(&mut r, c, capacity)?;
    let result = r.layout();
    Some(OpenIec61850ArenaServerRcbLayout {
        bytes: result.bytes,
        alignment: result.alignment,
    })
}
fn reserve_capacity(
    r: &mut Regions,
    c: OpenIec61850ArenaServerRcbConfig,
    capacity: usize,
) -> Option<[usize; 7]> {
    if capacity < c.members || capacity > 1024 {
        return None;
    }
    Some([
        r.reserve::<CallerMmsReportChangeSlot<'static, 'static>>(capacity * 2)?,
        r.reserve::<CallerRcbAttribute>(c.maximum_attributes)?,
        r.reserve::<CallerMmsReportCommand>(c.maximum_attributes)?,
        r.reserve::<WriteResult>(c.maximum_attributes)?,
        r.reserve::<u8>(TEXT_BYTES * 2)?,
        r.reserve::<u8>(capacity.checked_mul(129)?.checked_mul(2)?)?,
        r.reserve::<u8>(
            capacity
                .checked_mul(c.maximum_value_bytes)?
                .checked_mul(2)?,
        )?,
    ])
}
fn external<T>(arena: *mut c_void, length: usize, data: *const T, count: usize) -> bool {
    if count == 0 {
        return true;
    }
    let Some(bytes) = mem::size_of::<T>().checked_mul(count) else {
        return false;
    };
    valid_byte_range(data.cast(), bytes)
        && data.addr().is_multiple_of(mem::align_of::<T>())
        && !ranges_overlap(arena.cast(), length, data.cast(), bytes)
}
unsafe fn read_state<'a>(arena: *mut c_void, length: usize) -> Option<&'a RcbState> {
    if length < mem::size_of::<RcbState>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<RcbState>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let s = unsafe { &*arena.cast::<RcbState>() };
    (s.length == length).then_some(s)
}
unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut RcbState> {
    unsafe { read_state(arena, length) }?;
    Some(unsafe { &mut *arena.cast::<RcbState>() })
}
pub(in crate::arena_server) unsafe fn read_runtime<'a>(
    arena: *mut c_void,
    length: usize,
) -> Result<&'a CallerMmsReportRuntime<'static, 'static, 'static>, i32> {
    Ok(&unsafe { read_state(arena, length) }.ok_or(STATE)?.runtime)
}
fn bytes<'a>(
    arena: *mut c_void,
    length: usize,
    input: OpenIec61850Bytes,
    maximum: usize,
) -> Option<&'a [u8]> {
    if input.length > maximum || !external(arena, length, input.data, input.length) {
        return None;
    }
    if input.length == 0 {
        Some(&[])
    } else {
        Some(unsafe { slice::from_raw_parts(input.data, input.length) })
    }
}
fn text<'a>(
    arena: *mut c_void,
    length: usize,
    input: OpenIec61850Bytes,
    maximum: usize,
) -> Option<&'a str> {
    core::str::from_utf8(bytes(arena, length, input, maximum)?).ok()
}
fn printable(value: &str) -> bool {
    value.len() <= 129 && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}
/// Query exact server RCB region requirements without allocation or side effects.
/// # Safety
/// Writable aligned output; failure preserves every output field.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_layout(
    config: OpenIec61850ArenaServerRcbConfig,
    output: *mut OpenIec61850ArenaServerRcbLayout,
) -> i32 {
    if output.is_null()
        || !output
            .addr()
            .is_multiple_of(mem::align_of::<OpenIec61850ArenaServerRcbLayout>())
    {
        return ARGUMENT;
    }
    let Some(required) = layout(config) else {
        return ARGUMENT;
    };
    unsafe {
        output.write(required);
    }
    0
}
/// Initialize one independent stable zero-header region with copied engineering identities.
/// All spans/descriptors must be outside the entire region. No source pointer, allocator,
/// driver or callback is retained; successful init starts disabled/unreserved.
/// # Safety
/// Exclusive aligned writable region with queried extent and zero first eight bytes;
/// readable immutable arrays/spans for this call. Serialize all calls; never move live state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerRcbConfig,
    binding: OpenIec61850ArenaServerRcbBinding,
    members: *const OpenIec61850ArenaServerRcbMember,
    count: usize,
) -> i32 {
    let Some(required) = layout(config) else {
        return ARGUMENT;
    };
    if length < required.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(required.alignment)
        || count != config.members
        || !external(arena, length, members, count)
    {
        return ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let inputs = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(members, count) }
    };
    if !build::valid_inputs(arena, length, config, binding, inputs) {
        return ARGUMENT;
    }
    let Some(value) =
        (unsafe { build::build(arena, length, config, binding, inputs, config.members) })
    else {
        return ARGUMENT;
    };
    unsafe {
        arena.cast::<RcbState>().write(value);
    }
    0
}
/// Drop live references and invalidate the region; no bytes are scrubbed and no I/O occurs.
/// # Safety
/// Exclusive original region, no outstanding views/callbacks or concurrent operations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    s.magic = 0;
    unsafe {
        ptr::drop_in_place(s);
    }
    0
}
