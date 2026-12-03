//! Native fixed-region retained history over the shared BRCB runtime, never a second server.
mod atomic;
pub use atomic::*;
mod capture;
mod delivery;
mod relocation;
mod scheduling;
use super::reports::outbox::Regions;
use super::{c_void, mem, output, ptr, ranges_overlap, slice, valid_byte_range};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE,
};
use crate::{OpenIec61850ArenaReportProducerLimits, OpenIec61850Bytes};
pub use capture::*;
pub use delivery::*;
use openiec61850_mms::{
    caller_ied::report::{CallerIedReportEncodeLimits, CallerReportMember},
    data::DataLimits,
    server::{CallerBrcbHistory, CallerBrcbHistorySlot, CallerBrcbReportRuntime},
    variable_access::{
        BorrowedAccessResult, VariableAccessLimits, information_report::InformationReportLimits,
    },
};
pub use relocation::*;
pub use scheduling::*;
const MAGIC: u64 = 0x6185_0a00_b2cb_0001;
const EMPTY: CallerReportMember<'static> = CallerReportMember {
    index: 0,
    reference: None,
    reason: None,
    value: BorrowedAccessResult::Failure(0),
};
/// Caller-owned volatile logical history limits, separate from transient sockets and RCB windows.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaBrcbHistoryConfig {
    /// Independent complete logical records, 1..=1024; overflow evicts whole oldest records.
    pub maximum_records: usize,
    /// Bytes per complete logical record and transient segment, 256..=1048576.
    pub maximum_record_bytes: usize,
    /// Explicit report grammar quotas; class must be 2, maximum_members 1..=1024.
    pub encoding: OpenIec61850ArenaReportProducerLimits,
    /// First unique nonzero opaque EntryID as a big-endian integer; never reuse after reinit.
    pub seed: u64,
}
/// Build-specific fixed-region requirements, never a serialized Rust ABI.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaBrcbHistoryLayout {
    /// Required writable extent.
    pub bytes: usize,
    /// Fixed base alignment until deinit.
    pub alignment: usize,
}
/// Explicit original stable history region. It must remain live across transient MMS connections.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaBrcbHistoryRef {
    /// Live exclusive region base.
    pub arena: *mut c_void,
    /// Exact original initialized extent.
    pub length: usize,
}
/// Copied observations; no cursor, record, principal or payload pointers escape.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaBrcbHistoryInfo {
    /// Complete retained reports, including locally admitted reports.
    pub records: usize,
    /// Current logical-record capacity.
    pub capacity: usize,
    /// Whole reports lost to capacity, excluding administrative purge.
    pub lost: u64,
    /// Next opaque big-endian EntryID; no wire sequence or remote acknowledgement claim.
    pub next_entry_id: [u8; 8],
    /// Zero/one current wire delivery enable.
    pub enabled: u32,
}
/// Original immutable logical-record metadata, copied without reading the process model.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaBrcbRecordInfo {
    /// Original opaque EntryID.
    pub entry_id: [u8; 8],
    /// Original event time.
    pub time: [u8; 6],
    /// Complete logical record size before transport segmentation.
    pub encoded_bytes: usize,
    /// One for a named-source capture, zero for a legacy/unqualified append.
    pub qualified: u32,
    /// Original capture model namespace, zero when unqualified.
    pub model_namespace: u64,
    /// Original capture model generation, zero when unqualified.
    pub model_generation: u64,
    /// Original retained definition identity, all-zero when unqualified.
    pub data_set: crate::OpenIec61850ArenaNamedListIdentity,
    /// Original explicit capture ConfRev, zero when unqualified.
    pub configuration_revision: u32,
}
#[repr(C)]
pub(super) struct HistoryState {
    magic: u64,
    length: usize,
    pub(super) config: OpenIec61850ArenaBrcbHistoryConfig,
    pub(super) runtime: CallerBrcbReportRuntime<'static, 'static>,
    members_offset: usize,
    pub(super) inclusion_offset: usize,
    output_offset: usize,
}
fn limits(c: OpenIec61850ArenaBrcbHistoryConfig) -> Option<CallerIedReportEncodeLimits> {
    let e = c.encoding;
    if !(1..=1024).contains(&c.maximum_records)
        || !(256..=1_048_576).contains(&c.maximum_record_bytes)
        || e.class_ != 2
        || !(1..=1024).contains(&e.maximum_members)
        || !(1..=65536).contains(&e.maximum_fields)
        || !(1..=32).contains(&e.maximum_depth)
        || !(1..=65536).contains(&e.maximum_nodes)
        || !(1..=1_048_576).contains(&e.maximum_value_bytes)
        || c.seed == 0
        || c.seed == u64::MAX
    {
        return None;
    }
    Some(CallerIedReportEncodeLimits {
        maximum_members: e.maximum_members,
        report: InformationReportLimits {
            max_pdu_size: c.maximum_record_bytes,
            variables: VariableAccessLimits {
                max_items: e.maximum_fields,
                data: DataLimits {
                    max_encoded_size: e.maximum_value_bytes,
                    max_value_octets: e.maximum_value_bytes,
                    max_depth: e.maximum_depth,
                    max_values: e.maximum_nodes,
                },
                ..Default::default()
            },
        },
    })
}
fn reserve(c: OpenIec61850ArenaBrcbHistoryConfig) -> Option<(Regions, [usize; 5])> {
    limits(c)?;
    let mut r = Regions::new::<HistoryState>();
    let slots = r.reserve::<CallerBrcbHistorySlot<'static>>(c.maximum_records)?;
    let bytes = r.reserve::<u8>(c.maximum_records.checked_mul(c.maximum_record_bytes)?)?;
    let members = r.reserve::<CallerReportMember<'static>>(c.encoding.maximum_members)?;
    let inclusion = r.reserve::<u8>(c.encoding.maximum_members.div_ceil(8))?;
    let output = r.reserve::<u8>(c.maximum_record_bytes)?;
    Some((r, [slots, bytes, members, inclusion, output]))
}
pub(super) unsafe fn state<'a>(
    region: OpenIec61850ArenaBrcbHistoryRef,
) -> Option<&'a mut HistoryState> {
    if region.length < mem::size_of::<HistoryState>()
        || !valid_byte_range(region.arena.cast(), region.length)
        || !region
            .arena
            .addr()
            .is_multiple_of(mem::align_of::<HistoryState>())
        || unsafe { region.arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let s = unsafe { &mut *region.arena.cast::<HistoryState>() };
    (s.length == region.length).then_some(s)
}
/// Original serialized history loan; complete owner overlap admission precedes publication.
pub(in crate::arena_server) unsafe fn read_runtime<'a>(
    region: OpenIec61850ArenaBrcbHistoryRef,
) -> Option<&'a CallerBrcbReportRuntime<'static, 'static>> {
    Some(&unsafe { state(region) }?.runtime)
}
/// Copy one chronological retained record's original identity/time/size/source proof.
/// Legacy data remains unqualified; current model/source versions are never substituted.
/// No allocation, decoding, I/O or control/cursor mutation occurs. Failure preserves output.
/// # Safety
/// Original initialized stable serialized history and aligned writable output outside its
/// entire region. index is oldest-first; a missing/evicted position returns INVALID_ARGUMENT.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_history_record_info(
    region: OpenIec61850ArenaBrcbHistoryRef,
    index: usize,
    result: *mut OpenIec61850ArenaBrcbRecordInfo,
) -> i32 {
    if !output(region.arena, region.length, result) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { read_runtime(region) }) else {
        return STATE;
    };
    let Some(record) = s.history().retained_record_info(index) else {
        return ARGUMENT;
    };
    let mut value = OpenIec61850ArenaBrcbRecordInfo {
        entry_id: record.entry_id,
        time: record.time,
        encoded_bytes: record.encoded_bytes,
        ..OpenIec61850ArenaBrcbRecordInfo::default()
    };
    if let Some(proof) = record.provenance {
        value.qualified = 1;
        value.model_namespace = proof.model().namespace;
        value.model_generation = proof.model().generation;
        let id = proof.dataset();
        value.data_set = crate::OpenIec61850ArenaNamedListIdentity {
            namespace: id.namespace,
            slot: id.slot,
            generation: id.generation,
        };
        value.configuration_revision = proof.configuration_revision();
    }
    unsafe {
        result.write(value);
    }
    0
}
/// Query the original fixed history/storage/scratch requirements. Failure preserves output.
/// # Safety
/// Writable aligned output; no pointers/callbacks or allocation are retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_history_layout(
    config: OpenIec61850ArenaBrcbHistoryConfig,
    result: *mut OpenIec61850ArenaBrcbHistoryLayout,
) -> i32 {
    if !output(ptr::null(), 0, result) {
        return ARGUMENT;
    }
    let Some((regions, _)) = reserve(config) else {
        return ARGUMENT;
    };
    let required = regions.layout();
    unsafe {
        result.write(OpenIec61850ArenaBrcbHistoryLayout {
            bytes: required.bytes,
            alignment: required.alignment,
        });
    }
    0
}
/// Initialize disabled/unreserved volatile history in a fresh zero-header region.
/// No heap, driver, principal or process/model pointer is installed.
/// # Safety
/// Exclusive writable aligned region with queried extent and zero first eight bytes. Keep its
/// address fixed across connections until deinit; serialize calls without callback reentry.
/// # Panics
/// Only if private checked layout/initialization invariants contradict fresh history construction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_history_init(
    region: OpenIec61850ArenaBrcbHistoryRef,
    config: OpenIec61850ArenaBrcbHistoryConfig,
) -> i32 {
    let Some((regions, offsets)) = reserve(config) else {
        return ARGUMENT;
    };
    let layout = regions.layout();
    if region.length < layout.bytes
        || !valid_byte_range(region.arena.cast(), region.length)
        || !region.arena.addr().is_multiple_of(layout.alignment)
    {
        return ARGUMENT;
    }
    if unsafe { region.arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let base = region.arena.cast::<u8>();
    let slots = unsafe {
        region
            .arena
            .byte_add(offsets[0])
            .cast::<CallerBrcbHistorySlot<'static>>()
    };
    for index in 0..config.maximum_records {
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
    let history = CallerBrcbHistory::new(
        unsafe { slice::from_raw_parts_mut(slots, config.maximum_records) },
        config.seed,
        limits(config).expect("validated encoding"),
    )
    .expect("fresh bounded history slots");
    let members = unsafe {
        region
            .arena
            .byte_add(offsets[2])
            .cast::<CallerReportMember<'static>>()
    };
    for index in 0..config.encoding.maximum_members {
        unsafe {
            members.add(index).write(EMPTY);
        }
    }
    unsafe {
        region.arena.cast::<HistoryState>().write(HistoryState {
            magic: MAGIC,
            length: region.length,
            config,
            runtime: CallerBrcbReportRuntime::new(history),
            members_offset: offsets[2],
            inclusion_offset: offsets[3],
            output_offset: offsets[4],
        });
    }
    0
}
/// Copy current observations without advancing clocks, replay or source/model reads.
/// # Safety
/// Live exclusive region; writable aligned output outside its full extent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_history_inspect(
    region: OpenIec61850ArenaBrcbHistoryRef,
    result: *mut OpenIec61850ArenaBrcbHistoryInfo,
) -> i32 {
    if !output(region.arena, region.length, result) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(region) }) else {
        return STATE;
    };
    let h = s.runtime.history();
    unsafe {
        result.write(OpenIec61850ArenaBrcbHistoryInfo {
            records: h.len(),
            capacity: h.capacity(),
            lost: h.lost(),
            next_entry_id: h.next_entry_id(),
            enabled: u32::from(s.runtime.enabled()),
        });
    }
    0
}
/// Advance only the disconnected reservation clock. Regression preserves history and control.
/// # Safety
/// Original exclusive region; application monotonic milliseconds, serialized calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_history_expire(
    region: OpenIec61850ArenaBrcbHistoryRef,
    now_ms: u64,
) -> i32 {
    let Some(s) = (unsafe { state(region) }) else {
        return STATE;
    };
    s.runtime.expire(now_ms).map_or(STATE, |()| 0)
}
/// Drop original history/control references and invalidate the region without erasing payloads.
/// # Safety
/// Original exclusive region, no active dispatch/capture or retained foreign aliases.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_history_deinit(
    region: OpenIec61850ArenaBrcbHistoryRef,
) -> i32 {
    let Some(s) = (unsafe { state(region) }) else {
        return STATE;
    };
    s.magic = 0;
    unsafe {
        ptr::drop_in_place(s);
    }
    0
}
