//! Copied caller-region model/list storage over the existing protected Rust services.
mod buffered;
mod event_group;
pub use event_group::*;
mod journal;
mod publication_scheduler;
pub(in crate::arena_server) mod schedule_regions;
pub use publication_scheduler::*;
mod log_scheduler;
pub use log_scheduler::*;
mod named_snapshot;
pub(in crate::arena_server) mod producer_seed;
pub(in crate::arena_server) mod reconfiguration;
pub use producer_seed::{
    OpenIec61850ArenaDataSetSeed, openiec61850_arena_model_install_data_set_seed,
};
#[cfg(feature = "hosted")]
mod scl_plan;
#[cfg(feature = "hosted")]
pub(in crate::arena_server) use scl_plan::validate_report_source;
mod scl_logs;
mod scl_settings;
pub(in crate::arena_server) use scl_settings::ied as settings_ied;
pub use scl_settings::*;
#[cfg(feature = "hosted")]
mod scl_startup;
pub use named_snapshot::*;
pub use reconfiguration::*;
pub use scl_logs::*;
#[cfg(feature = "hosted")]
pub use scl_plan::*;
#[cfg(feature = "hosted")]
pub use scl_startup::*;
mod log_snapshot;
pub use log_snapshot::*;
mod lcb_group;
pub use lcb_group::*;
pub(in crate::arena_server) use lcb_group::{check_ied_logs, check_setting_logs, with_ied_logs};
mod lcb;
pub use lcb::*;
mod ied;
mod model_publication;
mod policy;
use super::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OPENIEC61850_STATUS_MALFORMED_INPUT, OpenIec61850Bytes,
    c_void, input, mem, output, ptr, ranges_overlap, slice, valid_byte_range,
};
pub use buffered::*;
pub(in crate::arena_server) use ied::{
    dispatch_ied, dispatch_ied_source_in_model, valid_ied_policy,
};
pub use journal::*;
pub use model_publication::*;
use openiec61850_mms::{
    data::DataLimits,
    server::{
        CallerMmsModel, CallerMmsModelLimits, CallerMmsValue, CallerMmsVariable,
        CallerMmsWriteBuffer, CallerNamedListLimits, CallerNamedListRegistry, CallerNamedListSlot,
    },
    variable_access::{
        ObjectName, VariableAccessLimits, WriteResult,
        type_description::{TypeLimits, decode_type_borrowed},
    },
};
pub use policy::*;

const MODEL_MAGIC: u64 = 0x6185_0a00_4d0d_0002;
type Row = CallerMmsVariable<'static, 'static, 'static>;

/// Explicit copied model, schema, retained-list and service workspace capacities.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaModelConfig {
    /// Row capacity, 1..=1024. Initialization may supply fewer rows, including zero.
    pub maximum_variables: usize,
    /// Retained named-list slots, 0..=1024.
    pub maximum_lists: usize,
    /// Bytes per name component, 1..=1024.
    pub maximum_identifier_bytes: usize,
    /// Copied resolved TypeDescription bytes per row, 1..=1048576.
    pub maximum_schema_bytes: usize,
    /// Complete retained Data/candidate bytes per row or Write member, 3..=1048576.
    pub maximum_value_bytes: usize,
    /// Complete encoded definition bytes per list slot, 1..=1048576.
    pub maximum_definition_bytes: usize,
    /// Read/Write/definition member and scratch count, 1..=1024.
    pub maximum_batch: usize,
    /// Complete local request/response budget, 256..=1048576; server output can further cap it.
    pub maximum_pdu: usize,
    /// Data, type and AlternateAccess depth, 1..=32.
    pub maximum_depth: usize,
    /// Data/type node count, 1..=65536.
    pub maximum_nodes: usize,
    /// Deterministic projection/comparison work, 1..=1000000; not a time guarantee.
    pub maximum_work: usize,
}
/// Build-specific layout; query it for the exact library binary in use.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaModelLayout {
    /// Minimum writable byte extent.
    pub bytes: usize,
    /// Required base alignment; keep the region fixed until deinit.
    pub alignment: usize,
}
/// One variable to copy at initialization. Input pointers are never retained.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaModelVariable {
    /// ObjectName scope: 0 VMD, 1 domain, 2 association-specific.
    pub scope: u32,
    /// Local writable flag, 0 or 1; dispatch permission is separate.
    pub writable: u32,
    /// Domain identifier; must be empty outside scope 1.
    pub domain: OpenIec61850Bytes,
    /// Exact MMS item identifier, including explicitly supplied FC mapping.
    pub item: OpenIec61850Bytes,
    /// Complete resolved TypeDescription TLV; empty means no declared schema.
    pub schema: OpenIec61850Bytes,
    /// Complete initial MMS Data TLV, validated against the explicit schema when present.
    pub value: OpenIec61850Bytes,
}
/// Uniform trusted application policy for one synchronous service dispatch.
/// This is neither authentication evidence nor a normative error mapping.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaModelPolicy {
    /// Visibility/ownership identity; the application binds it to its authenticated connection.
    pub association: u64,
    /// Explicit permissions: 1 Read, 2 Write, 4 Define, 8 Delete, 16 directory,
    /// 32 variable schema, 64 named-list attributes. Zero denies every disclosure/mutation.
    pub permissions: u32,
    /// Explicit local projection opt-ins: 1 ordered branch Structure, 2 disjoint repeated parent.
    pub selection_policy: u32,
    /// 0 preserve unmapped local errors, 1 use the supplied Confirmed Error class/value
    /// for every typed service failure. No mapping is inferred.
    pub has_error: u32,
    /// Explicit MMS ErrorClass tag for has_error=1, validated by the shared negative encoder.
    pub error_class: u32,
    /// Explicit error value for has_error=1.
    pub error_value: i64,
}

#[repr(C)]
pub(in crate::arena_server) struct ModelState {
    magic: u64,
    length: usize,
    config: OpenIec61850ArenaModelConfig,
    model: CallerMmsModel<'static, 'static, 'static, 'static>,
    lists: CallerNamedListRegistry<'static, 'static>,
    scratch: &'static mut [CallerMmsWriteBuffer<'static>],
    results: &'static mut [WriteResult],
    directory: &'static mut [usize],
    publication: Option<model_publication::Publication>,
}
pub(in crate::arena_server) unsafe fn with_model<R>(
    arena: *mut c_void,
    length: usize,
    call: impl FnOnce(&CallerMmsModel<'static, 'static, 'static, 'static>) -> R,
) -> Result<R, i32> {
    let s = unsafe { model_state(arena, length) }.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
    Ok(call(&s.model))
}
impl ModelState {
    pub(in crate::arena_server) fn current_version(
        &self,
    ) -> Option<openiec61850_mms::server::CallerMmsModelVersion> {
        self.model.version()
    }
}
pub(in crate::arena_server) unsafe fn with_model_mut<R>(
    arena: *mut c_void,
    length: usize,
    call: impl FnOnce(
        &mut CallerMmsModel<'static, 'static, 'static, 'static>,
        &mut [CallerMmsWriteBuffer<'static>],
    ) -> R,
) -> Result<R, i32> {
    let s = unsafe { model_state(arena, length) }.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
    Ok(call(&mut s.model, s.scratch))
}
struct Regions {
    offset: usize,
}
/// Resolve a versioned original definition inside the same immutable model scope.
pub(in crate::arena_server) unsafe fn with_named_model<R>(
    arena: *mut c_void,
    length: usize,
    identity: openiec61850_mms::server::CallerNamedListIdentity,
    association: u64,
    call: impl FnOnce(
        &CallerMmsModel<'static, 'static, 'static, 'static>,
        openiec61850_mms::server::CallerMmsBoundDataSet<'_>,
    ) -> R,
) -> Result<R, i32> {
    let s = unsafe { model_state(arena, length) }.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
    let dataset = s
        .lists
        .bind(identity, association)
        .map_err(|_| OPENIEC61850_STATUS_INVALID_STATE)?;
    Ok(call(&s.model, dataset))
}
impl Regions {
    fn reserve<T>(&mut self, count: usize) -> Option<usize> {
        let alignment = mem::align_of::<T>();
        let start = self.offset.checked_add(alignment - 1)? / alignment * alignment;
        self.offset = start.checked_add(mem::size_of::<T>().checked_mul(count)?)?;
        Some(start)
    }
}
pub(super) fn model_layout(
    c: OpenIec61850ArenaModelConfig,
) -> Option<OpenIec61850ArenaModelLayout> {
    if !(1..=1024).contains(&c.maximum_variables)
        || c.maximum_lists > 1024
        || !(1..=1024).contains(&c.maximum_identifier_bytes)
        || !(1..=1_048_576).contains(&c.maximum_schema_bytes)
        || !(3..=1_048_576).contains(&c.maximum_value_bytes)
        || !(1..=1_048_576).contains(&c.maximum_definition_bytes)
        || !(1..=1024).contains(&c.maximum_batch)
        || !(256..=1_048_576).contains(&c.maximum_pdu)
        || !(1..=32).contains(&c.maximum_depth)
        || !(1..=65536).contains(&c.maximum_nodes)
        || !(1..=1_000_000).contains(&c.maximum_work)
    {
        return None;
    }
    let mut regions = Regions {
        offset: mem::size_of::<ModelState>(),
    };
    regions.reserve::<Row>(c.maximum_variables)?;
    regions.reserve::<CallerNamedListSlot<'static>>(c.maximum_lists)?;
    regions.reserve::<CallerMmsWriteBuffer<'static>>(c.maximum_batch)?;
    regions.reserve::<WriteResult>(c.maximum_batch)?;
    regions.reserve::<usize>(c.maximum_variables.max(c.maximum_lists))?;
    let per_row = c
        .maximum_identifier_bytes
        .checked_mul(2)?
        .checked_add(c.maximum_schema_bytes)?
        .checked_add(c.maximum_value_bytes)?;
    regions.reserve::<u8>(per_row.checked_mul(c.maximum_variables)?)?;
    regions.reserve::<u8>(c.maximum_definition_bytes.checked_mul(c.maximum_lists)?)?;
    regions.reserve::<u8>(
        c.maximum_value_bytes
            .checked_mul(c.maximum_batch)?
            .checked_mul(2)?,
    )?;
    isize::try_from(regions.offset).ok()?;
    Some(OpenIec61850ArenaModelLayout {
        bytes: regions.offset,
        alignment: mem::align_of::<ModelState>()
            .max(mem::align_of::<Row>())
            .max(mem::align_of::<CallerNamedListSlot<'static>>())
            .max(mem::align_of::<CallerMmsWriteBuffer<'static>>())
            .max(mem::align_of::<WriteResult>())
            .max(mem::align_of::<usize>()),
    })
}
unsafe fn model_state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut ModelState> {
    if length < mem::size_of::<ModelState>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<ModelState>())
    {
        return None;
    }
    if unsafe { arena.cast::<u64>().read() } != MODEL_MAGIC {
        return None;
    }
    let value = unsafe { &mut *arena.cast::<ModelState>() };
    (value.length == length).then_some(value)
}
fn data_limits(c: OpenIec61850ArenaModelConfig) -> DataLimits {
    DataLimits {
        max_encoded_size: c.maximum_value_bytes,
        max_depth: c.maximum_depth,
        max_values: c.maximum_nodes,
        max_value_octets: c.maximum_value_bytes,
    }
}
fn type_limits(c: OpenIec61850ArenaModelConfig) -> TypeLimits {
    TypeLimits {
        max_pdu_size: c.maximum_schema_bytes,
        max_depth: c.maximum_depth,
        max_nodes: c.maximum_nodes,
        max_identifier_length: c.maximum_identifier_bytes,
    }
}
fn variable_limits(c: OpenIec61850ArenaModelConfig) -> VariableAccessLimits {
    VariableAccessLimits {
        max_items: c.maximum_batch,
        max_identifier_length: c.maximum_identifier_bytes,
        max_alternate_access_depth: c.maximum_depth,
        data: data_limits(c),
    }
}
/// Query copied model/list memory requirements without allocation or I/O.
/// # Safety
/// `out` must be writable and aligned; failure leaves it unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_layout(
    config: OpenIec61850ArenaModelConfig,
    out: *mut OpenIec61850ArenaModelLayout,
) -> i32 {
    if !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(layout) = model_layout(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        out.write(layout);
    }
    0
}
/// Copy names, schemas and initial Data into an initially zeroed caller region.
/// Failed initialization can change scratch bytes but publishes no live state.
/// # Safety
/// Queried alignment/extent, stable exclusive region until deinit. The aligned row array and
/// every input span are readable and outside the whole region; calls are serialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaModelConfig,
    rows: *const OpenIec61850ArenaModelVariable,
    count: usize,
) -> i32 {
    let Some(layout) = model_layout(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(extent) = count.checked_mul(mem::size_of::<OpenIec61850ArenaModelVariable>()) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if count > config.maximum_variables
        || length < layout.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(layout.alignment)
        || (count != 0 && (!rows.is_aligned() || !valid_byte_range(rows.cast(), extent)))
        || ranges_overlap(arena.cast(), length, rows.cast(), extent)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let rows = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(rows, count) }
    };
    let Some(value) = (unsafe { build_model(arena, length, config, rows) }) else {
        return OPENIEC61850_STATUS_MALFORMED_INPUT;
    };
    unsafe {
        arena.cast::<ModelState>().write(value);
    }
    0
}
unsafe fn storage<T>(arena: *mut c_void, regions: &mut Regions, count: usize) -> Option<*mut T> {
    let offset = regions.reserve::<T>(count)?;
    Some(unsafe { arena.byte_add(offset).cast() })
}
unsafe fn bytes(
    arena: *mut c_void,
    regions: &mut Regions,
    count: usize,
) -> Option<&'static mut [u8]> {
    let pointer = unsafe { storage::<u8>(arena, regions, count)? };
    Some(unsafe { slice::from_raw_parts_mut(pointer, count) })
}
#[allow(
    clippy::too_many_lines,
    reason = "One construction publishes state only after all copied rows and borrowed stores validate"
)]
unsafe fn build_model(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaModelConfig,
    inputs: &[OpenIec61850ArenaModelVariable],
) -> Option<ModelState> {
    let mut regions = Regions {
        offset: mem::size_of::<ModelState>(),
    };
    let rows = unsafe { storage::<Row>(arena, &mut regions, c.maximum_variables)? };
    let lists =
        unsafe { storage::<CallerNamedListSlot<'static>>(arena, &mut regions, c.maximum_lists)? };
    let scratch =
        unsafe { storage::<CallerMmsWriteBuffer<'static>>(arena, &mut regions, c.maximum_batch)? };
    let results = unsafe { storage::<WriteResult>(arena, &mut regions, c.maximum_batch)? };
    let directory = unsafe {
        storage::<usize>(
            arena,
            &mut regions,
            c.maximum_variables.max(c.maximum_lists),
        )?
    };
    let per_row = c.maximum_identifier_bytes * 2 + c.maximum_schema_bytes + c.maximum_value_bytes;
    let row_bytes = unsafe { bytes(arena, &mut regions, per_row * c.maximum_variables)? };
    let model = unsafe { build_rows(arena, length, c, inputs, rows, row_bytes)? };
    let definition_bytes = unsafe {
        bytes(
            arena,
            &mut regions,
            c.maximum_definition_bytes * c.maximum_lists,
        )?
    };
    for (index, buffer) in definition_bytes
        .chunks_exact_mut(c.maximum_definition_bytes)
        .enumerate()
    {
        unsafe {
            lists.add(index).write(CallerNamedListSlot::new(buffer));
        }
    }
    let candidate_bytes = unsafe {
        bytes(
            arena,
            &mut regions,
            c.maximum_value_bytes * c.maximum_batch * 2,
        )?
    };
    for (index, buffer) in candidate_bytes
        .chunks_exact_mut(c.maximum_value_bytes * 2)
        .enumerate()
    {
        let (main, branch) = buffer.split_at_mut(c.maximum_value_bytes);
        unsafe {
            scratch
                .add(index)
                .write(CallerMmsWriteBuffer::with_branch_scratch(main, branch));
            results.add(index).write(WriteResult::Success);
        }
    }
    let lists = unsafe { slice::from_raw_parts_mut(lists, c.maximum_lists) };
    let lists = CallerNamedListRegistry::attach(
        lists,
        CallerNamedListLimits {
            max_lists: c.maximum_lists,
            max_per_association: c.maximum_lists,
            max_total_members: c.maximum_lists * c.maximum_batch,
            max_definition_bytes: c.maximum_definition_bytes,
            definitions: variable_limits(c),
        },
    )
    .ok()?;
    let scratch = unsafe { slice::from_raw_parts_mut(scratch, c.maximum_batch) };
    let results = unsafe { slice::from_raw_parts_mut(results, c.maximum_batch) };
    let directory =
        unsafe { slice::from_raw_parts_mut(directory, c.maximum_variables.max(c.maximum_lists)) };
    directory.fill(0);
    Some(ModelState {
        magic: MODEL_MAGIC,
        length,
        config: c,
        model,
        lists,
        scratch,
        results,
        directory,
        publication: None,
    })
}
// Shared initialization of one disjoint row bank. The caller owns every byte for the whole
// arena lifetime and has dropped every previous model view into this inactive bank.
unsafe fn build_rows(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaModelConfig,
    inputs: &[OpenIec61850ArenaModelVariable],
    rows: *mut Row,
    row_bytes: &'static mut [u8],
) -> Option<CallerMmsModel<'static, 'static, 'static, 'static>> {
    let per_row = c.maximum_identifier_bytes * 2 + c.maximum_schema_bytes + c.maximum_value_bytes;
    for (index, (source, target)) in inputs
        .iter()
        .zip(row_bytes.chunks_exact_mut(per_row))
        .enumerate()
    {
        if source.scope > 2
            || source.writable > 1
            || (source.scope != 1 && source.domain.length != 0)
        {
            return None;
        }
        let domain = input(arena, length, source.domain, c.maximum_identifier_bytes)?;
        let item = input(arena, length, source.item, c.maximum_identifier_bytes)?;
        let schema = input(arena, length, source.schema, c.maximum_schema_bytes)?;
        let value = input(arena, length, source.value, c.maximum_value_bytes)?;
        let (copied_domain, target) = target.split_at_mut(c.maximum_identifier_bytes);
        let (copied_item, target) = target.split_at_mut(c.maximum_identifier_bytes);
        let (copied_schema, copied_value) = target.split_at_mut(c.maximum_schema_bytes);
        copied_domain[..domain.len()].copy_from_slice(domain);
        copied_item[..item.len()].copy_from_slice(item);
        copied_schema[..schema.len()].copy_from_slice(schema);
        copied_value[..value.len()].copy_from_slice(value);
        let name = match source.scope {
            0 => ObjectName::VmdSpecific(&copied_item[..item.len()]),
            1 => ObjectName::DomainSpecific {
                domain_id: &copied_domain[..domain.len()],
                item_id: &copied_item[..item.len()],
            },
            _ => ObjectName::AssociationSpecific(&copied_item[..item.len()]),
        };
        let schema = if schema.is_empty() {
            None
        } else {
            Some(decode_type_borrowed(&copied_schema[..schema.len()], type_limits(c)).ok()?)
        };
        let value = CallerMmsValue::attach(
            copied_value,
            value.len(),
            schema,
            data_limits(c),
            type_limits(c),
        )
        .ok()?;
        unsafe {
            rows.add(index)
                .write(CallerMmsVariable::new(name, value, source.writable != 0));
        }
    }
    let rows = unsafe { slice::from_raw_parts_mut(rows, inputs.len()) };
    let model = CallerMmsModel::attach(
        rows,
        CallerMmsModelLimits {
            max_variables: c.maximum_variables,
            max_identifier_length: c.maximum_identifier_bytes,
            max_read_items: c.maximum_batch,
            max_write_items: c.maximum_batch,
            max_alternate_access_depth: c.maximum_depth,
        },
    )
    .ok()?;
    Some(model)
}
/// Copy an administrative model value by original row index; no peer permission is inferred.
/// A short buffer writes only required length and preserves its bytes; no pointer escapes.
/// # Safety
/// Live exclusive region, writable aligned required length and writable byte extent, all disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_copy_value(
    arena: *mut c_void,
    length: usize,
    index: usize,
    out: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    if !output(arena, length, required)
        || !valid_byte_range(out, capacity)
        || ranges_overlap(arena.cast(), length, out, capacity)
        || ranges_overlap(required.cast(), mem::size_of::<usize>(), out, capacity)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { model_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(value) = s.model.name_at(index).and_then(|name| s.model.get(name)) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let data = value.encoded();
    if capacity < data.len() {
        unsafe {
            required.write(data.len());
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), out, data.len());
        required.write(data.len());
    }
    0
}
/// Administrative teardown of one association's lists; retains model and other associations.
/// # Safety
/// Live exclusive model region; no peer authorization or transport cleanup is implied.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_clear_association(
    arena: *mut c_void,
    length: usize,
    association: u64,
) -> i32 {
    let Some(s) = (unsafe { model_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    s.lists.clear_association(association);
    0
}
/// Drop model/list borrows without I/O, freeing, or scrubbing caller bytes; call once.
/// # Safety
/// Live exclusive region, with no active dispatch or external alias of its private contents.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_deinit(arena: *mut c_void, length: usize) -> i32 {
    let Some(s) = (unsafe { model_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    s.magic = 0;
    unsafe {
        ptr::drop_in_place(s);
    }
    0
}
