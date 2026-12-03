//! Original model-bound SGCB and private typed tables in one caller-owned region.
use super::{model_state, type_limits};
use crate::source_identity::Origin;
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850ArenaReportOutboxLayout,
    OpenIec61850ArenaServerRcbAssociation,
    abi_support::boundary,
    abi_support::{region, separate},
    arena_server::reports::outbox::Regions,
};
#[cfg(feature = "hosted")]
use crate::{OpenIec61850SclCallerPlan, scl_engineering::read_caller_plan};
use core::{
    ffi::c_void,
    mem::{self, MaybeUninit},
    ptr, slice,
};
use openiec61850_mms::{
    data::DataLimits,
    server::{
        CallerMmsModelVersion, CallerMmsValue, CallerMmsValueSeed,
        setting_group::{
            CallerMmsSettingGroup, CallerSettingAttributeSeed, CallerSettingBinding,
            CallerSettingGroupLimits, CallerSettingGroupSeed,
        },
    },
    variable_access::{ObjectName, type_description::decode_type_borrowed},
};
mod receipt;
pub use receipt::*;
mod source;
pub use source::*;
mod operations;
pub use operations::*;
mod event_map;
pub use event_map::*;
mod activation;
pub use activation::*;
mod publication;
pub use publication::*;
mod declarations;
#[cfg(feature = "hosted")]
pub use declarations::*;
pub(in crate::arena_server) mod ied;
pub use ied::*;
const MAGIC: u64 = 0x6185_0a00_56cb_0002;
type Value = CallerMmsValue<'static, 'static>;
type Runtime = CallerMmsSettingGroup<'static, 'static, 'static, 'static>;
/// Explicit committed/private storage and edit reservation limits.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSclSettingConfig {
    /// Maximum committed groups, 1..=65535.
    pub maximum_groups: usize,
    /// Maximum SG/SE pairs, 1..=65536.
    pub maximum_settings: usize,
    /// Bytes per complete committed/working value, 3..=1048576; explicit growth allowance.
    pub maximum_value_bytes: usize,
    /// Original used committed/private byte quota, at least maximum_value_bytes.
    pub maximum_total_bytes: usize,
    /// Positive private edit timeout in monotonic milliseconds.
    pub edit_timeout_ms: u64,
}
#[repr(C)]
struct State {
    magic: u64,
    length: usize,
    model: usize,
    model_length: usize,
    version: CallerMmsModelVersion,
    runtime: Runtime,
    origin: Option<Origin>,
    declarations: declarations::Storage,
    activation: activation::Storage,
}
struct Layout {
    public: OpenIec61850ArenaReportOutboxLayout,
    offsets: [usize; 10],
    bindings: usize,
    attributes: usize,
    groups: usize,
    slots: usize,
    metadata: usize,
    declaration_offsets: [[usize; 3]; 2],
}
fn layout(
    source: source::Source<'_>,
    c: OpenIec61850ArenaSclSettingConfig,
    declaration_bytes: usize,
) -> Result<Layout, i32> {
    if declaration_bytes > 16_777_216 {
        return Err(LIMIT);
    }
    if !(1..=65535).contains(&c.maximum_groups)
        || !(1..=65536).contains(&c.maximum_settings)
        || !(3..=1_048_576).contains(&c.maximum_value_bytes)
        || c.maximum_total_bytes < c.maximum_value_bytes
        || c.edit_timeout_ms == 0
    {
        return Err(ARG);
    }
    let bindings = source.bindings()?;
    let groups = source.values()?;
    if bindings == 0
        || source.groups()? == 0
        || source.groups()?.checked_mul(bindings) != Some(groups)
        || !(5..=6).contains(&source.attributes()?)
    {
        return Err(STATE);
    }
    if bindings > c.maximum_settings || source.groups()? > c.maximum_groups {
        return Err(LIMIT);
    }
    let slots = groups.checked_add(bindings).ok_or(LIMIT)?;
    let assignments = bindings.checked_add(2).ok_or(LIMIT)?;
    let candidate_bytes = c.maximum_value_bytes.max(10);
    let mut metadata = 0usize;
    for i in 0..bindings {
        for bytes in unsafe { source.binding(i)? } {
            metadata = metadata.checked_add(bytes.len()).ok_or(LIMIT)?;
        }
    }
    for i in 0..source.attributes()? {
        for bytes in unsafe { source.attribute(i)? }.1 {
            metadata = metadata.checked_add(bytes.len()).ok_or(LIMIT)?;
        }
    }
    for i in 0..groups {
        metadata = metadata
            .checked_add(unsafe { source.value(i)? }.len())
            .ok_or(LIMIT)?;
    }
    let mut r = Regions::new::<State>();
    let offsets = [
        r.reserve::<CallerSettingBinding<'static>>(bindings)
            .ok_or(LIMIT)?,
        r.reserve::<CallerSettingAttributeSeed<'static>>(source.attributes()?)
            .ok_or(LIMIT)?,
        r.reserve::<CallerMmsValueSeed<'static>>(groups)
            .ok_or(LIMIT)?,
        r.reserve::<MaybeUninit<Value>>(slots).ok_or(LIMIT)?,
        r.reserve::<u8>(metadata).ok_or(LIMIT)?,
        r.reserve::<u8>(slots.checked_mul(c.maximum_value_bytes).ok_or(LIMIT)?)
            .ok_or(LIMIT)?,
        r.reserve::<MaybeUninit<openiec61850_mms::server::CallerMmsWriteBuffer<'static>>>(
            assignments,
        )
        .ok_or(LIMIT)?,
        r.reserve::<u8>(assignments.checked_mul(candidate_bytes).ok_or(LIMIT)?)
            .ok_or(LIMIT)?,
        r.reserve::<crate::OpenIec61850Bytes>(bindings)
            .ok_or(LIMIT)?,
        r.reserve::<u8>(assignments.checked_mul(candidate_bytes).ok_or(LIMIT)?)
            .ok_or(LIMIT)?,
    ];
    let mut declaration_offsets = [[0; 3]; 2];
    if declaration_bytes != 0 {
        for bank in &mut declaration_offsets {
            *bank = [
                r.reserve::<CallerSettingBinding<'static>>(bindings)
                    .ok_or(LIMIT)?,
                r.reserve::<CallerSettingAttributeSeed<'static>>(6)
                    .ok_or(LIMIT)?,
                r.reserve::<u8>(declaration_bytes).ok_or(LIMIT)?,
            ];
        }
    }
    Ok(Layout {
        public: r.layout(),
        offsets,
        bindings,
        attributes: source.attributes()?,
        groups,
        slots,
        metadata,
        declaration_offsets,
    })
}
unsafe fn state<'a>(p: *mut c_void, n: usize) -> Result<&'a mut State, i32> {
    if n < mem::size_of::<State>()
        || !p.addr().is_multiple_of(mem::align_of::<State>())
        || region(p.cast::<u8>(), n).is_none()
    {
        return Err(ARG);
    }
    if unsafe { p.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let s = unsafe { &mut *p.cast::<State>() };
    if s.length != n {
        return Err(STATE);
    }
    Ok(s)
}
unsafe fn current<'a>(p: *mut c_void, n: usize) -> Result<&'a mut State, i32> {
    let s = unsafe { state(p, n)? };
    let model = unsafe { model_state(s.model as *mut c_void, s.model_length) }.ok_or(STATE)?;
    if model.model.version() != Some(s.version) {
        return Err(STATE);
    }
    Ok(s)
}
#[allow(
    clippy::mut_mut,
    reason = "Advance the disjoint caller-owned byte tail without allocating or aliasing returned prefixes"
)]
fn copy(tail: &mut &'static mut [u8], input: &[u8]) -> &'static [u8] {
    let (value, rest) = mem::take(tail).split_at_mut(input.len());
    value.copy_from_slice(input);
    *tail = rest;
    value
}
struct Slots {
    pointer: *mut MaybeUninit<Value>,
    initialized: usize,
}
impl Drop for Slots {
    fn drop(&mut self) {
        for i in 0..self.initialized {
            unsafe {
                (*self.pointer.add(i)).assume_init_drop();
            }
        }
    }
}
/// Query one original SGCB region, immutable declarations/initial seeds and mutable group/working
/// tables. No source/model is retained by this query; errors preserve output.
/// # Safety
/// Original immutable plan and aligned writable output outside all source capacities.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_layout(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    c: OpenIec61850ArenaSclSettingConfig,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    unsafe { openiec61850_arena_scl_setting_layout_with_declarations(plan, index, c, 0, out) }
}
/// Query the original settings owner with two additional declaration banks. Zero bytes omits
/// them; otherwise each bank reserves this explicit name/type byte quota, up to 16 MiB.
/// Initial retained-value schemas remain in separate immutable original storage.
/// # Safety
/// Immutable live plan and aligned output, disjoint from all source capacities.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_layout_with_declarations(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    c: OpenIec61850ArenaSclSettingConfig,
    declaration_bytes: usize,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let r = region(out, 1).ok_or(ARG)?;
        if p.overlaps_storage(r.0, r.1) {
            return Err(ARG);
        }
        let source = source::Source::Hosted(p, index);
        unsafe { source.validate(&[r], c.maximum_settings, c.maximum_groups)? };
        let l = layout(source, c, declaration_bytes)?;
        unsafe {
            out.write(l.public);
        }
        Ok(())
    })
}
/// Install original complete committed groups, dormant working values and model-bound SGCB.
/// Every name/schema/initial seed is copied; source may be released after success. Fresh storage
/// has no edit owner and performs no activation, model mutation, callback or I/O. Initial active
/// process values and protected raw SG/SE/SP declarations must match the original seed exactly.
/// Failure leaves the prefix inactive; inactive bytes may change. Model remains unchanged.
/// # Safety
/// Original immutable plan, exclusive queried zero-prefix aligned region and original versioned
/// model, pairwise disjoint including all source capacities. Model outlives this fixed region;
/// serialize all operations. No bitwise copying/relocation of live opaque state.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    clippy::cast_ptr_alignment,
    reason = "One scoped source/model binding transaction; typed reserve offsets establish alignment"
)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_init(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    c: OpenIec61850ArenaSclSettingConfig,
    model: *mut c_void,
    model_length: usize,
    arena: *mut c_void,
    length: usize,
) -> i32 {
    unsafe {
        openiec61850_arena_scl_setting_init_with_declarations(
            plan,
            index,
            c,
            0,
            model,
            model_length,
            arena,
            length,
        )
    }
}
/// Install original settings plus explicitly budgeted inactive declaration banks. Use the
/// matching extended layout query. No activation or model mutation occurs.
/// # Safety
/// Same original-plan/model/exclusive-region lifetime and disjointness rules as setting_init.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cast_ptr_alignment,
    reason = "one original owner initialization with explicit declaration-bank budget"
)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_init_with_declarations(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    c: OpenIec61850ArenaSclSettingConfig,
    declaration_bytes: usize,
    model: *mut c_void,
    model_length: usize,
    arena: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        unsafe {
            initialize(
                source::Source::Hosted(p, index),
                c,
                declaration_bytes,
                model,
                model_length,
                arena,
                length,
            )
        }
    })
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cast_ptr_alignment,
    reason = "One shared original SGCB allocation transaction over queried aligned caller regions"
)]
unsafe fn initialize(
    source: source::Source<'_>,
    c: OpenIec61850ArenaSclSettingConfig,
    declaration_bytes: usize,
    model: *mut c_void,
    model_length: usize,
    arena: *mut c_void,
    length: usize,
) -> Result<(), i32> {
    let regions = [
        region(model.cast::<u8>(), model_length).ok_or(ARG)?,
        region(arena.cast::<u8>(), length).ok_or(ARG)?,
    ];
    unsafe { source.validate(&regions, c.maximum_settings, c.maximum_groups)? };
    let l = layout(source, c, declaration_bytes)?;
    if !separate(&regions)
        || length < l.public.bytes
        || !arena.addr().is_multiple_of(l.public.alignment)
    {
        return Err(ARG);
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return Err(STATE);
    }
    let target = unsafe { model_state(model, model_length) }.ok_or(STATE)?;
    let version = target.model.version().ok_or(STATE)?;
    let types = type_limits(target.config);
    let data = DataLimits {
        max_encoded_size: c.maximum_value_bytes,
        max_value_octets: c.maximum_value_bytes,
        max_depth: target.config.maximum_depth,
        max_values: target.config.maximum_nodes,
    };
    let base = arena.cast::<u8>();
    let bindings = unsafe {
        base.add(l.offsets[0])
            .cast::<CallerSettingBinding<'static>>()
    };
    let attributes = unsafe {
        base.add(l.offsets[1])
            .cast::<CallerSettingAttributeSeed<'static>>()
    };
    let seeds = unsafe { base.add(l.offsets[2]).cast::<CallerMmsValueSeed<'static>>() };
    let values = unsafe { base.add(l.offsets[3]).cast::<MaybeUninit<Value>>() };
    let mut tail = unsafe { slice::from_raw_parts_mut(base.add(l.offsets[4]), l.metadata) };
    for i in 0..l.bindings {
        let [sgd, sgi, sed, sei, kind] = unsafe { source.binding(i)? }.map(|v| copy(&mut tail, v));
        unsafe {
            bindings.add(i).write(CallerSettingBinding {
                committed: ObjectName::DomainSpecific {
                    domain_id: sgd,
                    item_id: sgi,
                },
                editable: ObjectName::DomainSpecific {
                    domain_id: sed,
                    item_id: sei,
                },
                encoded_type: kind,
            });
        }
    }
    for i in 0..l.attributes {
        let (role, text) = unsafe { source.attribute(i)? };
        let [domain, item, kind] = text.map(|v| copy(&mut tail, v));
        unsafe {
            attributes.add(i).write(CallerSettingAttributeSeed {
                role,
                name: ObjectName::DomainSpecific {
                    domain_id: domain,
                    item_id: item,
                },
                encoded_type: kind,
            });
        }
    }
    for i in 0..l.groups {
        let value = copy(&mut tail, unsafe { source.value(i)? });
        let kind = unsafe { (*bindings.add(i % l.bindings)).encoded_type };
        unsafe {
            seeds.add(i).write(CallerMmsValueSeed {
                encoded_value: value,
                encoded_type: kind,
            });
        }
    }
    let seed = CallerSettingGroupSeed {
        bindings: unsafe { slice::from_raw_parts(bindings, l.bindings) },
        attributes: unsafe { slice::from_raw_parts(attributes, l.attributes) },
        groups: unsafe { slice::from_raw_parts(seeds, l.groups) },
        working: unsafe { slice::from_raw_parts(seeds, l.bindings) },
        active_group: source.active()?,
    };
    let mut initialized = Slots {
        pointer: values,
        initialized: 0,
    };
    for i in 0..l.slots {
        let initial = if i < l.groups {
            seed.groups[i]
        } else {
            seed.working[i - l.groups]
        };
        if initial.encoded_value.len() > c.maximum_value_bytes {
            return Err(LIMIT);
        }
        let memory = unsafe {
            slice::from_raw_parts_mut(
                base.add(l.offsets[5] + i * c.maximum_value_bytes),
                c.maximum_value_bytes,
            )
        };
        memory[..initial.encoded_value.len()].copy_from_slice(initial.encoded_value);
        let schema = decode_type_borrowed(initial.encoded_type, types).map_err(|_| STATE)?;
        let value = CallerMmsValue::attach(
            memory,
            initial.encoded_value.len(),
            Some(schema),
            data,
            types,
        )
        .map_err(|_| STATE)?;
        unsafe {
            values.add(i).write(MaybeUninit::new(value));
        }
        initialized.initialized += 1;
    }
    let storage = unsafe { slice::from_raw_parts_mut(values.cast::<Value>(), l.slots) };
    let runtime = seed
        .install_storage(
            &target.model,
            storage,
            types,
            CallerSettingGroupLimits {
                maximum_groups: c.maximum_groups,
                maximum_settings: c.maximum_settings,
                maximum_value_bytes: c.maximum_value_bytes,
                maximum_total_bytes: c.maximum_total_bytes,
                edit_timeout: c.edit_timeout_ms,
            },
        )
        .map_err(|_| STATE)?;
    initialized.initialized = 0;
    unsafe {
        arena.cast::<State>().write(State {
            magic: MAGIC,
            length,
            model: model.addr(),
            model_length,
            version,
            runtime,
            origin: source.origin(),
            declarations: declarations::Storage::new(
                base,
                &l.declaration_offsets,
                declaration_bytes,
                l.bindings,
                source.groups()?,
            ),
            activation: activation::Storage {
                buffers: base.add(l.offsets[6]).cast(),
                bytes: base.add(l.offsets[7]),
                values: base.add(l.offsets[8]).cast(),
                count: l.bindings + 2,
                capacity: c.maximum_value_bytes.max(10),
                encoded: base.add(l.offsets[9]),
            },
        });
    }
    Ok(())
}
/// Retire original SGCB/private views; model and caller bytes remain independently owned.
/// # Safety
/// Original exclusive live region exactly once; no operation in progress.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        let s = unsafe { state(arena, length)? };
        s.magic = 0;
        unsafe {
            ptr::drop_in_place(s);
        }
        Ok(())
    })
}
