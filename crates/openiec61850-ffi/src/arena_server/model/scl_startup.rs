//! Fresh copied process/list startup with shared CO validation and live source checkpoint.
use super::{
    ModelState, OpenIec61850ArenaModelConfig, OpenIec61850ArenaModelVariable, Regions, data_limits,
    model_layout, model_state,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850Bytes, OpenIec61850SclCallerPlan,
    OpenIec61850SclEngineering,
    abi_support::boundary,
    abi_support::{region, separate},
    scl_engineering::read_caller_plan,
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::{
    server::{CallerMmsModelVersion, CallerMmsReadLimits, CallerNamedListIdentity},
    variable_access::ObjectName,
};
use std::sync::Arc;
const MAGIC: u64 = 0x6185_0a00_5c17_0001;

/// Build-specific checkpoint layout for an original caller plan; no target state changes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclCallerStartupLayout {
    /// Checkpoint extent, separately allocated by the application.
    pub bytes: usize,
    /// Checkpoint base alignment; address remains stable through deinit.
    pub alignment: usize,
    /// Required temporary descriptor slots.
    pub variables: usize,
    /// Retained original static-definition identities.
    pub data_sets: usize,
    /// Source CO declarations requiring target validation during startup.
    pub controls: usize,
}
/// Temporary caller memory, never retained. Used descriptor slots are cleared before return.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclCallerStartupWorkspace {
    /// Writable aligned descriptor slots; original values are scratch, not preserved.
    pub rows: *mut OpenIec61850ArenaModelVariable,
    /// Capacity, at least plan variables; NULL only for zero.
    pub row_capacity: usize,
    /// Writable temporary canonical CO-reference bytes, NULL only for zero.
    pub control_references: *mut u8,
    /// Shared scratch capacity for one CO binding. Too small refuses atomically.
    pub control_reference_capacity: usize,
}
/// Installed process/list scope and explicit pending service objects. No implicit full IED readiness.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct OpenIec61850SclCallerStartupInfo {
    /// Caller-selected unique nonzero model/list namespace for this fresh lifetime.
    pub namespace: u64,
    /// Original structural model generation; process value writes do not change it.
    pub generation: u64,
    /// Independently copied process rows.
    pub variables: usize,
    /// Installed original non-deletable static DataSet definitions.
    pub data_sets: usize,
    /// CO mode/schema/permission/name profiles validated against the actual target.
    pub validated_controls: usize,
    /// CO command-service objects/handlers still to install explicitly.
    pub pending_controls: usize,
    /// Supported source report instances still to install explicitly.
    pub pending_reports: usize,
    /// Supported source LCB instances still to install explicitly.
    pub pending_log_controls: usize,
    /// Supported source journals still to install explicitly.
    pub pending_journals: usize,
    /// Supported source SGCBs still to install explicitly.
    pub pending_setting_groups: usize,
    /// Source report instances outside the caller startup profile.
    pub unsupported_reports: usize,
    /// Source LCB instances outside the caller startup profile.
    pub unsupported_log_controls: usize,
    /// Source journals outside the caller startup profile.
    pub unsupported_journals: usize,
    /// Source SGCBs outside the caller startup profile.
    pub unsupported_setting_groups: usize,
}
#[repr(C)]
struct Startup {
    magic: u64,
    length: usize,
    model: usize,
    model_length: usize,
    origin: Arc<()>,
    version: CallerMmsModelVersion,
    identities: &'static [CallerNamedListIdentity],
    info: OpenIec61850SclCallerStartupInfo,
}
fn layout(plan: &OpenIec61850SclCallerPlan) -> Option<(OpenIec61850SclCallerStartupLayout, usize)> {
    let info = plan.summary();
    let mut regions = Regions {
        offset: mem::size_of::<Startup>(),
    };
    let identities = regions.reserve::<CallerNamedListIdentity>(info.data_sets)?;
    Some((
        OpenIec61850SclCallerStartupLayout {
            bytes: regions.offset,
            alignment: mem::align_of::<Startup>(),
            variables: info.variables,
            data_sets: info.data_sets,
            controls: info.controls,
        },
        identities,
    ))
}
unsafe fn read<'a>(checkpoint: *const c_void, length: usize) -> Result<&'a Startup, i32> {
    if length < mem::size_of::<Startup>()
        || !checkpoint.addr().is_multiple_of(mem::align_of::<Startup>())
        || region(checkpoint.cast::<u8>(), length).is_none()
    {
        return Err(ARGUMENT);
    }
    if unsafe { checkpoint.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let state = unsafe { &*checkpoint.cast::<Startup>() };
    if state.length == length {
        Ok(state)
    } else {
        Err(STATE)
    }
}
/// Query a checkpoint and temporary row count for this immutable original plan. No allocation.
/// # Safety
/// Live immutable plan; aligned writable out outside every plan allocation, serialized with destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_startup_layout(
    plan: *const OpenIec61850SclCallerPlan,
    out: *mut OpenIec61850SclCallerStartupLayout,
) -> i32 {
    boundary(|| {
        let plan = unsafe { read_caller_plan(plan)? };
        let output = region(out, 1).ok_or(ARGUMENT)?;
        if plan.overlaps_storage(output.0, output.1) {
            return Err(ARGUMENT);
        }
        let (layout, _) = layout(plan).ok_or(LIMIT)?;
        unsafe {
            out.write(layout);
        }
        Ok(())
    })
}
struct ClearRows {
    pointer: *mut OpenIec61850ArenaModelVariable,
    count: usize,
}
impl Drop for ClearRows {
    fn drop(&mut self) {
        let empty = OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        };
        for index in 0..self.count {
            unsafe {
                self.pointer
                    .add(index)
                    .write(OpenIec61850ArenaModelVariable {
                        scope: 0,
                        writable: 0,
                        domain: empty,
                        item: empty,
                        schema: empty,
                        value: empty,
                    });
            }
        }
    }
}
fn bytes(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
unsafe fn prepare_rows(
    plan: &OpenIec61850SclCallerPlan,
    rows: *mut OpenIec61850ArenaModelVariable,
) -> Result<ClearRows, i32> {
    let mut initialized = ClearRows {
        pointer: rows,
        count: 0,
    };
    for seed in plan.seeds() {
        let ObjectName::DomainSpecific { domain_id, item_id } = seed.name else {
            return Err(STATE);
        };
        unsafe {
            rows.add(initialized.count)
                .write(OpenIec61850ArenaModelVariable {
                    scope: 1,
                    writable: u32::from(seed.writable),
                    domain: bytes(domain_id),
                    item: bytes(item_id),
                    schema: bytes(seed.encoded_type),
                    value: bytes(seed.encoded_value),
                });
        }
        initialized.count += 1;
    }
    Ok(initialized)
}
unsafe fn install(
    state: &mut ModelState,
    plan: &OpenIec61850SclCallerPlan,
    namespace: u64,
    identities: *mut CallerNamedListIdentity,
    references: &mut [u8],
) -> Result<CallerMmsModelVersion, i32> {
    let version = state
        .model
        .enable_versioning(namespace)
        .map_err(|_| STATE)?;
    state.lists.enable_bindings(namespace).map_err(|_| STATE)?;
    plan.validate_controls(&state.model, references)?;
    let c = state.config;
    let limits = CallerMmsReadLimits {
        data: data_limits(c),
        max_response_bytes: c.maximum_pdu,
        max_projection_work: c.maximum_work,
        allow_branch_structure: false,
    };
    for (index, plan) in plan.data_sets().iter().enumerate() {
        let identity = plan
            .install(&state.model, &mut state.lists, limits)
            .map_err(|error| super::scl_plan::failure(&error))?;
        unsafe {
            identities.add(index).write(identity);
        }
    }
    Ok(version)
}
fn startup_info(
    source: crate::OpenIec61850SclCallerPlanInfo,
    version: CallerMmsModelVersion,
) -> OpenIec61850SclCallerStartupInfo {
    OpenIec61850SclCallerStartupInfo {
        namespace: version.namespace,
        generation: version.generation,
        variables: source.variables,
        data_sets: source.data_sets,
        validated_controls: source.controls,
        pending_controls: source.controls,
        pending_reports: source.reports,
        pending_log_controls: source.log_controls,
        pending_journals: source.journals,
        pending_setting_groups: source.setting_groups,
        unsupported_reports: source.remaining_reports,
        unsupported_log_controls: source.remaining_log_controls,
        unsupported_journals: source.remaining_journals,
        unsupported_setting_groups: source.remaining_setting_groups,
    }
}
/// Fresh atomic process/static-list startup from an original native caller plan. Copies every
/// process name/schema/value, validates all CO declarations through the shared target binder,
/// installs all static DataSets and captures original model/list identities. Allocates no memory,
/// starts no command, subscription, driver or callback. Explicit pending service counts remain.
/// On failure neither region contains a live object; scratch/unused bytes may have changed.
/// Used row descriptors are cleared on return. Live input objects are never reset/reinitialized.
/// Success retains only a small graph token and checkpoint-owned identities; plan/graph/workspace
/// may be released. Both model and checkpoint stay fixed until separately deinitialized.
/// # Safety
/// Two exclusive stable initially zeroed aligned queried regions, immutable live plan and disjoint
/// writable workspace, all mutually disjoint and outside all plan allocations. Unique nonzero
/// namespace must not be reused for unrelated/fresh model storage. Serialize all access; no reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_init_scl_caller_plan(
    model: *mut c_void,
    model_length: usize,
    config: OpenIec61850ArenaModelConfig,
    plan: *const OpenIec61850SclCallerPlan,
    namespace: u64,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
    workspace: OpenIec61850SclCallerStartupWorkspace,
) -> i32 {
    boundary(|| {
        let plan = unsafe { read_caller_plan(plan)? };
        let (required, identities_offset) = layout(plan).ok_or(LIMIT)?;
        let model_layout = model_layout(config).ok_or(ARGUMENT)?;
        let regions = [
            region(model.cast::<u8>(), model_length).ok_or(ARGUMENT)?,
            region(checkpoint.cast::<u8>(), checkpoint_length).ok_or(ARGUMENT)?,
            region(workspace.rows, workspace.row_capacity).ok_or(ARGUMENT)?,
            region(
                workspace.control_references,
                workspace.control_reference_capacity,
            )
            .ok_or(ARGUMENT)?,
        ];
        if namespace == 0
            || !separate(&regions)
            || regions.iter().any(|r| plan.overlaps_storage(r.0, r.1))
            || model_length < model_layout.bytes
            || !model.addr().is_multiple_of(model_layout.alignment)
            || checkpoint_length < required.bytes
            || !checkpoint.addr().is_multiple_of(required.alignment)
        {
            return Err(ARGUMENT);
        }
        if required.variables > workspace.row_capacity
            || required.variables > config.maximum_variables
            || required.data_sets > config.maximum_lists
        {
            return Err(LIMIT);
        }
        if unsafe { model.cast::<u64>().read() } != 0
            || unsafe { checkpoint.cast::<u64>().read() } != 0
        {
            return Err(STATE);
        }
        let rows = unsafe { prepare_rows(plan, workspace.rows)? };
        let status = unsafe {
            crate::openiec61850_arena_model_init(
                model,
                model_length,
                config,
                workspace.rows,
                rows.count,
            )
        };
        if status != 0 {
            return Err(status);
        }
        let identities = unsafe {
            checkpoint
                .byte_add(identities_offset)
                .cast::<CallerNamedListIdentity>()
        };
        let references = if workspace.control_reference_capacity == 0 {
            &mut []
        } else {
            unsafe {
                slice::from_raw_parts_mut(
                    workspace.control_references,
                    workspace.control_reference_capacity,
                )
            }
        };
        let result = match unsafe { model_state(model, model_length) } {
            Some(state) => unsafe { install(state, plan, namespace, identities, references) },
            None => Err(STATE),
        };
        let version = match result {
            Ok(version) => version,
            Err(status) => {
                unsafe {
                    crate::openiec61850_arena_model_deinit(model, model_length);
                }
                return Err(status);
            }
        };
        let info = startup_info(plan.summary(), version);
        let identities = unsafe { slice::from_raw_parts(identities, required.data_sets) };
        unsafe {
            checkpoint.cast::<Startup>().write(Startup {
                magic: MAGIC,
                length: checkpoint_length,
                model: model.addr(),
                model_length,
                origin: plan.source_origin().clone(),
                version,
                identities,
                info,
            });
        }
        Ok(())
    })
}
/// Copy installed/pending scope counts. This is historical metadata; use check to validate live owners.
/// # Safety
/// Live immutable checkpoint; aligned writable out outside checkpoint and original model extents,
/// serialized with destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_startup_info(
    checkpoint: *const c_void,
    length: usize,
    out: *mut OpenIec61850SclCallerStartupInfo,
) -> i32 {
    boundary(|| {
        let regions = [
            region(checkpoint.cast::<u8>(), length).ok_or(ARGUMENT)?,
            region(out, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let state = unsafe { read(checkpoint, length)? };
        if crate::ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850SclCallerStartupInfo>(),
            core::ptr::without_provenance::<u8>(state.model),
            state.model_length,
        ) {
            return Err(ARGUMENT);
        }
        unsafe {
            out.write(state.info);
        }
        Ok(())
    })
}
/// Copy one original installed static-definition identity in source plan order. This copied
/// receipt is not a fresh live lookup; ordinary target binding must still validate it.
/// # Safety
/// Original live immutable checkpoint and aligned writable output outside checkpoint/model extents.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_startup_data_set(
    checkpoint: *const c_void,
    length: usize,
    index: usize,
    out: *mut crate::OpenIec61850ArenaNamedListIdentity,
) -> i32 {
    boundary(|| {
        let regions = [
            region(checkpoint.cast::<u8>(), length).ok_or(ARGUMENT)?,
            region(out, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let state = unsafe { read(checkpoint, length)? };
        if crate::ranges_overlap(
            out.cast(),
            mem::size_of::<crate::OpenIec61850ArenaNamedListIdentity>(),
            core::ptr::without_provenance::<u8>(state.model),
            state.model_length,
        ) {
            return Err(ARGUMENT);
        }
        let identity = state.identities.get(index).ok_or(ARGUMENT)?;
        unsafe {
            out.write(crate::OpenIec61850ArenaNamedListIdentity {
                namespace: identity.namespace,
                slot: identity.slot,
                generation: identity.generation,
            });
        }
        Ok(())
    })
}
/// Validate original model address/extent/current structural version and every
/// retained static-list identity. Process value changes preserve this check; structural publication
/// or static-definition redefinition makes it stale. No authorization or normative claim is granted.
/// Graph may be NULL to check retained runtime owners after source destruction; a supplied graph
/// additionally requires exact original source identity, never identical reparsed XML.
/// # Safety
/// Original live checkpoint/model and optional immutable graph, mutually disjoint, serialized against every
/// mutation/publication/destruction. Model storage must remain the original live queried allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_startup_check(
    checkpoint: *const c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        let regions = [
            region(checkpoint.cast::<u8>(), length).ok_or(ARGUMENT)?,
            region(model.cast::<u8>(), model_length).ok_or(ARGUMENT)?,
            region(graph, usize::from(!graph.is_null())).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let state = unsafe { read(checkpoint, length)? };
        if state.model != model.addr() || state.model_length != model_length {
            return Err(STATE);
        }
        if !graph.is_null()
            && !unsafe { crate::scl_engineering::view(graph)? }.matches_origin(Some(&state.origin))
        {
            return Err(STATE);
        }
        let model = unsafe { model_state(model, model_length) }.ok_or(STATE)?;
        if model.model.version() != Some(state.version)
            || state
                .identities
                .iter()
                .any(|id| model.lists.bind(*id, 0).is_err())
        {
            return Err(STATE);
        }
        Ok(())
    })
}
/// Release the checkpoint's source token and private identity borrows; target model remains live.
/// Does not allocate, scrub bytes or deinitialize the separately owned target model.
/// # Safety
/// Exclusive original live checkpoint region, exactly once; no retained views/concurrent operations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_startup_deinit(
    checkpoint: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        unsafe { read(checkpoint, length)? };
        let state = checkpoint.cast::<Startup>();
        unsafe {
            (*state).magic = 0;
            ptr::drop_in_place(state);
        }
        Ok(())
    })
}
