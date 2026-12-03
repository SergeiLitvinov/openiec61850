//! Fresh native LG/catalog construction through the original complete SCL log installer.
#[cfg(feature = "hosted")]
use crate::{OpenIec61850SclCallerPlan, scl_engineering::read_caller_plan};
mod plan;
mod source;
use super::{data_limits, journal, lcb, model_state, type_limits, variable_limits};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850ArenaLcbDestinationConfig,
    OpenIec61850ArenaLcbMetadataConfig, OpenIec61850ArenaReportOutboxLayout, OpenIec61850Bytes,
    abi_support::boundary,
    abi_support::{region, separate},
    arena_server::log_control,
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::server::{
    CallerMmsDataSetSeed, CallerMmsLcbBinding, CallerMmsLcbMetadata, CallerMmsLogSeed,
    CallerMmsProducerStartupLimits, CallerMmsReadLimits,
};
pub use plan::*;
pub use source::*;
/// Independent LG request capacity and explicit provisional ID/time/disclosure profile.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSclLogConfig {
    /// Existing LG service attributes per request, 1..=64.
    pub maximum_attributes: usize,
    /// Explicit metadata schema; maximum_entry_id must be positive. No clock is inferred.
    pub metadata: OpenIec61850ArenaLcbMetadataConfig,
}
/// Three independent original runtime regions and transient opaque schema-reference scratch.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaSclLogLayout {
    /// Existing change-driven control state.
    pub control: OpenIec61850ArenaReportOutboxLayout,
    /// Existing LG service scratch and explicit metadata profile.
    pub service: OpenIec61850ArenaReportOutboxLayout,
    /// Existing owned DatSet/LogRef catalog; capacity-qualified queries reserve inactive choices.
    pub catalog: OpenIec61850ArenaReportOutboxLayout,
    /// Temporary opaque schema-reference bytes, cleared before return; never serialize them.
    pub schema_bytes: usize,
    /// Required schema-reference scratch alignment.
    pub schema_alignment: usize,
}
fn config(c: OpenIec61850ArenaSclLogConfig) -> Result<(), i32> {
    if c.metadata.maximum_entry_id == 0
        || i32::try_from(c.metadata.maximum_entry_id).is_err()
        || c.metadata.includes_date > 1
        || c.metadata.permissions & !3 != 0
    {
        return Err(ARG);
    }
    Ok(())
}
/// Query source-specific LG/control/catalog storage and transient caller schema scratch.
/// # Safety
/// Original immutable plan and aligned writable output outside all owned source capacities.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_log_layout(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclLogConfig,
    out: *mut OpenIec61850ArenaSclLogLayout,
) -> i32 {
    unsafe { openiec61850_arena_scl_log_capacity_layout(plan, index, resources, 1, out) }
}
/// Query original SCL log storage with explicit future catalog capacity (1..64).
/// Initial installation still has exactly the one source-declared destination; additional
/// choices require original producer reconfiguration with their own engineering/owner checks.
/// # Safety
/// Same immutable plan/disjoint aligned output contract as scl_log_layout.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_log_capacity_layout(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclLogConfig,
    catalog_capacity: usize,
    out: *mut OpenIec61850ArenaSclLogLayout,
) -> i32 {
    let p = match unsafe { read_caller_plan(plan) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    unsafe {
        layout_view(
            plan::Plan::Hosted(p, index),
            resources,
            catalog_capacity,
            out,
        )
    }
}
unsafe fn layout_view(
    p: plan::Plan<'_>,
    resources: OpenIec61850ArenaSclLogConfig,
    catalog_capacity: usize,
    out: *mut OpenIec61850ArenaSclLogLayout,
) -> i32 {
    boundary(|| {
        config(resources)?;
        let r = region(out, 1).ok_or(ARG)?;
        unsafe { p.validate(&[r])? };
        let mut result = OpenIec61850ArenaSclLogLayout::default();
        for status in [
            unsafe { log_control::openiec61850_arena_log_control_layout(&raw mut result.control) },
            unsafe {
                lcb::openiec61850_arena_lcb_service_layout(
                    resources.maximum_attributes,
                    &raw mut result.service,
                )
            },
            unsafe {
                lcb::openiec61850_arena_lcb_catalog_capacity_layout(
                    catalog_capacity,
                    &raw mut result.catalog,
                )
            },
        ] {
            if status != 0 {
                return Err(status);
            }
        }
        result.schema_bytes = p
            .members()?
            .checked_mul(mem::size_of::<&[u8]>())
            .ok_or(LIMIT)?;
        result.schema_alignment = mem::align_of::<&[u8]>();
        unsafe {
            out.write(result);
        }
        Ok(())
    })
}
struct Rollback {
    control: (*mut c_void, usize),
    service: (*mut c_void, usize),
    catalog: (*mut c_void, usize),
    live: u8,
}
impl Drop for Rollback {
    fn drop(&mut self) {
        unsafe {
            if self.live & 4 != 0 {
                log_control::openiec61850_arena_log_control_deinit(self.control.0, self.control.1);
            }
            if self.live & 2 != 0 {
                lcb::openiec61850_arena_lcb_service_deinit(self.service.0, self.service.1);
            }
            if self.live & 1 != 0 {
                lcb::openiec61850_arena_lcb_catalog_deinit(self.catalog.0, self.catalog.1);
            }
        }
    }
}
struct Clear {
    pointer: *mut c_void,
    length: usize,
}
impl Drop for Clear {
    fn drop(&mut self) {
        if self.length != 0 {
            unsafe {
                ptr::write_bytes(self.pointer.cast::<u8>(), 0, self.length);
            }
        }
    }
}
fn bytes(v: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: v.as_ptr(),
        length: v.len(),
    }
}
/// Install fresh disabled LG/control/catalog using the original complete Rust log seed installer.
/// Validates complete source schemas, exact retained static definition, protected LG fields and
/// the original journal from this same source plan/index. Uses caller schema scratch; no
/// heap, stack-sized member table, timer, record/ID/time generator, sample callback or I/O starts.
/// Failure leaves all three target prefixes inactive, model/list/journal unchanged; scratch and
/// inactive bytes may change. Source names can be copied with caller_plan_log_text before freeing
/// the plan for existing native endpoint dispatch. This is fresh installation, not live rebind or
/// a transferable whole-IED provenance/authorization receipt. Keep ordinary binding checks.
/// # Safety
/// Original immutable plan, live model/journal/source checkpoint, three queried aligned zero-prefix
/// targets and queried transient schema scratch. All complete regions/source capacities are disjoint
/// and exclusively serialized. Targets remain stable through their existing separate deinit calls.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "One source/model/journal borrow and rollback transaction across three independent original runtimes"
)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_log_init(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclLogConfig,
    model: *mut c_void,
    model_length: usize,
    journal: *mut c_void,
    journal_length: usize,
    journal_source: *const c_void,
    journal_source_length: usize,
    control: *mut c_void,
    control_length: usize,
    service: *mut c_void,
    service_length: usize,
    catalog: *mut c_void,
    catalog_length: usize,
    schema: *mut c_void,
    schema_length: usize,
) -> i32 {
    unsafe {
        initialize(
            plan,
            index,
            resources,
            model,
            model_length,
            journal,
            journal_length,
            journal_source,
            journal_source_length,
            control,
            control_length,
            service,
            service_length,
            catalog,
            catalog_length,
            schema,
            schema_length,
            1,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One shared original initializer preserves existing ABI and capacity-aware tracked installation"
)]
#[cfg(feature = "hosted")]
unsafe fn initialize(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclLogConfig,
    model: *mut c_void,
    model_length: usize,
    journal: *mut c_void,
    journal_length: usize,
    journal_source: *const c_void,
    journal_source_length: usize,
    control: *mut c_void,
    control_length: usize,
    service: *mut c_void,
    service_length: usize,
    catalog: *mut c_void,
    catalog_length: usize,
    schema: *mut c_void,
    schema_length: usize,
    catalog_capacity: usize,
) -> i32 {
    let p = match unsafe { read_caller_plan(plan) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    unsafe {
        initialize_view(
            plan::Plan::Hosted(p, index),
            resources,
            model,
            model_length,
            journal,
            journal_length,
            journal_source,
            journal_source_length,
            control,
            control_length,
            service,
            service_length,
            catalog,
            catalog_length,
            schema,
            schema_length,
            catalog_capacity,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One original log seed transaction over independently owned caller regions"
)]
unsafe fn initialize_view(
    p: plan::Plan<'_>,
    resources: OpenIec61850ArenaSclLogConfig,
    model: *mut c_void,
    model_length: usize,
    journal: *mut c_void,
    journal_length: usize,
    journal_source: *const c_void,
    journal_source_length: usize,
    control: *mut c_void,
    control_length: usize,
    service: *mut c_void,
    service_length: usize,
    catalog: *mut c_void,
    catalog_length: usize,
    schema: *mut c_void,
    schema_length: usize,
    catalog_capacity: usize,
) -> i32 {
    boundary(|| {
        config(resources)?;
        let regions = [
            region(model.cast::<u8>(), model_length).ok_or(ARG)?,
            region(journal.cast::<u8>(), journal_length).ok_or(ARG)?,
            region(journal_source.cast::<u8>(), journal_source_length).ok_or(ARG)?,
            region(control.cast::<u8>(), control_length).ok_or(ARG)?,
            region(service.cast::<u8>(), service_length).ok_or(ARG)?,
            region(catalog.cast::<u8>(), catalog_length).ok_or(ARG)?,
            region(schema.cast::<u8>(), schema_length).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        unsafe { p.validate(&regions)? };
        let mut layout = OpenIec61850ArenaSclLogLayout::default();
        let status = unsafe { layout_view(p, resources, catalog_capacity, &raw mut layout) };
        if status != 0 {
            return Err(status);
        }
        for (pointer, length, required) in [
            (control, control_length, layout.control),
            (service, service_length, layout.service),
            (catalog, catalog_length, layout.catalog),
        ] {
            if length < required.bytes || !pointer.addr().is_multiple_of(required.alignment) {
                return Err(ARG);
            }
            if unsafe { pointer.cast::<u64>().read() } != 0 {
                return Err(STATE);
            }
        }
        if schema_length < layout.schema_bytes {
            return Err(LIMIT);
        }
        if !schema.addr().is_multiple_of(layout.schema_alignment) {
            return Err(ARG);
        }
        unsafe {
            p.validate_journal(
                journal_source,
                journal_source_length,
                journal,
                journal_length,
            )?;
        };
        let s = unsafe { model_state(model, model_length) }.ok_or(STATE)?;
        let store = unsafe { journal::read_state(journal, journal_length) }.ok_or(STATE)?;
        let _clear = Clear {
            pointer: schema,
            length: layout.schema_bytes,
        };
        for i in 0..p.members()? {
            let encoded = unsafe { p.schema(i)? };
            unsafe {
                schema.cast::<&[u8]>().add(i).write(encoded);
            }
        }
        let types = if p.members()? == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(schema.cast::<&[u8]>(), p.members()?) }
        };
        let fields = unsafe { p.fields()? }.map(|v| core::str::from_utf8(v).map_err(|_| ARG));
        let [domain, node, name, data_set, log_reference] = fields;
        let seed = CallerMmsLogSeed {
            binding: CallerMmsLcbBinding {
                domain: domain?,
                logical_node: node?,
                name: name?,
                data_set: data_set?,
                log_reference: log_reference?,
            },
            data_set: CallerMmsDataSetSeed {
                encoded_definition: unsafe { p.definition()? },
                encoded_types: types,
            },
            integrity_period: p.period()?,
            trigger_bits: u8::try_from(p.triggers()?).map_err(|_| ARG)?,
            metadata: CallerMmsLcbMetadata {
                maximum_entry_id: resources.metadata.maximum_entry_id,
                includes_date: resources.metadata.includes_date != 0,
            },
        };
        let c = s.config;
        let limits = CallerMmsProducerStartupLimits {
            variables: variable_limits(c),
            types: type_limits(c),
            read: CallerMmsReadLimits {
                data: data_limits(c),
                max_response_bytes: c.maximum_pdu,
                max_projection_work: c.maximum_work,
                allow_branch_structure: false,
            },
        };
        let installed = if store.restored {
            seed.install_with_history(&s.model, &s.lists, &store.store, limits)
        } else {
            seed.install(&s.model, &s.lists, &store.store, limits)
        }
        .map_err(|_| STATE)?;
        let destination = OpenIec61850ArenaLcbDestinationConfig {
            data_set: bytes(unsafe { p.fields()? }[3]),
            log_reference: bytes(unsafe { p.fields()? }[4]),
            members: p.members()?,
            metadata: resources.metadata,
        };
        let mut rollback = Rollback {
            control: (control, control_length),
            service: (service, service_length),
            catalog: (catalog, catalog_length),
            live: 0,
        };
        let status = unsafe {
            lcb::openiec61850_arena_lcb_catalog_capacity_init(
                catalog,
                catalog_length,
                catalog_capacity,
                &raw const destination,
                1,
                0,
            )
        };
        if status != 0 {
            return Err(status);
        }
        rollback.live = 1;
        let status = unsafe {
            lcb::openiec61850_arena_lcb_service_init(
                service,
                service_length,
                resources.maximum_attributes,
            )
        };
        if status != 0 {
            return Err(status);
        }
        rollback.live |= 2;
        let status = unsafe {
            lcb::openiec61850_arena_lcb_service_metadata(
                service,
                service_length,
                resources.metadata,
            )
        };
        if status != 0 {
            return Err(status);
        }
        let status = unsafe {
            log_control::openiec61850_arena_log_control_init(
                control,
                control_length,
                p.members()?,
                p.triggers()?,
            )
        };
        if status != 0 {
            return Err(status);
        }
        rollback.live |= 4;
        *unsafe { log_control::control(control, control_length) }? = installed.control;
        rollback.live = 0;
        Ok(())
    })
}
