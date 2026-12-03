//! Bounded engineering mutations on an exclusive standalone model handle.
use super::{borrowed, checked_span, settings::records};
use crate::application::{OpenIec61850Bytes, OpenIec61850Model, boundary};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_RESOURCE_LIMIT, valid_byte_range,
};
use openiec61850_mms::variable_access::ObjectName;
use openiec61850_server::fixed_model::{
    FixedModelError, FixedVariable, ReportHistoryPolicy, StaticVariableType,
};
use std::mem;

/// Domain-specific declaration identity; bytes are copied before mutation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850VariableName {
    /// MMS domain identifier, nonempty visible ASCII, at most 256 bytes.
    pub domain: OpenIec61850Bytes,
    /// Complete MMS item identifier, same limits.
    pub item: OpenIec61850Bytes,
}
/// Atomic journal identity migration; complete references are copied before mutation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850JournalRename {
    /// Existing complete journal reference, nonempty UTF-8, at most 1024 bytes.
    pub source: OpenIec61850Bytes,
    /// Final complete journal reference, same input limits; semantic limits also apply.
    pub destination: OpenIec61850Bytes,
}

/// Inactive unowned report control rebinding; inputs copied before mutation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ReportControlBinding {
    /// Domain-specific RP/BR base identity.
    pub name: OpenIec61850VariableName,
    /// Complete static data-set reference, nonempty visible ASCII, at most 129 bytes.
    pub data_set: OpenIec61850Bytes,
}

/// Disabled LogControl rebinding; every nested span is copied before mutation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850LogControlBinding {
    /// Domain-specific LG base identity, each identifier at most 256 bytes.
    pub name: OpenIec61850VariableName,
    /// Complete static data-set reference, visible ASCII, at most 129 bytes; empty detaches.
    pub data_set: OpenIec61850Bytes,
    /// Existing journal reference, same limits; empty detaches. History is retained.
    pub journal: OpenIec61850Bytes,
}

/// Existing scoped data-set replacement; BER is a complete DefineNamedVariableList request.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetReplacement {
    /// Complete definition BER, at most 65536 bytes; invoke ID ignored, input copied.
    pub encoded_definition: OpenIec61850Bytes,
    /// Explicit association ID for scope 1; must be zero for scope 0.
    pub owner: u64,
    /// 0=static definition, 1=association-specific definition.
    pub scope: u32,
    /// Must be zero.
    pub reserved: u32,
}

/// Exact engineering data-set identity; no fallback between static and owner scopes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetRemoval {
    /// Complete UTF-8 registry reference, nonempty, at most 1024 bytes; copied on call.
    pub reference: OpenIec61850Bytes,
    /// Association ID for scope 1, including zero if explicitly defined; must be zero for scope 0.
    pub owner: u64,
    /// 0=static definition, 1=association-specific definition.
    pub scope: u32,
    /// Must be zero.
    pub reserved: u32,
}

/// Move a data-set definition within its exact scope.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850DataSetRename {
    /// Existing UTF-8 registry reference, nonempty and at most 1024 bytes.
    pub source: OpenIec61850Bytes,
    /// New UTF-8 registry reference, nonempty and at most 1024 bytes.
    pub destination: OpenIec61850Bytes,
    /// Association ID for scope 1; zero for scope 0.
    pub owner: u64,
    /// 0=static definition, 1=association-specific definition.
    pub scope: u32,
    /// Must be zero.
    pub reserved: u32,
}

/// Typed declaration input for addition or replacement.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850VariableReplacement {
    /// Domain-specific declaration identity.
    pub name: OpenIec61850VariableName,
    /// Complete MMS Data BER, bounded by the aggregate input budget.
    pub encoded_value: OpenIec61850Bytes,
    /// Complete MMS TypeDescription or generated static type field with Enum restrictions.
    pub encoded_type: OpenIec61850Bytes,
}
/// Atomic declaration/service rename; the called API selects the admitted functional class.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850VariableRename {
    /// Existing declaration name or service base identity.
    pub source: OpenIec61850VariableName,
    /// Final domain/item identity; final-name swaps are admitted together.
    pub destination: OpenIec61850VariableName,
}
unsafe fn rows<'a, T>(
    model: *mut OpenIec61850Model,
    data: *const T,
    count: usize,
    budget: usize,
) -> Result<(&'a [T], OpenIec61850Bytes, usize), i32> {
    if model.is_null()
        || !model.is_aligned()
        || !valid_byte_range(model.cast(), mem::size_of::<OpenIec61850Model>())
        || !(1..=8 * 1024 * 1024).contains(&budget)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if count > 1024 {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let destination = OpenIec61850Bytes {
        data: model.cast(),
        length: mem::size_of::<OpenIec61850Model>(),
    };
    let mut total = 0;
    let rows = unsafe { records(data, count, destination, &mut total, budget)? };
    Ok((rows, destination, total))
}
unsafe fn name(
    value: OpenIec61850VariableName,
    destination: OpenIec61850Bytes,
    total: &mut usize,
    budget: usize,
) -> Result<(Vec<u8>, Vec<u8>), i32> {
    for span in [value.domain, value.item] {
        checked_span(
            span,
            256,
            destination.data,
            destination.length,
            total,
            budget,
        )?;
    }
    Ok((
        unsafe { borrowed(value.domain.data, value.domain.length) }.to_vec(),
        unsafe { borrowed(value.item.data, value.item.length) }.to_vec(),
    ))
}
fn object(name: &(Vec<u8>, Vec<u8>)) -> ObjectName<'_> {
    ObjectName::DomainSpecific {
        domain_id: &name.0,
        item_id: &name.1,
    }
}
#[allow(
    clippy::needless_pass_by_value,
    reason = "Consumes the owned error through Result::map_err"
)]
fn status(error: FixedModelError) -> i32 {
    match error {
        FixedModelError::ResourceLimit(_)
        | FixedModelError::DataSet(openiec61850_server::data_set::DataSetError::ResourceLimit {
            ..
        }) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
        FixedModelError::AccessDenied => OPENIEC61850_STATUS_INVALID_STATE,
        _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
    }
}
/// Atomically replace existing ordinary declarations; input copied before mutation.
/// Same-type replacements keep policies. Bound type changes and service-owned fields
/// fail; process/report/log state rolls back together. No actuation callbacks. Hosted alloc API.
/// Maximum 1024 rows; total descriptors/spans 1..8 MiB. Exclusive engineering use.
/// # Safety
/// Live exclusive standalone model and readable aligned initialized rows/nested spans,
/// disjoint from the opaque handle. Null rows permitted only with zero count. No data retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_replace_variables(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableReplacement,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    unsafe { apply_variables(model, input, count, max_input_octets, false) }
}

/// Atomically append typed declarations to a standalone model, including fields
/// required to reinstall a removed service. No service is attached by this call.
/// Maximum 1024 rows; descriptor and span budget 1..8 MiB. Inputs are copied.
/// # Safety
/// Live exclusive standalone model and readable aligned initialized rows/nested spans,
/// disjoint from the opaque handle. Null rows permitted only with zero count.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_add_variables(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableReplacement,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    unsafe { apply_variables(model, input, count, max_input_octets, true) }
}

unsafe fn apply_variables(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableReplacement,
    count: usize,
    max_input_octets: usize,
    append: bool,
) -> i32 {
    boundary(|| {
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let mut declarations = Vec::with_capacity(count);
        for row in rows {
            let (domain, item) =
                unsafe { name(row.name, destination, &mut total, max_input_octets)? };
            for span in [row.encoded_value, row.encoded_type] {
                checked_span(
                    span,
                    max_input_octets,
                    destination.data,
                    destination.length,
                    &mut total,
                    max_input_octets,
                )?;
            }
            let kind = StaticVariableType::decode(unsafe {
                borrowed(row.encoded_type.data, row.encoded_type.length)
            })
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
            declarations.push((
                FixedVariable {
                    domain,
                    item,
                    encoded_value: unsafe {
                        borrowed(row.encoded_value.data, row.encoded_value.length)
                    }
                    .to_vec(),
                },
                kind,
            ));
        }
        let model = unsafe { super::super::handle(model)? };
        if append {
            model.model.add_static_variables(declarations)
        } else {
            model.model.replace_static_variables(declarations)
        }
        .map_err(status)
    })
}
/// Atomically remove unbound ordinary declarations. Surviving policies and internal
/// service indexes are remapped; external cached indexes must be invalidated by the caller.
/// Maximum 1024 rows; total descriptors/names 1..8 MiB. No cascade or actuation callbacks.
/// # Safety
/// Live exclusive standalone model and readable initialized aligned rows/nested spans,
/// disjoint from the opaque handle. Null rows permitted only with zero count. Names copied.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_remove_variables(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableName,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    unsafe { remove(model, input, count, max_input_octets, false) }
}

/// Atomically remove ordinary declarations and dependent elements in all data-set scopes.
/// Removes whole aggregate members containing a deleted field. Surviving owner/order/access
/// remain; empty sets are retained. Retained service bindings reject the whole batch.
/// Maximum 1024 targets; descriptor/name budget 1..8 MiB. No callbacks/events; copied inputs.
/// Caller invalidates cached declaration indexes and data-set metadata. Result bytes preserved.
/// # Safety
/// Exclusive live standalone model; initialized readable aligned rows/nested spans disjoint
/// from its opaque handle. Null rows allowed only with zero count; no reentry/concurrency.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_remove_variables_with_data_sets(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableName,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    unsafe { remove(model, input, count, max_input_octets, true) }
}

unsafe fn remove(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableName,
    count: usize,
    max_input_octets: usize,
    prune_sets: bool,
) -> i32 {
    boundary(|| {
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let owned = rows
            .iter()
            .map(|row| unsafe { name(*row, destination, &mut total, max_input_octets) })
            .collect::<Result<Vec<_>, _>>()?;
        let names: Vec<_> = owned.iter().map(object).collect();
        let model = unsafe { super::super::handle(model)? };
        if prune_sets {
            model
                .model
                .remove_variables_with_data_sets(&names)
                .map_err(status)
        } else {
            model.model.remove_variables(&names).map_err(status)
        }
    })
}
/// Atomically rename unbound ordinary same-FC declarations, including name swaps.
/// Values/indexes/policies remain attached to the original declaration. Dependencies
/// and final-name shadowing reject the whole batch. Caller invalidates external name caches.
/// Maximum 1024 rows; total descriptors/names 1..8 MiB. Hosted alloc API, no callbacks.
/// # Safety
/// Live exclusive standalone model and readable initialized aligned rows/nested spans,
/// disjoint from the opaque handle. Null rows permitted only with zero count. Names copied.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_rename_variables(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableRename,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    unsafe { rename(model, input, count, max_input_octets, false) }
}

/// Atomically rename ordinary declarations and retarget exact data-set members across
/// static and all association scopes. Access selections, owner/order and set names remain.
/// Service/aggregate bindings or invalid resulting references reject the whole batch.
/// Caller synchronizes engineering access and invalidates external cached name metadata.
/// Same input contracts/budgets as rename_variables; result bytes remain unchanged.
/// # Safety
/// Exclusive live standalone model and initialized readable aligned rows/nested spans,
/// disjoint from the opaque handle. Null rows allowed only with zero count.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_rename_variables_with_data_sets(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableRename,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    unsafe { rename(model, input, count, max_input_octets, true) }
}

unsafe fn rename(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableRename,
    count: usize,
    max_input_octets: usize,
    retarget_sets: bool,
) -> i32 {
    boundary(|| {
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let mut owned = Vec::with_capacity(count);
        for row in rows {
            owned.push((
                unsafe { name(row.source, destination, &mut total, max_input_octets)? },
                unsafe { name(row.destination, destination, &mut total, max_input_octets)? },
            ));
        }
        let names: Vec<_> = owned
            .iter()
            .map(|(source, destination)| (object(source), object(destination)))
            .collect();
        let model = unsafe { super::super::handle(model)? };
        if retarget_sets {
            model
                .model
                .rename_variables_with_data_sets(&names)
                .map_err(status)
        } else {
            model.model.rename_variables(&names).map_err(status)
        }
    })
}
/// Remove hosted RCB base names atomically. More than 16 targets reject. Enabled,
/// owned/reserved, segmented/replaying or pending-output blocks and dependencies reject.
/// discard_history must be 0 (preserve queued/retained history) or 1 (explicitly drop
/// inactive history). Budget 1..8 MiB includes descriptors/names; result bytes preserved.
/// No callbacks/events. Caller synchronizes and invalidates cached report metadata.
/// # Safety
/// Exclusive live standalone model and initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows allowed only with zero count; no reentry/concurrency.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_remove_report_controls(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableName,
    count: usize,
    discard_history: u8,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        if discard_history > 1 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        if count > 16 {
            return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let owned = rows
            .iter()
            .map(|row| unsafe { name(*row, destination, &mut total, max_input_octets) })
            .collect::<Result<Vec<_>, _>>()?;
        let names: Vec<_> = owned.iter().map(object).collect();
        let model = unsafe { super::super::handle(model)? };
        model
            .model
            .remove_report_controls(&names, discard_history == 1)
            .map_err(status)
    })
}

/// Atomically remove disabled LogControls and their LG metadata declarations.
/// At most 64 domain/base-item names; enabled targets or referenced fields reject.
/// Shared journals/history remain and permit later producer attachment. All targets
/// are admitted before mutation; result bytes remain. Budget 1..8 MiB, no callbacks/I/O.
/// Caller invalidates cached metadata and declaration indexes before resuming use.
/// # Safety
/// Exclusive live standalone model and initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_remove_log_controls(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableName,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        if count > 64 {
            return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let owned = rows
            .iter()
            .map(|row| unsafe { name(*row, destination, &mut total, max_input_octets) })
            .collect::<Result<Vec<_>, _>>()?;
        let names: Vec<_> = owned.iter().map(object).collect();
        let model = unsafe { super::super::handle(model)? };
        model.model.remove_log_controls(&names).map_err(status)
    })
}

/// Delete exact scoped data sets atomically, at most 1024 targets. Absent/duplicate
/// keys or retained report/log bindings reject. Static/each-owner keys are distinct;
/// an absent owner-specific key never deletes a static definition. No callbacks/I/O.
/// Input budget 1..8 MiB covers rows/references. Result bytes and service state preserved.
/// Caller synchronizes engineering access and invalidates external data-set metadata.
/// # Safety
/// Exclusive live standalone model and initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_remove_data_sets(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850DataSetRemoval,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let mut owned = Vec::new();
        for row in rows {
            if row.reserved != 0 || row.scope > 1 || (row.scope == 0 && row.owner != 0) {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
            checked_span(
                row.reference,
                1024,
                destination.data,
                destination.length,
                &mut total,
                max_input_octets,
            )?;
            let reference =
                std::str::from_utf8(unsafe { borrowed(row.reference.data, row.reference.length) })
                    .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            if reference.is_empty() {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
            let scope = if row.scope == 0 {
                openiec61850_server::data_set::DataSetScope::Static
            } else {
                openiec61850_server::data_set::DataSetScope::AssociationSpecific(
                    openiec61850_server::report_control::AssociationId(row.owner),
                )
            };
            owned.push((scope, reference.to_owned()));
        }
        let names: Vec<_> = owned
            .iter()
            .map(|(scope, reference)| (*scope, reference.as_str()))
            .collect();
        let model = unsafe { super::super::handle(model)? };
        model.model.remove_data_sets(&names).map_err(status)
    })
}

fn report_history_policy(value: u8) -> Result<ReportHistoryPolicy, i32> {
    match value {
        0 => Ok(ReportHistoryPolicy::RequireEmpty),
        1 => Ok(ReportHistoryPolicy::Discard),
        2 => Ok(ReportHistoryPolicy::Preserve),
        _ => Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    }
}

/// Rename up to 1024 scoped data sets and migrate their inactive, unowned RCBs and
/// disabled LCBs atomically. ConfRev advances; LCBs retain journals and history.
/// History mode 0 requires empty queues/history, 1 permits discard, 2 preserves admitted records.
/// Input budget 1..8 MiB covers copied rows/references. Model result bytes retained.
/// Caller synchronizes engineering access and invalidates cached metadata.
/// # Safety
/// Exclusive live standalone model and initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_rename_data_sets_with_observers(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850DataSetRename,
    count: usize,
    discard_history: u8,
    max_input_octets: usize,
) -> i32 {
    use openiec61850_server::{data_set::DataSetScope, report_control::AssociationId};
    boundary(|| {
        let history = report_history_policy(discard_history)?;
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let mut copy_reference = |span: OpenIec61850Bytes| {
            checked_span(
                span,
                1024,
                destination.data,
                destination.length,
                &mut total,
                max_input_octets,
            )?;
            let bytes = unsafe { borrowed(span.data, span.length) };
            let reference =
                std::str::from_utf8(bytes).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            if reference.is_empty() {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
            Ok(reference.to_owned())
        };
        let mut owned = Vec::with_capacity(count);
        for row in rows {
            let scope = match (row.scope, row.owner, row.reserved) {
                (0, 0, 0) => DataSetScope::Static,
                (1, association, 0) => {
                    DataSetScope::AssociationSpecific(AssociationId(association))
                }
                _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
            };
            owned.push((
                scope,
                copy_reference(row.source)?,
                copy_reference(row.destination)?,
            ));
        }
        let names: Vec<_> = owned
            .iter()
            .map(|(scope, source, target)| (*scope, source.as_str(), target.as_str()))
            .collect();
        let model = unsafe { super::super::handle(model)? };
        model
            .model
            .rename_data_sets_with_observers_policy(&names, history)
            .map_err(status)
    })
}

/// Atomically remove idle controls by domain/CO base name, at most 128 targets.
/// Removes installed command and ctlModel declarations. Busy, detached or pending-output
/// controls and referenced fields reject before mutation. No actuation runs; borrowed
/// C handler contexts remain caller-owned. Input budget 1..8 MiB; result bytes preserved.
/// Caller invalidates metadata/index caches; surviving process/status fields remain.
/// # Safety
/// Exclusive live standalone model and initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_remove_controls(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableName,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        if count > 128 {
            return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let owned = rows
            .iter()
            .map(|row| unsafe { name(*row, destination, &mut total, max_input_octets) })
            .collect::<Result<Vec<_>, _>>()?;
        let names: Vec<_> = owned.iter().map(object).collect();
        let model = unsafe { super::super::handle(model)? };
        model.model.remove_controls(&names).map_err(status)
    })
}

/// Atomically remove SGCB metadata/configuration and its private SE declarations.
/// At most 64 domain/SP$SGCB base names. Live edits/dependencies reject before mutation.
/// Current SG values remain with remote-write permission disabled; inactive groups and
/// expired edit state are discarded. No activation runs; C contexts remain caller-owned.
/// Budget 1..8 MiB; result bytes preserved. Invalidate cached metadata/declaration indexes.
/// # Safety
/// Exclusive live standalone model and initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_remove_setting_groups(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableName,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        if count > 64 {
            return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let owned = rows
            .iter()
            .map(|row| unsafe { name(*row, destination, &mut total, max_input_octets) })
            .collect::<Result<Vec<_>, _>>()?;
        let names: Vec<_> = owned.iter().map(object).collect();
        let model = unsafe { super::super::handle(model)? };
        model.model.remove_setting_groups(&names).map_err(status)
    })
}

/// Atomically remove up to 64 journals by copied UTF-8 registry reference, each
/// nonempty and at most 1024 bytes. Attached LogControls block deletion even disabled.
/// discard_history is 0 (reject nonempty history) or 1 (explicitly discard); others reject.
/// No callbacks/events/I/O. Other histories/services/result bytes remain unchanged.
/// Input budget 1..8 MiB includes descriptors/references. Caller synchronizes engineering
/// access and invalidates cached journal discovery/continuation metadata.
/// # Safety
/// Exclusive live standalone model and initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_remove_journals(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850Bytes,
    count: usize,
    discard_history: u8,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        if discard_history > 1 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        if count > 64 {
            return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let mut owned = Vec::new();
        for reference in rows {
            checked_span(
                *reference,
                1024,
                destination.data,
                destination.length,
                &mut total,
                max_input_octets,
            )?;
            let reference =
                std::str::from_utf8(unsafe { borrowed(reference.data, reference.length) })
                    .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            if reference.is_empty() {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
            owned.push(reference.to_owned());
        }
        let references: Vec<_> = owned.iter().map(String::as_str).collect();
        let model = unsafe { super::super::handle(model)? };
        model
            .model
            .remove_journals(&references, discard_history == 1)
            .map_err(status)
    })
}

/// Replace existing scoped data sets atomically, at most 1024 definitions. Selected
/// members must resolve for the owner through the current model/profile. Changed sets
/// observed by reports/logs reject; identity/owner/order/access and final quotas are admitted.
/// No callbacks/events/I/O. Aggregate descriptor/BER budget 1..8 MiB; result bytes preserved.
/// Caller synchronizes engineering access and invalidates external data-set metadata.
/// # Safety
/// Exclusive live standalone model and initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_replace_data_sets(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850DataSetReplacement,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    unsafe { replace_data_sets(model, input, count, max_input_octets, None) }
}

/// Replace scoped DataSets and atomically rebind affected inactive RCBs and disabled LCBs.
/// Changed RCBs advance ConfRev. LCBs retain journal history. Set discard_report_history
/// to 0 to require empty history, 1 to permit discard, or 2 to preserve admitted records.
/// Uses the same row and input byte limits as openiec61850_model_replace_data_sets.
/// # Safety
/// Exclusive live standalone model and initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count. No concurrency or reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_replace_data_sets_with_observers(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850DataSetReplacement,
    count: usize,
    max_input_octets: usize,
    discard_report_history: u8,
) -> i32 {
    let Ok(history) = report_history_policy(discard_report_history) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe { replace_data_sets(model, input, count, max_input_octets, Some(history)) }
}

unsafe fn replace_data_sets(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850DataSetReplacement,
    count: usize,
    max_input_octets: usize,
    discard_report_history: Option<ReportHistoryPolicy>,
) -> i32 {
    boundary(|| {
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let mut owned = Vec::new();
        for row in rows {
            if row.reserved != 0 || row.scope > 1 || (row.scope == 0 && row.owner != 0) {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
            checked_span(
                row.encoded_definition,
                65536,
                destination.data,
                destination.length,
                &mut total,
                max_input_octets,
            )?;
            let scope = if row.scope == 0 {
                openiec61850_server::data_set::DataSetScope::Static
            } else {
                openiec61850_server::data_set::DataSetScope::AssociationSpecific(
                    openiec61850_server::report_control::AssociationId(row.owner),
                )
            };
            owned.push((
                scope,
                unsafe { borrowed(row.encoded_definition.data, row.encoded_definition.length) }
                    .to_vec(),
            ));
        }
        let definitions: Vec<_> = owned
            .iter()
            .map(|(scope, bytes)| (*scope, bytes.as_slice()))
            .collect();
        let model = unsafe { super::super::handle(model)? };
        match discard_report_history {
            None => model
                .model
                .replace_data_sets(&definitions, max_input_octets),
            Some(history) => model.model.replace_data_sets_with_observers_policy(
                &definitions,
                max_input_octets,
                history,
            ),
        }
        .map_err(status)
    })
}

/// Atomically rebind up to 64 disabled LogControls to static sets/existing journals.
/// Copies all inputs; preserves history/settings and reseeds baselines without events,
/// callbacks/I/O. All-target admission includes metadata dependencies and journal provenance.
/// Aggregate descriptors/spans budget is 1..8 MiB. Result bytes remain unchanged.
/// Caller synchronizes engineering access and invalidates external metadata caches.
/// # Safety
/// Exclusive live standalone model; initialized readable aligned rows/spans disjoint
/// from the opaque handle. Null rows only with zero count. No concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_rebind_log_controls(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850LogControlBinding,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        if count > 64 {
            return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let mut owned = Vec::new();
        for row in rows {
            let identity = unsafe { name(row.name, destination, &mut total, max_input_octets)? };
            let mut references = Vec::new();
            for span in [row.data_set, row.journal] {
                checked_span(
                    span,
                    129,
                    destination.data,
                    destination.length,
                    &mut total,
                    max_input_octets,
                )?;
                let bytes = unsafe { borrowed(span.data, span.length) };
                if !bytes.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
                    return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
                }
                references.push(
                    std::str::from_utf8(bytes)
                        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?
                        .to_owned(),
                );
            }
            owned.push((identity, references));
        }
        let bindings: Vec<_> = owned
            .iter()
            .map(|(identity, refs)| (object(identity), refs[0].as_str(), refs[1].as_str()))
            .collect();
        let model = unsafe { super::super::handle(model)? };
        model.model.rebind_log_controls(&bindings).map_err(status)
    })
}

/// Atomically rebind up to 16 inactive unowned report controls to static sets.
/// History mode 2 retains admitted BRCB records. Mode 1 permits discard; ownership/reservation, active
/// segmentation and transport output reject. Mode 0 requires empty queues and history.
/// ConfRev increments once per changed binding; options/settings survive, snapshots reseed
/// without callbacks/events/I/O. Input budget 1..8 MiB; model result bytes retained.
/// Caller synchronizes engineering access and invalidates cached report metadata.
/// # Safety
/// Exclusive live standalone model; readable initialized aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_rebind_report_controls(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850ReportControlBinding,
    count: usize,
    discard_history: u8,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        let history = report_history_policy(discard_history)?;
        if count > 16 {
            return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let mut owned = Vec::new();
        for row in rows {
            let identity = unsafe { name(row.name, destination, &mut total, max_input_octets)? };
            checked_span(
                row.data_set,
                129,
                destination.data,
                destination.length,
                &mut total,
                max_input_octets,
            )?;
            let bytes = unsafe { borrowed(row.data_set.data, row.data_set.length) };
            if bytes.is_empty() || !bytes.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
            owned.push((
                identity,
                std::str::from_utf8(bytes)
                    .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?
                    .to_owned(),
            ));
        }
        let bindings: Vec<_> = owned
            .iter()
            .map(|(identity, reference)| (object(identity), reference.as_str()))
            .collect();
        let model = unsafe { super::super::handle(model)? };
        model
            .model
            .rebind_report_controls_policy(&bindings, history)
            .map_err(status)
    })
}

/// Rename up to 64 journals atomically, including final-name swaps. Attached LogControls
/// must be disabled; their LogRef metadata and runtime journal seeds migrate together.
/// All history/record tags and application-selected tags remain unchanged. No events,
/// callbacks/I/O. Input descriptor/span budget 1..8 MiB; model result bytes preserved.
/// Caller synchronizes and invalidates journal metadata/continuations and updates policy names.
/// # Safety
/// Exclusive live standalone model; readable initialized aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_rename_journals(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850JournalRename,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        if count > 64 {
            return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let mut owned = Vec::new();
        for row in rows {
            let mut references = Vec::new();
            for span in [row.source, row.destination] {
                checked_span(
                    span,
                    1024,
                    destination.data,
                    destination.length,
                    &mut total,
                    max_input_octets,
                )?;
                let reference = std::str::from_utf8(unsafe { borrowed(span.data, span.length) })
                    .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
                if reference.is_empty() {
                    return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
                }
                references.push(reference.to_owned());
            }
            owned.push(references);
        }
        let names: Vec<_> = owned
            .iter()
            .map(|refs| (refs[0].as_str(), refs[1].as_str()))
            .collect();
        let model = unsafe { super::super::handle(model)? };
        model.model.rename_journals(&names).map_err(status)
    })
}

unsafe fn rename_services(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableRename,
    count: usize,
    max_input_octets: usize,
    reports: bool,
) -> i32 {
    boundary(|| {
        let (rows, destination, mut total) =
            unsafe { rows(model, input, count, max_input_octets)? };
        if count > if reports { 16 } else { 64 } {
            return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let mut owned = Vec::new();
        for row in rows {
            owned.push((
                unsafe { name(row.source, destination, &mut total, max_input_octets)? },
                unsafe { name(row.destination, destination, &mut total, max_input_octets)? },
            ));
        }
        let names: Vec<_> = owned
            .iter()
            .map(|(source, destination)| (object(source), object(destination)))
            .collect();
        let model = unsafe { super::super::handle(model)? };
        if reports {
            model.model.rename_report_controls(&names)
        } else {
            model.model.rename_log_controls(&names)
        }
        .map_err(status)
    })
}
/// Atomically rename up to 16 inactive unowned RP/BR base identities, including swaps.
/// Class/RptID/ConfRev/settings/queued history are preserved; active segmentation/replay,
/// ownership/reservation/output and metadata dependencies reject. Inputs copied, aggregate
/// descriptor/span budget 1..8 MiB. No callbacks/events/I/O; result bytes retained.
/// Caller synchronizes and updates external service metadata and name-based policies.
/// # Safety
/// Exclusive live standalone model; initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_rename_report_controls(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableRename,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    unsafe { rename_services(model, input, count, max_input_octets, true) }
}
/// Atomically rename up to 64 disabled LG base identities and their nine metadata fields.
/// Preserve indexes/policies, journals/history, sets/snapshots/deadlines/settings. Final-name
/// swaps admitted; metadata dependencies reject. Copies inputs under 1..8 MiB aggregate
/// descriptor/span budget. No callbacks/events/I/O; model result bytes retained.
/// Caller synchronizes and updates external service metadata and name-based policies.
/// # Safety
/// Exclusive live standalone model; initialized readable aligned rows/spans disjoint
/// from its opaque handle. Null rows only with zero count; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_rename_log_controls(
    model: *mut OpenIec61850Model,
    input: *const OpenIec61850VariableRename,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    unsafe { rename_services(model, input, count, max_input_octets, false) }
}

#[cfg(test)]
mod tests;
