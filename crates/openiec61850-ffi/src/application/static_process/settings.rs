//! Explicit callbacks and bounded, atomic SGCB construction.
use super::{borrowed, checked_span};
use crate::application::{
    OpenIec61850Bytes, OpenIec61850Model, OpenIec61850SettingActivationCallback, boundary,
    live_server::SettingActivationBridge, ranges_overlap, valid_byte_range,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_server::{
    fixed_model::{FixedMmsModel, FixedModelError, StaticSettingGroup, StaticSettingHandler},
    setting_group::SettingGroupLimits,
};
use std::{ffi::c_void, mem, slice};

/// Explicit setting storage/edit limits. Ceilings are not memory reservations.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SettingLimits {
    /// 1..64 groups.
    pub max_groups: usize,
    /// 1..4096 settings per group.
    pub max_settings_per_group: usize,
    /// 1..1 MiB encoded bytes per value.
    pub max_value_octets: usize,
    /// At least max_value_octets, at most 16 MiB committed bytes.
    pub max_total_octets: usize,
    /// Nonzero duration in the caller's monotonic units.
    pub edit_timeout: u64,
}
/// Ordered SG/SE pair, canonical domain/item MMS references.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SettingBinding {
    /// SG reference, at most 513 bytes.
    pub committed: OpenIec61850Bytes,
    /// SE reference, at most 513 bytes.
    pub editable: OpenIec61850Bytes,
}
/// Immutable SGCB configuration. Values are flattened in group-major binding order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticSettingGroup {
    /// Domain, at most 256 bytes.
    pub domain: OpenIec61850Bytes,
    /// Existing base ending $SP$SGCB, at most 256 bytes.
    pub item: OpenIec61850Bytes,
    /// Readable aligned binding descriptors.
    pub bindings: *const OpenIec61850SettingBinding,
    /// 1..4096 ordered SG/SE pairs.
    pub binding_count: usize,
    /// Readable aligned spans containing complete MMS Data values.
    pub values: *const OpenIec61850Bytes,
    /// Exactly group_count times binding_count.
    pub value_count: usize,
    /// 1..64 groups.
    pub group_count: u16,
    /// Initial one-based group.
    pub active_group: u16,
    /// Explicit storage and edit limits.
    pub limits: OpenIec61850SettingLimits,
}
/// Explicit application policy, separate from generated data. Context is borrowed.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SettingActivation {
    /// Required; return zero only after atomic application activation.
    pub callback: OpenIec61850SettingActivationCallback,
    /// Borrowed until destruction/replacement; null allowed for stateless callbacks.
    pub context: *mut c_void,
}
fn limits(value: OpenIec61850SettingLimits) -> Result<SettingGroupLimits, i32> {
    if !(1..=64).contains(&value.max_groups)
        || !(1..=4096).contains(&value.max_settings_per_group)
        || !(1..=1024 * 1024).contains(&value.max_value_octets)
        || value.max_total_octets < value.max_value_octets
        || value.max_total_octets > 16 * 1024 * 1024
        || value.edit_timeout == 0
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(SettingGroupLimits {
        max_groups: value.max_groups,
        max_settings_per_group: value.max_settings_per_group,
        max_value_octets: value.max_value_octets,
        max_total_octets: value.max_total_octets,
        edit_timeout: value.edit_timeout,
    })
}
pub(super) unsafe fn records<'a, T>(
    data: *const T,
    count: usize,
    destination: OpenIec61850Bytes,
    total: &mut usize,
    budget: usize,
) -> Result<&'a [T], i32> {
    let length = count
        .checked_mul(mem::size_of::<T>())
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    if count != 0 && (data.is_null() || !data.is_aligned()) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    checked_span(
        OpenIec61850Bytes {
            data: data.cast(),
            length,
        },
        usize::MAX,
        destination.data,
        destination.length,
        total,
        budget,
    )?;
    // SAFETY: validated extents/alignment; caller guarantees initialized readable descriptors.
    Ok(if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, count) }
    })
}
struct Row<'a> {
    domain: &'a [u8],
    item: &'a [u8],
    bindings: Vec<(&'a str, &'a str)>,
    groups: Vec<Vec<&'a [u8]>>,
    active_group: u16,
    limits: SettingGroupLimits,
}
pub(in crate::application) struct Definitions<'a> {
    rows: Vec<Row<'a>>,
    handlers: Vec<StaticSettingHandler>,
}
/// All nested extent/alias checks precede mutable opaque handle access.
#[allow(
    clippy::too_many_lines,
    reason = "bounded nested input validation precedes exclusive handle access"
)]
pub(in crate::application) unsafe fn definitions<'a, T>(
    destination: *mut T,
    rows: *const OpenIec61850StaticSettingGroup,
    count: usize,
    activations: *const OpenIec61850SettingActivation,
    budget: usize,
) -> Result<Definitions<'a>, i32> {
    if destination.is_null()
        || !destination.is_aligned()
        || !valid_byte_range(destination.cast(), mem::size_of::<T>())
        || !(1..=16 * 1024 * 1024).contains(&budget)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if count > 64 {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let destination = OpenIec61850Bytes {
        data: destination.cast(),
        length: mem::size_of::<T>(),
    };
    let mut total = 0;
    let rows = unsafe { records(rows, count, destination, &mut total, budget)? };
    let activations = unsafe { records(activations, count, destination, &mut total, budget)? };
    let mut result = Definitions {
        rows: Vec::with_capacity(count),
        handlers: Vec::with_capacity(count),
    };
    let mut bindings_count = 0usize;
    let mut values_count = 0usize;
    for (row, activation) in rows.iter().zip(activations) {
        let callback = activation
            .callback
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        if !activation.context.is_null()
            && ranges_overlap(
                activation.context.cast(),
                1,
                destination.data,
                destination.length,
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let limits = limits(row.limits)?;
        if row.binding_count == 0
            || row.binding_count > limits.max_settings_per_group
            || row.group_count == 0
            || usize::from(row.group_count) > limits.max_groups
            || row.active_group == 0
            || row.active_group > row.group_count
            || row.value_count
                != row
                    .binding_count
                    .checked_mul(usize::from(row.group_count))
                    .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        bindings_count = bindings_count
            .checked_add(row.binding_count)
            .filter(|n| *n <= 65536)
            .ok_or(OPENIEC61850_STATUS_RESOURCE_LIMIT)?;
        values_count = values_count
            .checked_add(row.value_count)
            .filter(|n| *n <= 65536)
            .ok_or(OPENIEC61850_STATUS_RESOURCE_LIMIT)?;
        for bytes in [row.domain, row.item] {
            checked_span(
                bytes,
                256,
                destination.data,
                destination.length,
                &mut total,
                budget,
            )?;
        }
        let bindings = unsafe {
            records(
                row.bindings,
                row.binding_count,
                destination,
                &mut total,
                budget,
            )?
        };
        let values =
            unsafe { records(row.values, row.value_count, destination, &mut total, budget)? };
        let mut pairs = Vec::with_capacity(bindings.len());
        for binding in bindings {
            for bytes in [binding.committed, binding.editable] {
                checked_span(
                    bytes,
                    513,
                    destination.data,
                    destination.length,
                    &mut total,
                    budget,
                )?;
            }
            let reference = |bytes: OpenIec61850Bytes| {
                std::str::from_utf8(unsafe { borrowed(bytes.data, bytes.length) })
                    .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)
            };
            pairs.push((reference(binding.committed)?, reference(binding.editable)?));
        }
        for bytes in values {
            checked_span(
                *bytes,
                limits.max_value_octets,
                destination.data,
                destination.length,
                &mut total,
                budget,
            )?;
        }
        let groups = values
            .chunks_exact(row.binding_count)
            .map(|group| {
                group
                    .iter()
                    .map(|bytes| unsafe { borrowed(bytes.data, bytes.length) })
                    .collect()
            })
            .collect();
        result.rows.push(Row {
            domain: unsafe { borrowed(row.domain.data, row.domain.length) },
            item: unsafe { borrowed(row.item.data, row.item.length) },
            bindings: pairs,
            groups,
            active_group: row.active_group,
            limits,
        });
        result.handlers.push(Box::new(SettingActivationBridge {
            callback,
            context: activation.context,
        }));
    }
    Ok(result)
}
pub(in crate::application) fn apply(
    model: &mut FixedMmsModel,
    definitions: Definitions<'_>,
    budget: usize,
) -> Result<(), i32> {
    let groups: Vec<Vec<&[&[u8]]>> = definitions
        .rows
        .iter()
        .map(|row| row.groups.iter().map(Vec::as_slice).collect())
        .collect();
    let rows: Vec<_> = definitions
        .rows
        .iter()
        .zip(&groups)
        .map(|(row, groups)| StaticSettingGroup {
            domain: row.domain,
            item: row.item,
            bindings: &row.bindings,
            groups,
            active_group: row.active_group,
            limits: row.limits,
        })
        .collect();
    model
        .apply_static_setting_groups(&rows, definitions.handlers, budget)
        .map_err(|error| match error {
            FixedModelError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
        })
}
/// Atomically load SGCB/groups into an exclusively accessed model.
/// Existing report/log observers admit changed committed values as one transaction.
/// Up to 64 controls, 65536 bindings/values per batch, budget 1..16 MiB. Input bytes and
/// descriptors are copied; callbacks/contexts alone remain borrowed. Rust construction
/// also charges its descriptors and rollback copies against the same budget.
/// Installation never calls the application. Failure preserves values/old handlers and
/// retains no new contexts; no context ownership/destructor is transferred.
/// # Safety
/// Exclusive live model; readable initialized aligned rows and activation array of count
/// entries, readable nested spans, all disjoint from the opaque allocation. Null arrays
/// allowed for count zero. Successful callbacks/contexts must outlive the model or
/// replacement, support synchronized thread transfer, never unwind/reenter/block, and
/// apply the entire group atomically or reject without changing application state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_settings(
    model: *mut OpenIec61850Model,
    rows: *const OpenIec61850StaticSettingGroup,
    count: usize,
    activations: *const OpenIec61850SettingActivation,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let definitions =
            unsafe { definitions(model, rows, count, activations, max_input_octets)? };
        let model = unsafe { super::super::handle(model)? };
        apply(&mut model.model, definitions, max_input_octets)
    })
}

#[cfg(test)]
mod tests;
