//! Explicit actuation callbacks and atomic static control construction.
use super::{borrowed, checked_span, settings::records};
use crate::application::{OpenIec61850Bytes, OpenIec61850Model, boundary, valid_byte_range};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_server::{
    control::{CommandTermination, ControlHandler, ControlModel, ControlOperation, ControlPolicy},
    fixed_model::{FixedMmsModel, FixedModelError, StaticControl, StaticControlHandler},
    report_control::AssociationId,
};
use std::{ffi::c_void, mem};

/// Explicit behavior/storage policy. These are local construction bounds.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ControlPolicy {
    /// 1=direct, 2=SBO, 3=direct enhanced, 4=SBO enhanced; other values rejected.
    pub model: u8,
    /// Nonzero selection duration in caller monotonic units.
    pub selection_timeout: u64,
    /// Complete MMS ctlVal size limit, 1..1 MiB.
    pub max_value_octets: usize,
    /// Origin identifier size limit, 0..64.
    pub max_origin_octets: usize,
    /// Exactly 0=retain scheduled command or 1=cancel on disconnect.
    pub cancel_scheduled_on_disconnect: u8,
}
/// Immutable control row. CO fields and matching CF.ctlModel must already exist.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticControl {
    /// Domain, at most 256 bytes.
    pub domain: OpenIec61850Bytes,
    /// LN$CO$object base, at most 256 bytes.
    pub item: OpenIec61850Bytes,
    /// Explicit control policy.
    pub policy: OpenIec61850ControlPolicy,
}
/// Validated actuation metadata. All spans and this descriptor are call-scoped borrows.
#[repr(C)]
pub struct OpenIec61850ControlActuationRequest {
    /// Requesting association, also used for explicit enhanced completion.
    pub association: u64,
    /// Complete MMS Data encoding of ctlVal; no enclosing Oper structure.
    pub value: OpenIec61850Bytes,
    /// Origin identifier bytes.
    pub origin: OpenIec61850Bytes,
    /// Origin category.
    pub origin_category: u8,
    /// Command correlation number.
    pub control_number: u8,
    /// Exactly 0 or 1.
    pub test: u8,
    /// Exactly 0 or 1.
    pub interlock: u8,
    /// Exactly 0 or 1.
    pub synchrocheck: u8,
}
/// Return zero on acceptance, nonzero u16 on rejection without physical changes.
/// Enhanced acceptance still requires explicit completion after this callback returns.
pub type OpenIec61850ControlActuationCallback =
    Option<unsafe extern "C" fn(*mut c_void, *const OpenIec61850ControlActuationRequest) -> u16>;
/// Application actuation policy, separate from generated configuration.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ControlActuation {
    /// Required callback; installation never invokes it.
    pub callback: OpenIec61850ControlActuationCallback,
    /// Borrowed until destruction; null permitted for stateless callbacks.
    pub context: *mut c_void,
}
struct ActuationBridge {
    callback: unsafe extern "C" fn(*mut c_void, *const OpenIec61850ControlActuationRequest) -> u16,
    context: *mut c_void,
}
// SAFETY: registration requires thread-transferable callbacks/contexts and exclusive access.
unsafe impl Send for ActuationBridge {}
impl ControlHandler for ActuationBridge {
    type Error = u16;
    fn operate(&mut self, operation: ControlOperation<'_>) -> Result<(), u16> {
        let mut value = Vec::new();
        openiec61850_mms::data::encode_data(&operation.value, &mut value).map_err(|_| u16::MAX)?;
        let request = OpenIec61850ControlActuationRequest {
            association: operation.association.0,
            value: OpenIec61850Bytes {
                data: value.as_ptr(),
                length: value.len(),
            },
            origin: OpenIec61850Bytes {
                data: operation.origin.identifier.as_ptr(),
                length: operation.origin.identifier.len(),
            },
            origin_category: operation.origin.category,
            control_number: operation.control_number,
            test: u8::from(operation.test),
            interlock: u8::from(operation.checks.interlock()),
            synchrocheck: u8::from(operation.checks.synchrocheck()),
        };
        // SAFETY: registration contract keeps callback/context live; request spans live for call.
        let result = unsafe { (self.callback)(self.context, &raw const request) };
        if result == 0 { Ok(()) } else { Err(result) }
    }
}
fn policy(p: OpenIec61850ControlPolicy) -> Result<ControlPolicy, i32> {
    let model = match p.model {
        1 => ControlModel::Direct,
        2 => ControlModel::SelectBeforeOperate,
        3 => ControlModel::DirectEnhanced,
        4 => ControlModel::SelectBeforeOperateEnhanced,
        _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    };
    if p.selection_timeout == 0
        || !(1..=1024 * 1024).contains(&p.max_value_octets)
        || p.max_origin_octets > 64
        || p.cancel_scheduled_on_disconnect > 1
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(ControlPolicy {
        model,
        selection_timeout: p.selection_timeout,
        max_value_size: p.max_value_octets,
        max_origin_size: p.max_origin_octets,
        cancel_scheduled_on_disconnect: p.cancel_scheduled_on_disconnect == 1,
    })
}
pub(in crate::application) struct Definitions<'a> {
    rows: Vec<StaticControl<'a>>,
    handlers: Vec<StaticControlHandler>,
}
/// Validate all descriptor/field aliases before exclusive opaque handle access.
pub(in crate::application) unsafe fn definitions<'a, T>(
    destination: *mut T,
    rows: *const OpenIec61850StaticControl,
    count: usize,
    actuations: *const OpenIec61850ControlActuation,
    budget: usize,
) -> Result<Definitions<'a>, i32> {
    if destination.is_null()
        || !destination.is_aligned()
        || !valid_byte_range(destination.cast(), mem::size_of::<T>())
        || !(1..=8 * 1024 * 1024).contains(&budget)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if count > 128 {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let out = OpenIec61850Bytes {
        data: destination.cast(),
        length: mem::size_of::<T>(),
    };
    let mut total = 0;
    let rows = unsafe { records(rows, count, out, &mut total, budget)? };
    let actuations = unsafe { records(actuations, count, out, &mut total, budget)? };
    let mut result = Definitions {
        rows: Vec::with_capacity(count),
        handlers: Vec::with_capacity(count),
    };
    for (row, actuation) in rows.iter().zip(actuations) {
        let callback = actuation
            .callback
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        if !actuation.context.is_null() {
            let mut context_charge = 0;
            checked_span(
                OpenIec61850Bytes {
                    data: actuation.context.cast(),
                    length: 1,
                },
                1,
                out.data,
                out.length,
                &mut context_charge,
                1,
            )?;
        }
        let policy = policy(row.policy)?;
        for span in [row.domain, row.item] {
            checked_span(span, 256, out.data, out.length, &mut total, budget)?;
        }
        result.rows.push(StaticControl {
            domain: unsafe { borrowed(row.domain.data, row.domain.length) },
            item: unsafe { borrowed(row.item.data, row.item.length) },
            policy,
        });
        result.handlers.push(Box::new(ActuationBridge {
            callback,
            context: actuation.context,
        }));
    }
    Ok(result)
}
pub(in crate::application) fn apply(
    model: &mut FixedMmsModel,
    rows: Definitions<'_>,
    budget: usize,
) -> Result<(), i32> {
    model
        .apply_static_controls(&rows.rows, rows.handlers, budget)
        .map_err(|e| match e {
            FixedModelError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
        })
}
/// Atomically load fresh idle controls after process seeds, before admitting clients.
/// Limit: 128 total controls; 1..8 MiB budget covers C descriptors/fields and independently
/// Rust construction descriptors/fields. Bytes copied, contexts borrowed on success only.
/// Rejection preserves existing values/control state/handlers; no installation actuation.
/// No ownership/destructor transfer. This API uses heap storage.
/// # Safety
/// Exclusive live model; readable aligned rows and actuation array of count entries,
/// readable nested spans, all disjoint from the opaque allocation. Null arrays allowed
/// for zero count. Callbacks/contexts must outlive the model, support synchronized thread
/// transfer and never unwind, block or reenter. Request spans may not be retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_controls(
    model: *mut OpenIec61850Model,
    rows: *const OpenIec61850StaticControl,
    count: usize,
    actuations: *const OpenIec61850ControlActuation,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let rows = unsafe { definitions(model, rows, count, actuations, max_input_octets)? };
        let model = unsafe { super::super::handle(model)? };
        apply(&mut model.model, rows, max_input_octets)
    })
}
pub(in crate::application) unsafe fn completion<'a, T>(
    destination: *mut T,
    reference: OpenIec61850Bytes,
    success: u8,
    additional_cause: u16,
) -> Result<(&'a str, CommandTermination), i32> {
    if destination.is_null()
        || !destination.is_aligned()
        || !valid_byte_range(destination.cast(), mem::size_of::<T>())
        || success > 1
        || (success == 1 && additional_cause != 0)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let mut total = 0;
    checked_span(
        reference,
        513,
        destination.cast(),
        mem::size_of::<T>(),
        &mut total,
        513,
    )?;
    let reference = std::str::from_utf8(unsafe { borrowed(reference.data, reference.length) })
        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    if reference.is_empty() {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok((
        reference,
        if success == 1 {
            CommandTermination::Success
        } else {
            CommandTermination::Failure { additional_cause }
        },
    ))
}
pub(in crate::application) fn complete(
    model: &mut FixedMmsModel,
    reference: &str,
    association: u64,
    number: u8,
    termination: CommandTermination,
) -> Result<(), i32> {
    model
        .complete_control(reference, AssociationId(association), number, termination)
        .map_err(|e| match e {
            FixedModelError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            _ => OPENIEC61850_STATUS_INVALID_STATE,
        })
}
/// Complete a pending enhanced command after physical outcome is known. Reference is
/// domain/LN$CO$object; association and control_number must match accepted actuation.
/// Exactly success=1 with cause=0, or success=0 with application additional_cause.
/// Queues termination for normal service polling; mismatch preserves the pending command.
/// # Safety
/// Exclusive live model; readable reference span disjoint from its opaque allocation.
/// Call only after actuation callback returns; never reenter from that callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_complete_control(
    model: *mut OpenIec61850Model,
    reference: OpenIec61850Bytes,
    association: u64,
    control_number: u8,
    success: u8,
    additional_cause: u16,
) -> i32 {
    boundary(|| {
        let (reference, termination) =
            unsafe { completion(model, reference, success, additional_cause)? };
        let model = unsafe { super::super::handle(model)? };
        complete(
            &mut model.model,
            reference,
            association,
            control_number,
            termination,
        )
    })
}

#[cfg(test)]
mod tests;
