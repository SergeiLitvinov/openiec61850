//! Native caller-region singleton CO service over the original shared control engine.
#[cfg(feature = "hosted")]
use crate::OpenIec61850SclControlPlan;
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG,
    OPENIEC61850_STATUS_INVALID_STATE as STATE, OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850ArenaServerRcbAssociation,
    OpenIec61850Bytes,
    abi_support::boundary,
    abi_support::{region, separate},
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::{
    data::{self, BorrowedDataValues},
    server::{
        CallerMmsModelVersion, ServerServiceLimits,
        control::{
            CallerControlHandler, CallerControlOperation, CommandTermination, ControlModel,
            ControlPolicy, ControlState,
        },
        control_service::{
            CallerMmsControlService, ControlAccess, ControlAccessRequest, ControlDispatch,
            ControlFailureProfile, ControlPlanInstallation, ControlServiceBuffers,
            ControlServiceError, ControlServicePolicy,
        },
        decode_server_request,
    },
    variable_access::BorrowedVariables,
};
pub(in crate::arena_server) mod plans;
pub use plans::{OpenIec61850ArenaControlPlan, OpenIec61850ArenaControlPlanAttribute};
mod dispatch;
mod lifecycle;
pub use dispatch::*;
pub use lifecycle::*;
const MAGIC: u64 = 0x6185_0a00_c070_0001;

/// Explicit resources/lifecycle for one original SCL CO endpoint. Mode comes from its plan.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerControlConfig {
    /// Complete retained command and ctlVal capacity, 3..=1048576 bytes each.
    pub maximum_command_bytes: usize,
    /// Retained origin identifier, 0..=256 bytes.
    pub maximum_origin_bytes: usize,
    /// Retained LastApplError/CommandTermination capacity, 256..=1048576.
    pub maximum_information_bytes: usize,
    /// Canonical domain/item Oper reference capacity, 1..=4096 bytes.
    pub maximum_reference_bytes: usize,
    /// Complete request/response bound, 256..=1048576. Output capacity also applies.
    pub maximum_pdu: usize,
    /// Explicit positive monotonic selection timeout, in the caller's clock units.
    pub selection_timeout: u64,
    /// Exactly 0/1; whether disconnect cancels scheduled physical work.
    pub cancel_scheduled_on_disconnect: u32,
    /// Explicit LastApplError.error mapping for actuator failures.
    pub application_error: i64,
}
/// Build-specific opaque region. Keep its address fixed through deinit.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerControlLayout {
    /// Required byte extent for this binary/configuration.
    pub bytes: usize,
    /// Required stable base alignment.
    pub alignment: usize,
}
/// Validated admitted actuator operation. All spans are transient, read-only callback views.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerControlOperation {
    /// Complete MMS Data ctlVal BER, independent of the containing command structure.
    pub value: OpenIec61850Bytes,
    /// Original admitted origin identifier.
    pub origin: OpenIec61850Bytes,
    /// Original application association identity.
    pub association: u64,
    /// Original transport generation paired with association.
    pub association_generation: u64,
    /// Original origin category.
    pub origin_category: u32,
    /// Original eight-bit ctlNum, widened for C.
    pub control_number: u32,
    /// Original Test flag, zero/one.
    pub test: u32,
    /// Bit 0 interlock, bit 1 synchrocheck.
    pub checks: u32,
}
/// Return zero on success or an application-selected u16 additional cause on refusal.
pub type OpenIec61850ArenaServerControlOperate = Option<
    unsafe extern "C" fn(*mut c_void, *const OpenIec61850ArenaServerControlOperation) -> u16,
>;
/// Explicit UTC-to-monotonic conversion: return 0 and fill out, otherwise refuse activation.
pub type OpenIec61850ArenaServerControlActivation =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, u64, *mut u64) -> i32>;
/// Temporary trusted connection policy/callbacks; none are retained by the endpoint.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerControlPolicy {
    /// Application binds this identity/generation to the original authenticated transport.
    pub association: OpenIec61850ArenaServerRcbAssociation,
    /// 1 Select, 2 SelectWithValue, 4 Operate, 8 Cancel. Zero denies commands.
    pub permissions: u32,
    /// External temporary actuator/clock context, never retained.
    pub context: *mut c_void,
    /// Required when Operate is permitted, and for polling retained scheduled commands.
    pub operate: OpenIec61850ArenaServerControlOperate,
    /// Optional explicit converter; absent refuses nonzero activation timestamps.
    pub activation_time: OpenIec61850ArenaServerControlActivation,
}
/// Copied lifecycle summary. Historical startup counts are not modified by this endpoint.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerControlState {
    /// 0 idle, 1 selected, 2 scheduled, 3 awaiting termination.
    pub kind: u32,
    /// Current owner, zero when idle; does not assert authentication.
    pub owner: u64,
    /// Original ctlNum when awaiting termination; zero otherwise.
    pub control_number: u32,
    /// Exactly zero/one; whether wake_at is present.
    pub has_wake: u32,
    /// Earliest absolute selection expiry or activation in caller clock units.
    pub wake_at: u64,
    /// Retained output for the supplied exact association generation, or zero.
    pub information_bytes: usize,
}
#[repr(C)]
struct Control {
    magic: u64,
    length: usize,
    model: usize,
    model_length: usize,
    version: CallerMmsModelVersion,
    config: OpenIec61850ArenaServerControlConfig,
    service: CallerMmsControlService<'static, 'static>,
    value: &'static mut [u8],
    callback_value: &'static mut [u8],
    last_now: Option<u64>,
}
pub(in crate::arena_server) fn valid(c: OpenIec61850ArenaServerControlConfig) -> bool {
    (3..=1_048_576).contains(&c.maximum_command_bytes)
        && c.maximum_origin_bytes <= 256
        && (256..=1_048_576).contains(&c.maximum_information_bytes)
        && (1..=4096).contains(&c.maximum_reference_bytes)
        && (256..=1_048_576).contains(&c.maximum_pdu)
        && c.selection_timeout != 0
        && c.cancel_scheduled_on_disconnect <= 1
}
fn layout(c: OpenIec61850ArenaServerControlConfig) -> Option<OpenIec61850ArenaServerControlLayout> {
    if !valid(c) {
        return None;
    }
    let bytes = mem::size_of::<Control>()
        .checked_add(c.maximum_command_bytes.checked_mul(5)?)?
        .checked_add(c.maximum_origin_bytes)?
        .checked_add(c.maximum_information_bytes)?
        .checked_add(c.maximum_reference_bytes)?
        .checked_add(binding_name_bytes(c)?)?;
    Some(OpenIec61850ArenaServerControlLayout {
        bytes,
        alignment: mem::align_of::<Control>(),
    })
}
/// Five original domain/item pairs; ctlModel is at most four bytes longer than Oper.
/// The complete canonical Oper reference already has to fit maximum_reference_bytes.
pub(super) fn binding_name_bytes(c: OpenIec61850ArenaServerControlConfig) -> Option<usize> {
    c.maximum_reference_bytes.checked_add(4)?.checked_mul(5)
}
unsafe fn read<'a>(arena: *mut c_void, length: usize) -> Result<&'a mut Control, i32> {
    if length < mem::size_of::<Control>()
        || !arena.addr().is_multiple_of(mem::align_of::<Control>())
        || region(arena.cast::<u8>(), length).is_none()
    {
        return Err(ARG);
    }
    if unsafe { arena.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let state = unsafe { &mut *arena.cast::<Control>() };
    if state.length != length {
        return Err(STATE);
    }
    Ok(state)
}
impl Control {
    fn clock(&mut self, now: u64) -> Result<(), i32> {
        if self.last_now.is_some_and(|last| now < last) {
            return Err(STATE);
        }
        self.last_now = Some(now);
        Ok(())
    }
    fn external<T>(&self, pointer: *const T, count: usize) -> Result<(), i32> {
        let r = region(pointer, count).ok_or(ARG)?;
        if crate::ranges_overlap(r.0, r.1, ptr::from_ref(self).cast(), self.length)
            || crate::ranges_overlap(
                r.0,
                r.1,
                core::ptr::without_provenance::<u8>(self.model),
                self.model_length,
            )
        {
            return Err(ARG);
        }
        Ok(())
    }
    fn owner(&self, model: *mut c_void, length: usize) -> Result<(), i32> {
        if self.model != model.addr() || self.model_length != length {
            return Err(STATE);
        }
        unsafe {
            super::model::with_model(model, length, |m| {
                if m.version() == Some(self.version) {
                    Ok(())
                } else {
                    Err(STATE)
                }
            })
        }?
    }
}
pub(in crate::arena_server) fn failure(e: &ControlServiceError) -> i32 {
    match e {
        ControlServiceError::Capacity { .. } | ControlServiceError::BatchStorage { .. } => LIMIT,
        ControlServiceError::Data(_) | ControlServiceError::Wire(_) => MALFORMED,
        _ => STATE,
    }
}
/// Query opaque storage without changing the model or plan.
/// # Safety
/// Aligned writable out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_layout(
    config: OpenIec61850ArenaServerControlConfig,
    out: *mut OpenIec61850ArenaServerControlLayout,
) -> i32 {
    boundary(|| {
        region(out, 1).ok_or(ARG)?;
        let l = layout(config).ok_or(ARG)?;
        unsafe { out.write(l) };
        Ok(())
    })
}
/// Install a fresh singleton from the source declaration and actual original versioned target.
/// Copies names into this region so model-bank reuse cannot overwrite original registration.
/// Plan may be destroyed after success. No callback, I/O, raw-write permission or command runs.
/// Failure leaves the prefix inactive; reference scratch may change. Zero the initial prefix.
/// # Safety
/// Live immutable plan, original live model and exclusive queried aligned region, all disjoint
/// including every plan-owned capacity. Keep model alive and fixed until endpoint deinit.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_server_control_init_scl(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerControlConfig,
    model: *mut c_void,
    model_length: usize,
    plan: *const OpenIec61850SclControlPlan,
) -> i32 {
    boundary(|| {
        plans::check_source(
            region(plan, 1).ok_or(ARG)?,
            arena,
            length,
            model,
            model_length,
        )?;
        unsafe {
            init(
                arena,
                length,
                config,
                model,
                model_length,
                plans::Plan::Hosted(&*plan),
            )
        }
    })
}
/// Install a fresh CO endpoint from borrowed names and complete declared schemas.
/// Validates the same original target permissions, ctlModel and complete schema as SCL startup.
/// No SCL handle, allocation, callback, I/O or raw-write permission grant is involved.
/// Input declarations are copied/consumed during this call and may be released on success.
/// # Safety
/// Readable declaration arrays/spans and exclusive queried zero-prefix aligned region, all
/// disjoint from the live original model. Keep model and region stable through deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerControlConfig,
    model: *mut c_void,
    model_length: usize,
    plan: OpenIec61850ArenaControlPlan,
) -> i32 {
    boundary(|| unsafe {
        init(
            arena,
            length,
            config,
            model,
            model_length,
            plans::Plan::Borrowed(&plan),
        )
    })
}
unsafe fn init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerControlConfig,
    model: *mut c_void,
    model_length: usize,
    plan: plans::Plan<'_>,
) -> Result<(), i32> {
    let l = layout(config).ok_or(ARG)?;
    let regions = [
        region(arena.cast::<u8>(), length).ok_or(ARG)?,
        region(model.cast::<u8>(), model_length).ok_or(ARG)?,
    ];
    if !separate(&regions) || length < l.bytes || !arena.addr().is_multiple_of(l.alignment) {
        return Err(ARG);
    }
    unsafe { plan.validate(&regions)? };
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return Err(STATE);
    }
    let mut tail = unsafe {
        slice::from_raw_parts_mut(
            arena.cast::<u8>().add(mem::size_of::<Control>()),
            l.bytes - mem::size_of::<Control>(),
        )
    };
    let mut take = |count| {
        let all = mem::take(&mut tail);
        let (part, rest) = all.split_at_mut(count);
        tail = rest;
        part
    };
    let references = take(config.maximum_reference_bytes);
    let names = take(binding_name_bytes(config).ok_or(ARG)?);
    let scheduled_value = take(config.maximum_command_bytes);
    let scheduled_origin = take(config.maximum_origin_bytes);
    let selection = take(config.maximum_command_bytes);
    let accepted = take(config.maximum_command_bytes);
    let information = take(config.maximum_information_bytes);
    let value = take(config.maximum_command_bytes);
    let callback_value = take(config.maximum_command_bytes);
    let (version, service) = unsafe {
        super::model::with_model(model, model_length, |target| {
            let version = target.version().ok_or(STATE)?;
            let mut service = plan.install(
                target,
                references,
                ControlPlanInstallation {
                    policy: ControlPolicy {
                        model: ControlModel::Direct,
                        selection_timeout: config.selection_timeout,
                        max_value_size: config.maximum_command_bytes,
                        max_origin_size: config.maximum_origin_bytes,
                        cancel_scheduled_on_disconnect: config.cancel_scheduled_on_disconnect != 0,
                    },
                    scheduled_value,
                    scheduled_origin,
                    buffers: ControlServiceBuffers {
                        selection,
                        accepted,
                        information,
                    },
                    failure: ControlFailureProfile {
                        error: config.application_error,
                    },
                },
            )?;
            service
                .copy_binding_names_into(names)
                .map_err(|e| failure(&e))?;
            Ok::<_, i32>((version, service))
        })
    }??;
    unsafe {
        arena.cast::<Control>().write(Control {
            magic: MAGIC,
            length,
            model: model.addr(),
            model_length,
            version,
            config,
            service,
            value,
            callback_value,
            last_now: None,
        });
    };
    Ok(())
}
