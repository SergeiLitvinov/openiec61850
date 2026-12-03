//! Fixed-region native CO collection using the original shared group dispatcher/scheduler.
use super::control::{failure, valid};
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG,
    OPENIEC61850_STATUS_INVALID_STATE as STATE, OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850ArenaServerControlActivation,
    OpenIec61850ArenaServerControlConfig, OpenIec61850ArenaServerControlOperation,
    OpenIec61850ArenaServerControlState, OpenIec61850ArenaServerRcbAssociation, OpenIec61850Bytes,
    abi_support::boundary,
    abi_support::{region, separate},
};
#[cfg(feature = "hosted")]
use crate::{OpenIec61850SclCallerPlan, scl_engineering::read_caller_plan};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::{
    data::{self, BorrowedDataValues},
    server::{
        CallerMmsModelVersion, CallerMmsReportAssociation, ServerServiceLimits,
        control::{
            CallerControlOperation, CommandTermination, ControlModel, ControlPolicy, ControlState,
        },
        control_service::{
            CallerControlGroupHandler, CallerMmsControlGroup, CallerMmsControlService,
            ControlAccess, ControlAccessRequest, ControlCompletion, ControlDispatch,
            ControlFailureProfile, ControlGroupFailure, ControlGroupLimits, ControlGroupWorkspace,
            ControlPlanInstallation, ControlServiceBuffers, ControlServicePolicy,
        },
        decode_server_request,
    },
    variable_access::{BorrowedAccessResult, BorrowedVariables, ObjectName, WriteResult},
};
mod dispatch;
mod ied;
mod ied_workspace;
pub(in crate::arena_server) use ied::handle as handle_ied_reports;
mod lifecycle;
mod reconfiguration;
pub use dispatch::*;
pub use ied::*;
pub use ied_workspace::*;
pub use lifecycle::*;
pub(in crate::arena_server) use reconfiguration::BindingSource;
pub(in crate::arena_server) use reconfiguration::prepare_bindings;
pub use reconfiguration::{
    OpenIec61850ArenaControlRebindings, OpenIec61850ArenaSclControlRebindings,
};
const MAGIC: u64 = 0x6185_0a00_c070_0003;
type Service = CallerMmsControlService<'static, 'static>;
/// Explicit group capacities. Actual source control count can be zero through maximum_controls.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerControlGroupConfig {
    /// Independent storage/lifecycle profile for every source control.
    pub endpoint: OpenIec61850ArenaServerControlConfig,
    /// Original control capacity, 1..=64. No missing source control is silently omitted.
    pub maximum_controls: usize,
    /// Complete pure-CO Read/Write batch result capacity, 1..=1024.
    pub maximum_batch: usize,
}
/// Binary-specific queried region; initialized group stays fixed until deinit.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerControlGroupLayout {
    /// Required extent.
    pub bytes: usize,
    /// Required base alignment.
    pub alignment: usize,
}
/// Admitted exact target and original operation; every span is a transient read-only view.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerControlGroupOperation {
    /// Original mapped Oper domain.
    pub domain: OpenIec61850Bytes,
    /// Original mapped Oper item, independent of dispatch/table order or ctlNum.
    pub item: OpenIec61850Bytes,
    /// Original command metadata, including retained association generation during polling.
    pub operation: OpenIec61850ArenaServerControlOperation,
}
/// Return zero or the explicit application u16 additional cause for this exact target.
pub type OpenIec61850ArenaServerControlGroupOperate = Option<
    unsafe extern "C" fn(*mut c_void, *const OpenIec61850ArenaServerControlGroupOperation) -> u16,
>;
/// Temporary trusted command policy; callbacks/context are not retained.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerControlGroupPolicy {
    /// Bind to the actual authenticated connection; never inferred from incoming PDU bytes.
    pub association: OpenIec61850ArenaServerRcbAssociation,
    /// 1 Select, 2 SelectWithValue, 4 Operate, 8 Cancel, 16 original CO container schema.
    /// Schema permission separately applies to the parent and every original leaf. Unknown bits reject.
    pub permissions: u32,
    /// Explicit MMS DataAccessError integer for each local member refusal. No mapping is guessed.
    pub member_error: i64,
    /// External temporary callbacks context, disjoint from group/model/request/response.
    pub context: *mut c_void,
    /// Required when Operate is permitted and when polling the group.
    pub operate: OpenIec61850ArenaServerControlGroupOperate,
    /// Optional explicit UTC converter; absence refuses nonzero scheduled activation.
    pub activation_time: OpenIec61850ArenaServerControlActivation,
}
/// Copied result of at most one fair timer attempt; no attempt uses index=SIZE_MAX.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerControlGroupPoll {
    /// Original source control index, or SIZE_MAX.
    pub index: usize,
    /// Original retained owner/generation, including work retained after disconnect.
    pub association: OpenIec61850ArenaServerRcbAssociation,
    /// Local per-attempt status; zero on success/no attempt. Not a normative wire code.
    pub status: i32,
    /// 0 no attempt/expiry, 1 completed, 2 scheduled, 3 awaiting termination.
    pub outcome: u32,
}
#[repr(C)]
struct Group {
    magic: u64,
    length: usize,
    model: usize,
    model_length: usize,
    version: CallerMmsModelVersion,
    config: OpenIec61850ArenaServerControlGroupConfig,
    runtime: CallerMmsControlGroup<'static, 'static, 'static>,
    table: *mut Service,
    count: usize,
    writes: &'static mut [WriteResult],
    reads: &'static mut [BorrowedAccessResult<'static>],
    reply: &'static mut [u8],
    value: &'static mut [u8],
    callback_value: &'static mut [u8],
    last_now: Option<u64>,
    binding_banks: [usize; 2],
    active_bindings: usize,
}
struct Layout {
    public: OpenIec61850ArenaServerControlGroupLayout,
    table: usize,
    writes: usize,
    reads: usize,
    tail: usize,
    binding_banks: [usize; 2],
}
fn reserve<T>(offset: &mut usize, count: usize) -> Option<usize> {
    let alignment = mem::align_of::<T>();
    let start = offset.checked_add(alignment - 1)? / alignment * alignment;
    *offset = start.checked_add(mem::size_of::<T>().checked_mul(count)?)?;
    Some(start)
}
fn layout(config: OpenIec61850ArenaServerControlGroupConfig) -> Option<Layout> {
    if !valid(config.endpoint)
        || !(1..=64).contains(&config.maximum_controls)
        || !(1..=1024).contains(&config.maximum_batch)
    {
        return None;
    }
    let mut offset = mem::size_of::<Group>();
    let table = reserve::<Service>(&mut offset, config.maximum_controls)?;
    let writes = reserve::<WriteResult>(&mut offset, config.maximum_batch)?;
    let reads = reserve::<BorrowedAccessResult<'static>>(&mut offset, config.maximum_batch)?;
    let c = config.endpoint;
    let bank_bytes = c
        .maximum_reference_bytes
        .checked_add(super::control::binding_name_bytes(c)?)?
        .checked_mul(config.maximum_controls)?;
    let binding_banks = [
        reserve::<u8>(&mut offset, bank_bytes)?,
        reserve::<u8>(&mut offset, bank_bytes)?,
    ];
    let tail = offset;
    let per = c
        .maximum_command_bytes
        .checked_mul(3)?
        .checked_add(c.maximum_origin_bytes)?
        .checked_add(c.maximum_information_bytes)?;
    offset = offset
        .checked_add(per.checked_mul(config.maximum_controls)?)?
        .checked_add(c.maximum_command_bytes.checked_mul(2)?)?
        .checked_add(c.maximum_pdu)?;
    isize::try_from(offset).ok()?;
    let alignment = mem::align_of::<Group>()
        .max(mem::align_of::<Service>())
        .max(mem::align_of::<WriteResult>())
        .max(mem::align_of::<BorrowedAccessResult<'static>>());
    Some(Layout {
        public: OpenIec61850ArenaServerControlGroupLayout {
            bytes: offset,
            alignment,
        },
        table,
        writes,
        reads,
        tail,
        binding_banks,
    })
}
unsafe fn read<'a>(arena: *mut c_void, length: usize) -> Result<&'a mut Group, i32> {
    if length < mem::size_of::<Group>()
        || !arena.addr().is_multiple_of(mem::align_of::<Group>())
        || region(arena.cast::<u8>(), length).is_none()
    {
        return Err(ARG);
    }
    if unsafe { arena.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let s = unsafe { &mut *arena.cast::<Group>() };
    if s.length != length {
        return Err(STATE);
    }
    Ok(s)
}
impl Group {
    fn external<T>(&self, pointer: *const T, count: usize) -> Result<(), i32> {
        let r = region(pointer, count).ok_or(ARG)?;
        if crate::ranges_overlap(r.0, r.1, ptr::from_ref(self).cast(), self.length)
            || crate::ranges_overlap(
                r.0,
                r.1,
                ptr::without_provenance(self.model),
                self.model_length,
            )
        {
            return Err(ARG);
        }
        Ok(())
    }
    fn owner(&self, model: *mut c_void, length: usize) -> Result<(), i32> {
        if model.addr() != self.model || length != self.model_length {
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
    fn clock(&mut self, now: u64) -> Result<(), i32> {
        if self.last_now.is_some_and(|last| now < last) {
            return Err(STATE);
        }
        self.last_now = Some(now);
        Ok(())
    }
    /// Same original owner/version check when the model is already exclusively lent.
    fn owner_version(
        &self,
        model: *mut c_void,
        length: usize,
        version: Option<CallerMmsModelVersion>,
    ) -> Result<(), i32> {
        if model.addr() == self.model
            && length == self.model_length
            && version == Some(self.version)
        {
            Ok(())
        } else {
            Err(STATE)
        }
    }
}

/// Called only after complete model/publication/service region admission, before model loans.
pub(in crate::arena_server) unsafe fn validate_publication_owner(
    arena: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
) -> Result<(), i32> {
    unsafe { read(arena, length) }?.owner(model, model_length)
}
/// Lend the actual installed group to the shared core transaction, never a replacement table.
pub(in crate::arena_server) unsafe fn with_publication_owner<'r, 'n, 's, 'm, T>(
    arena: *mut c_void,
    length: usize,
    model: &mut openiec61850_mms::server::CallerMmsModel<'r, 'n, 's, 'm>,
    call: impl FnOnce(
        &mut openiec61850_mms::server::CallerMmsModel<'r, 'n, 's, 'm>,
        &mut CallerMmsControlGroup<'_, '_, '_>,
    ) -> Result<T, i32>,
) -> Result<T, i32> {
    let group = unsafe { read(arena, length) }?;
    if model.version() != Some(group.version) {
        return Err(STATE);
    }
    let result = call(model, &mut group.runtime)?;
    group.version = model.version().expect("published model lineage");
    Ok(result)
}
struct Initialized {
    table: *mut Service,
    count: usize,
}
impl Drop for Initialized {
    fn drop(&mut self) {
        for index in 0..self.count {
            unsafe { ptr::drop_in_place(self.table.add(index)) };
        }
    }
}
#[allow(
    clippy::mut_mut,
    reason = "Move and split disjoint caller bytes while retaining the unconsumed tail"
)]
fn take<'a>(tail: &mut &'a mut [u8], count: usize) -> &'a mut [u8] {
    let all = mem::take(tail);
    let (part, rest) = all.split_at_mut(count);
    *tail = rest;
    part
}
/// Query fixed group storage without source/model mutation or allocation.
/// # Safety
/// Aligned writable out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_layout(
    config: OpenIec61850ArenaServerControlGroupConfig,
    out: *mut OpenIec61850ArenaServerControlGroupLayout,
) -> i32 {
    boundary(|| {
        region(out, 1).ok_or(ARG)?;
        let l = layout(config).ok_or(ARG)?;
        unsafe { out.write(l.public) };
        Ok(())
    })
}
/// Install every source CO on the actual original versioned target without allocation/callback/I/O.
/// Failure leaves the prefix inactive and drops all earlier temporary endpoints; bytes may change.
/// Source can be released on success. Target stays alive/fixed until group deinit; no raw-write
/// grant or implicit whole-IED readiness. Zero the initial prefix before first init.
/// # Safety
/// Original immutable plan, exclusive queried aligned group region and live target model, disjoint
/// including every source allocation capacity. Serialize every service/model/publication operation.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_init_scl(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerControlGroupConfig,
    model: *mut c_void,
    model_length: usize,
    plan: *const OpenIec61850SclCallerPlan,
) -> i32 {
    boundary(|| {
        super::control::plans::check_source(
            region(plan, 1).ok_or(ARG)?,
            arena,
            length,
            model,
            model_length,
        )?;
        let plan = unsafe { read_caller_plan(plan)? };
        unsafe {
            init(
                arena,
                length,
                config,
                model,
                model_length,
                super::control::plans::Plans::Hosted(plan),
            )
        }
    })
}
/// Install a caller-described CO array through the same group/endpoint installer as SCL.
/// Zero plans constructs the existing empty group. Every plan and target is validated;
/// late refusal rolls back all temporary endpoints and leaves the region inactive.
/// Names and binding references are copied; no source pointer is retained.
/// # Safety
/// Readable plan/attribute/span arrays and exclusive queried zero-prefix aligned group region,
/// disjoint from the live model. Keep model and group stable until group deinit.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit caller source array and existing group ownership"
)]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerControlGroupConfig,
    model: *mut c_void,
    model_length: usize,
    plans: *const crate::OpenIec61850ArenaControlPlan,
    count: usize,
) -> i32 {
    boundary(|| {
        if count > config.maximum_controls || count > 64 {
            return Err(LIMIT);
        }
        super::control::plans::check_source(
            region(plans, count).ok_or(ARG)?,
            arena,
            length,
            model,
            model_length,
        )?;
        let plans = if count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(plans, count) }
        };
        unsafe {
            init(
                arena,
                length,
                config,
                model,
                model_length,
                super::control::plans::Plans::Borrowed(plans),
            )
        }
    })
}
#[allow(
    clippy::too_many_lines,
    clippy::cast_ptr_alignment,
    reason = "One original rollback transaction over queried aligned caller memory"
)]
unsafe fn init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerControlGroupConfig,
    model: *mut c_void,
    model_length: usize,
    plan: super::control::plans::Plans<'_>,
) -> Result<(), i32> {
    let l = layout(config).ok_or(ARG)?;
    let regions = [
        region(arena.cast::<u8>(), length).ok_or(ARG)?,
        region(model.cast::<u8>(), model_length).ok_or(ARG)?,
    ];
    if !separate(&regions)
        || length < l.public.bytes
        || !arena.addr().is_multiple_of(l.public.alignment)
    {
        return Err(ARG);
    }
    unsafe { plan.validate(&regions)? };
    if plan.len() > config.maximum_controls {
        return Err(LIMIT);
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return Err(STATE);
    }
    let base = arena.cast::<u8>();
    let table = unsafe { base.add(l.table).cast::<Service>() };
    let mut initialized = Initialized { table, count: 0 };
    let c = config.endpoint;
    let mut tail = unsafe { slice::from_raw_parts_mut(base.add(l.tail), l.public.bytes - l.tail) };
    let bank_bytes = (c.maximum_reference_bytes
        + super::control::binding_name_bytes(c).ok_or(ARG)?)
        * config.maximum_controls;
    let mut names_tail =
        unsafe { slice::from_raw_parts_mut(base.add(l.binding_banks[0]), bank_bytes) };
    let (version, group) = unsafe {
        super::model::with_model(model, model_length, |target| {
            let version = target.version().ok_or(STATE)?;
            for source in plan.iter() {
                let references = take(&mut names_tail, c.maximum_reference_bytes);
                let names = take(
                    &mut names_tail,
                    super::control::binding_name_bytes(c).ok_or(ARG)?,
                );
                let scheduled_value = take(&mut tail, c.maximum_command_bytes);
                let scheduled_origin = take(&mut tail, c.maximum_origin_bytes);
                let selection = take(&mut tail, c.maximum_command_bytes);
                let accepted = take(&mut tail, c.maximum_command_bytes);
                let information = take(&mut tail, c.maximum_information_bytes);
                let mut service = source.install(
                    target,
                    references,
                    ControlPlanInstallation {
                        policy: ControlPolicy {
                            model: ControlModel::Direct,
                            selection_timeout: c.selection_timeout,
                            max_value_size: c.maximum_command_bytes,
                            max_origin_size: c.maximum_origin_bytes,
                            cancel_scheduled_on_disconnect: c.cancel_scheduled_on_disconnect != 0,
                        },
                        scheduled_value,
                        scheduled_origin,
                        buffers: ControlServiceBuffers {
                            selection,
                            accepted,
                            information,
                        },
                        failure: ControlFailureProfile {
                            error: c.application_error,
                        },
                    },
                )?;
                service
                    .copy_binding_names_into(names)
                    .map_err(|e| failure(&e))?;
                table.add(initialized.count).write(service);
                initialized.count += 1;
            }
            let controls = slice::from_raw_parts_mut(table, initialized.count);
            let limits = ControlGroupLimits {
                max_controls: config.maximum_controls,
                variables: openiec61850_mms::variable_access::VariableAccessLimits {
                    max_items: config.maximum_batch,
                    ..Default::default()
                },
            };
            let group =
                CallerMmsControlGroup::new(target, controls, limits).map_err(|e| failure(&e))?;
            Ok::<_, i32>((version, group))
        })
    }??;
    let value = take(&mut tail, c.maximum_command_bytes);
    let callback_value = take(&mut tail, c.maximum_command_bytes);
    let reply = take(&mut tail, c.maximum_pdu);
    let writes_pointer = unsafe { base.add(l.writes).cast::<WriteResult>() };
    // Initialize before forming typed references: caller backing bytes need not contain enum values.
    // The same applies to the borrowed Read result workspace below.
    for index in 0..config.maximum_batch {
        unsafe { writes_pointer.add(index).write(WriteResult::Success) };
    }
    let writes = unsafe { slice::from_raw_parts_mut(writes_pointer, config.maximum_batch) };
    let reads_pointer = unsafe { base.add(l.reads).cast::<BorrowedAccessResult<'static>>() };
    for index in 0..config.maximum_batch {
        unsafe {
            reads_pointer
                .add(index)
                .write(BorrowedAccessResult::Failure(0));
        };
    }
    let reads = unsafe { slice::from_raw_parts_mut(reads_pointer, config.maximum_batch) };
    let count = initialized.count;
    initialized.count = 0;
    unsafe {
        arena.cast::<Group>().write(Group {
            magic: MAGIC,
            length,
            model: model.addr(),
            model_length,
            version,
            config,
            runtime: group,
            table,
            count,
            writes,
            reads,
            reply,
            value,
            callback_value,
            last_now: None,
            binding_banks: l.binding_banks,
            active_bindings: 0,
        });
    };
    Ok(())
}
