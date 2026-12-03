//! Fresh RCB installation from the original SCL caller catalog and retained target definition.
use super::{
    ARGUMENT as ARG, OpenIec61850ArenaServerRcbBinding, OpenIec61850ArenaServerRcbConfig as Config,
    OpenIec61850ArenaServerRcbLayout, OpenIec61850ArenaServerRcbMember, STATE, TEXT_BYTES, state,
};
use crate::source_identity::Origin;
use crate::{
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850Bytes, OpenIec61850SclEngineering,
    abi_support::boundary,
    abi_support::{region, separate},
    arena_server::model,
};
#[cfg(feature = "hosted")]
use crate::{OpenIec61850SclCallerPlan, scl_engineering::read_caller_plan};
use core::{ffi::c_void, mem, ptr};
use openiec61850_mms::server::{CallerMmsModelVersion, CallerNamedListIdentity};
const MAGIC: u64 = 0x6185_0a00_2cb5_0001;
mod plan;
pub use plan::*;
#[cfg(feature = "hosted")]
mod reconfiguration;
#[cfg(feature = "hosted")]
pub use reconfiguration::*;
/// Independent caller capacities for one fresh source RCB; source supplies every engineering scalar.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSclReportConfig {
    /// Unique nonzero namespace for this fresh RCB lifetime. Never reuse it on reinitialization.
    pub instance_namespace: u64,
    /// Per-member retained value capacity, 1..=1048576 bytes.
    pub maximum_value_bytes: usize,
    /// Read/Write command scratch, 1..=64 attributes.
    pub maximum_attributes: usize,
    /// Complete PDU bound, 256..=1048576.
    pub maximum_pdu: usize,
    /// Data nesting bound, 1..=32.
    pub maximum_depth: usize,
    /// Data node bound, 1..=65536.
    pub maximum_nodes: usize,
}
/// Required independent fixed regions and temporary descriptor slots for an original report.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaSclReportLayout {
    /// Existing native RCB region; no separate runtime implementation.
    pub rcb: OpenIec61850ArenaServerRcbLayout,
    /// Source checkpoint extent, separately owned until deinit.
    pub source_bytes: usize,
    /// Source checkpoint base alignment.
    pub source_alignment: usize,
    /// Temporary RCB member descriptors, cleared before returning from initialization.
    pub members: usize,
    /// Original static DataSet index in the caller artifact.
    pub data_set: usize,
}
struct Signature {
    bytes: [u8; TEXT_BYTES],
    lengths: [usize; 5],
    config: Config,
}
impl Signature {
    fn new(config: Config, fields: [&[u8]; 5]) -> Result<Self, i32> {
        let mut bytes = [0; TEXT_BYTES];
        let mut lengths = [0; 5];
        let mut offset = 0;
        for (index, (value, capacity)) in fields.into_iter().zip([64, 64, 64, 129, 129]).enumerate()
        {
            if value.len() > capacity {
                return Err(ARG);
            }
            bytes[offset..offset + value.len()].copy_from_slice(value);
            lengths[index] = value.len();
            offset += capacity;
        }
        Ok(Self {
            bytes,
            lengths,
            config,
        })
    }
    fn matches(&self, rcb: &super::RcbState) -> bool {
        let c = rcb.config;
        let original = self.config;
        if c.class_ != original.class_
            || c.members != original.members
            || c.configuration_revision != original.configuration_revision
            || c.buffer_time_ms != original.buffer_time_ms
            || c.integrity_period_ms != original.integrity_period_ms
            || c.trigger_options != original.trigger_options
            || c.options != original.options
        {
            return false;
        }
        let reference = rcb.binding.reference;
        let Ok(domain) = core::str::from_utf8(&self.bytes[..self.lengths[0]]) else {
            return false;
        };
        let Ok(node) = core::str::from_utf8(&self.bytes[64..64 + self.lengths[1]]) else {
            return false;
        };
        let Ok(name) = core::str::from_utf8(&self.bytes[128..128 + self.lengths[2]]) else {
            return false;
        };
        let Some(class) = super::class(original) else {
            return false;
        };
        let Ok(expected) = super::CallerRcbReference::new(domain, node, name, class) else {
            return false;
        };
        if expected != reference {
            return false;
        }
        let fields = [
            domain.as_bytes(),
            node.as_bytes(),
            name.as_bytes(),
            rcb.binding.report_id.as_bytes(),
            rcb.binding.data_set.as_bytes(),
        ];
        let mut offset = 0;
        for (index, (value, capacity)) in fields.into_iter().zip([64, 64, 64, 129, 129]).enumerate()
        {
            if value != &self.bytes[offset..offset + self.lengths[index]] {
                return false;
            }
            offset += capacity;
        }
        true
    }
}
#[repr(C)]
struct Source {
    magic: u64,
    length: usize,
    rcb: usize,
    rcb_length: usize,
    model: usize,
    model_length: usize,
    namespace: u64,
    version: CallerMmsModelVersion,
    identity: CallerNamedListIdentity,
    origin: Option<Origin>,
    signature: Signature,
}
unsafe fn source<'a>(arena: *const c_void, length: usize) -> Result<&'a Source, i32> {
    if length < mem::size_of::<Source>()
        || !arena.addr().is_multiple_of(mem::align_of::<Source>())
        || region(arena.cast::<u8>(), length).is_none()
    {
        return Err(ARG);
    }
    if unsafe { arena.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let s = unsafe { &*arena.cast::<Source>() };
    if s.length != length {
        return Err(STATE);
    }
    Ok(s)
}
#[cfg(feature = "hosted")]
fn config(
    plan: &OpenIec61850SclCallerPlan,
    index: usize,
    c: OpenIec61850ArenaSclReportConfig,
) -> Result<(Config, usize), i32> {
    if c.instance_namespace == 0 {
        return Err(ARG);
    }
    let (r, _) = plan.report(index).ok_or(ARG)?;
    Ok((
        Config {
            class_: r.class,
            members: r.references.len(),
            maximum_value_bytes: c.maximum_value_bytes,
            maximum_attributes: c.maximum_attributes,
            maximum_pdu: c.maximum_pdu,
            maximum_depth: c.maximum_depth,
            maximum_nodes: c.maximum_nodes,
            buffer_time_ms: r.buffer,
            integrity_period_ms: r.period,
            trigger_options: r.triggers,
            options: r.options,
            sequence: 0,
            configuration_revision: r.revision,
        },
        r.set,
    ))
}
/// Query original report runtime/checkpoint storage, preserving source class/counts/scalars.
/// # Safety
/// Original immutable plan and aligned writable out outside every owned plan capacity.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_report_layout(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclReportConfig,
    out: *mut OpenIec61850ArenaSclReportLayout,
) -> i32 {
    unsafe { report_layout(plan, index, resources, None, out) }
}
/// Query a source-qualified RCB with reserved future member capacity, 0..1024.
/// Only the original current members are initialized; source counts/scalars remain exact.
/// # Safety
/// Same immutable plan and disjoint writable output contract as scl_report_layout.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_report_capacity_layout(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclReportConfig,
    maximum_members: usize,
    out: *mut OpenIec61850ArenaSclReportLayout,
) -> i32 {
    unsafe { report_layout(plan, index, resources, Some(maximum_members), out) }
}
#[cfg(feature = "hosted")]
unsafe fn report_layout(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclReportConfig,
    maximum_members: Option<usize>,
    out: *mut OpenIec61850ArenaSclReportLayout,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let output = region(out, 1).ok_or(ARG)?;
        if p.overlaps_storage(output.0, output.1) {
            return Err(ARG);
        }
        let (c, set) = config(p, index, resources)?;
        let rcb = super::layout_capacity(c, maximum_members.unwrap_or(c.members)).ok_or(ARG)?;
        unsafe {
            out.write(OpenIec61850ArenaSclReportLayout {
                rcb,
                source_bytes: mem::size_of::<Source>(),
                source_alignment: mem::align_of::<Source>(),
                members: c.members,
                data_set: set,
            });
        };
        Ok(())
    })
}
struct Clear {
    pointer: *mut OpenIec61850ArenaServerRcbMember,
    count: usize,
}
impl Drop for Clear {
    fn drop(&mut self) {
        for index in 0..self.count {
            unsafe {
                self.pointer
                    .add(index)
                    .write(OpenIec61850ArenaServerRcbMember {
                        present: 0,
                        reference: OpenIec61850Bytes {
                            data: ptr::null(),
                            length: 0,
                        },
                    });
            };
        }
    }
}
fn bytes(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
/// Copy/install a fresh original RCB after validating complete source schemas, exact retained
/// global/non-deletable DataSet order, mapped reference, model projection and local lineage.
/// Uses the existing native constructor/runtime. No owner, enable, buffering/history, timer,
/// sample callback, I/O or authorization is inferred. BRCB history remains an explicit attachment.
/// Both initial prefixes must be zero. Failure leaves both inactive and source model/list owners
/// unchanged; scratch/inactive bytes may change. Used member descriptors are cleared before return.
/// Plan/graph/workspace may be released after success. Model and original RCB outlive checkpoint.
/// # Safety
/// Exclusive queried aligned RCB/checkpoint/model regions, original immutable plan and temporary
/// descriptor array, pairwise disjoint including all source capacities. Keep stable/serialized;
/// application assigns a unique nonzero instance namespace for this RCB lifetime.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_report_init(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclReportConfig,
    model: *mut c_void,
    model_length: usize,
    rcb: *mut c_void,
    rcb_length: usize,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
    members: *mut OpenIec61850ArenaServerRcbMember,
    member_capacity: usize,
) -> i32 {
    unsafe {
        report_init(
            plan,
            index,
            resources,
            None,
            model,
            model_length,
            rcb,
            rcb_length,
            checkpoint,
            checkpoint_length,
            members,
            member_capacity,
        )
    }
}
/// Construct the original source-qualified RCB with explicit future member capacity.
/// # Safety
/// Same exclusive/disjoint owner, plan, source and temporary-member contract as scl_report_init;
/// RCB storage must come from scl_report_capacity_layout with the same maximum_members.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_report_capacity_init(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclReportConfig,
    maximum_members: usize,
    model: *mut c_void,
    model_length: usize,
    rcb: *mut c_void,
    rcb_length: usize,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
    members: *mut OpenIec61850ArenaServerRcbMember,
    member_capacity: usize,
) -> i32 {
    unsafe {
        report_init(
            plan,
            index,
            resources,
            Some(maximum_members),
            model,
            model_length,
            rcb,
            rcb_length,
            checkpoint,
            checkpoint_length,
            members,
            member_capacity,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Shared fresh source construction over explicit original caller regions"
)]
#[cfg(feature = "hosted")]
unsafe fn report_init(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclReportConfig,
    maximum_members: Option<usize>,
    model: *mut c_void,
    model_length: usize,
    rcb: *mut c_void,
    rcb_length: usize,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
    members: *mut OpenIec61850ArenaServerRcbMember,
    member_capacity: usize,
) -> i32 {
    let p = match unsafe { read_caller_plan(plan) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    unsafe {
        initialize_report(
            plan::Plan::Hosted(p, index, resources),
            maximum_members,
            model,
            model_length,
            rcb,
            rcb_length,
            checkpoint,
            checkpoint_length,
            members,
            member_capacity,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One original RCB/model/checkpoint admission and bounded transient workspace"
)]
unsafe fn initialize_report(
    p: plan::Plan<'_>,
    maximum_members: Option<usize>,
    model: *mut c_void,
    model_length: usize,
    rcb: *mut c_void,
    rcb_length: usize,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
    members: *mut OpenIec61850ArenaServerRcbMember,
    member_capacity: usize,
) -> i32 {
    boundary(|| {
        let regions = [
            region(model.cast::<u8>(), model_length).ok_or(ARG)?,
            region(rcb.cast::<u8>(), rcb_length).ok_or(ARG)?,
            region(checkpoint.cast::<u8>(), checkpoint_length).ok_or(ARG)?,
            region(members, member_capacity).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        unsafe { p.validate(&regions)? };
        let (c, _) = p.config()?;
        let maximum_members = maximum_members.unwrap_or(c.members);
        let required = super::layout_capacity(c, maximum_members).ok_or(ARG)?;
        if rcb_length < required.bytes
            || !rcb.addr().is_multiple_of(required.alignment)
            || checkpoint_length < mem::size_of::<Source>()
            || !checkpoint.addr().is_multiple_of(mem::align_of::<Source>())
        {
            return Err(ARG);
        }
        if member_capacity < c.members {
            return Err(LIMIT);
        }
        if unsafe { rcb.cast::<u64>().read() } != 0
            || unsafe { checkpoint.cast::<u64>().read() } != 0
        {
            return Err(STATE);
        }
        let fields = unsafe { p.fields()? };
        let signature = Signature::new(c, fields)?;
        let (version, identity) = unsafe { p.bind(model, model_length)? };
        let _clear = Clear {
            pointer: members,
            count: c.members,
        };
        for i in 0..c.members {
            unsafe { members.add(i).write(p.member(i)?) };
        }
        let binding = OpenIec61850ArenaServerRcbBinding {
            domain: bytes(fields[0]),
            logical_node: bytes(fields[1]),
            name: bytes(fields[2]),
            report_id: bytes(fields[3]),
            data_set: bytes(fields[4]),
        };
        let status = unsafe {
            super::openiec61850_arena_server_rcb_capacity_init(
                rcb,
                rcb_length,
                c,
                maximum_members,
                binding,
                members,
                c.members,
            )
        };
        if status != 0 {
            return Err(status);
        }
        // The successful original constructor has initialized the state at the region base.
        // No fallible step follows admission of this fresh RCB.
        unsafe {
            (*rcb.cast::<super::RcbState>()).source_namespace = p.namespace();
        }
        unsafe {
            checkpoint.cast::<Source>().write(Source {
                magic: MAGIC,
                length: checkpoint_length,
                rcb: rcb.addr(),
                rcb_length,
                model: model.addr(),
                model_length,
                namespace: p.namespace(),
                version,
                identity,
                origin: p.origin(),
                signature,
            });
        };
        Ok(())
    })
}
/// Check original RCB lifetime namespace/address, copied engineering, model structural version and
/// retained static definition generation. Authorized remote runtime configuration/counters/owners
/// do not change historical construction origin. This is not current authorization or full IED readiness.
/// Optional graph requires exact original source instance; NULL checks owners after source release.
/// # Safety
/// Original live checkpoint/RCB/model plus optional graph, disjoint and serialized with every
/// operation/publication/destruction. The checkpoint must retire before either target is reinitialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_report_check(
    checkpoint: *const c_void,
    checkpoint_length: usize,
    rcb: *mut c_void,
    rcb_length: usize,
    model: *mut c_void,
    model_length: usize,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        let regions = [
            region(checkpoint.cast::<u8>(), checkpoint_length).ok_or(ARG)?,
            region(rcb.cast::<u8>(), rcb_length).ok_or(ARG)?,
            region(model.cast::<u8>(), model_length).ok_or(ARG)?,
            region(graph, usize::from(!graph.is_null())).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        let s = unsafe { source(checkpoint, checkpoint_length)? };
        if s.rcb != rcb.addr()
            || s.rcb_length != rcb_length
            || s.model != model.addr()
            || s.model_length != model_length
        {
            return Err(STATE);
        }
        let r = unsafe { state(rcb, rcb_length) }.ok_or(STATE)?;
        if r.source_namespace != s.namespace || !s.signature.matches(r) {
            return Err(STATE);
        }
        if !graph.is_null()
            && !unsafe { crate::source_identity::matches(graph, s.origin.as_ref())? }
        {
            return Err(STATE);
        }
        unsafe {
            model::with_named_model(model, model_length, s.identity, 0, |m, set| {
                if m.version() != Some(s.version)
                    || set.list().owner.is_some()
                    || set.list().deletable
                {
                    return Err(STATE);
                }
                set.validate_mapped_reference(r.binding.data_set, r.config.members)
                    .map_err(|_| STATE)
            })
        }?
    })
}
/// Release the small retained source token/checkpoint; original RCB and model remain live.
/// # Safety
/// Original exclusive live checkpoint exactly once; no concurrent target/source checks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_report_source_deinit(
    checkpoint: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        unsafe { source(checkpoint, length)? };
        unsafe {
            (*checkpoint.cast::<Source>()).magic = 0;
            ptr::drop_in_place(checkpoint.cast::<Source>());
        };
        Ok(())
    })
}
