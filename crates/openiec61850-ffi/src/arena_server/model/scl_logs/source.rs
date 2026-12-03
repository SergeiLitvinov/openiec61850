//! Original live LG/model/static-definition/journal lineage, independent of runtime access rights.
use super::{
    ARG, OpenIec61850ArenaReportOutboxLayout, OpenIec61850ArenaSclLogConfig, STATE, boundary,
    c_void, journal, lcb, log_control, mem, ptr, region, separate,
};
#[cfg(feature = "hosted")]
use crate::OpenIec61850SclCallerPlan;
#[cfg(feature = "hosted")]
use crate::scl_engineering::read_caller_plan;
use crate::source_identity::Origin;
use crate::{OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OpenIec61850SclEngineering};
use openiec61850_mms::server::{
    CallerMmsLcbMetadata, CallerMmsModelVersion, CallerNamedListIdentity,
};
#[cfg(feature = "hosted")]
mod reconfiguration;
#[cfg(feature = "hosted")]
pub use reconfiguration::*;
mod catalog;
pub use catalog::*;
const MAGIC: u64 = 0x6185_0a00_16c5_0001;
/// Independent original live owners used by one source-derived LCB.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct OpenIec61850ArenaSclLogInstance {
    /// Original versioned model region.
    pub model: *mut c_void,
    /// Exact model extent.
    pub model_length: usize,
    /// Original journal region.
    pub journal: *mut c_void,
    /// Exact journal extent.
    pub journal_length: usize,
    /// Original journal source checkpoint, live for this LCB source lifetime.
    pub journal_source: *const c_void,
    /// Exact journal checkpoint extent.
    pub journal_source_length: usize,
    /// Original change-driven control region.
    pub control: *mut c_void,
    /// Exact control extent.
    pub control_length: usize,
    /// Original LG service workspace.
    pub service: *mut c_void,
    /// Exact service extent.
    pub service_length: usize,
    /// Original catalog; the checkpoint fixes its current count and selected destination.
    pub catalog: *mut c_void,
    /// Exact catalog extent.
    pub catalog_length: usize,
}
impl OpenIec61850ArenaSclLogInstance {
    fn regions(self) -> Result<[(*const u8, usize); 6], i32> {
        Ok([
            region(self.model.cast::<u8>(), self.model_length).ok_or(ARG)?,
            region(self.journal.cast::<u8>(), self.journal_length).ok_or(ARG)?,
            region(self.journal_source.cast::<u8>(), self.journal_source_length).ok_or(ARG)?,
            region(self.control.cast::<u8>(), self.control_length).ok_or(ARG)?,
            region(self.service.cast::<u8>(), self.service_length).ok_or(ARG)?,
            region(self.catalog.cast::<u8>(), self.catalog_length).ok_or(ARG)?,
        ])
    }
}
#[repr(C)]
struct Source {
    magic: u64,
    length: usize,
    owner: OpenIec61850ArenaSclLogInstance,
    namespace: u64,
    journal_namespace: u64,
    version: CallerMmsModelVersion,
    identity: CallerNamedListIdentity,
    members: usize,
    profile: CallerMmsLcbMetadata,
    catalog_count: usize,
    selected: usize,
    origin: Option<Origin>,
    text: [[u8; 256]; 5],
    lengths: [usize; 5],
}
unsafe fn source<'a>(p: *const c_void, n: usize) -> Result<&'a Source, i32> {
    if n < mem::size_of::<Source>()
        || !p.addr().is_multiple_of(mem::align_of::<Source>())
        || region(p.cast::<u8>(), n).is_none()
    {
        return Err(ARG);
    }
    if unsafe { p.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let s = unsafe { &*p.cast::<Source>() };
    if s.length != n {
        return Err(STATE);
    }
    Ok(s)
}
impl Source {
    fn field(&self, index: usize) -> &[u8] {
        &self.text[index][..self.lengths[index]]
    }
    fn string(&self, index: usize) -> Result<&str, i32> {
        core::str::from_utf8(self.field(index)).map_err(|_| STATE)
    }
    unsafe fn check(&self) -> Result<(), i32> {
        let o = self.owner;
        unsafe { log_control::read_control(o.control, o.control_length) }?;
        if unsafe { (*o.control.cast::<log_control::StateData>()).source_namespace }
            != self.namespace
        {
            return Err(STATE);
        }
        let control = unsafe { log_control::read_control(o.control, o.control_length) }?;
        let service = unsafe { lcb::state(o.service, o.service_length) }.ok_or(STATE)?;
        let catalog = unsafe { lcb::catalog::storage::read_state(o.catalog, o.catalog_length) }
            .ok_or(STATE)?;
        if control.members() != self.members
            || service.source_namespace != self.namespace
            || service.metadata != Some(self.profile)
            || catalog.source_namespace != self.namespace
            || catalog.count != self.catalog_count
            || catalog.selected != self.selected
        {
            return Err(STATE);
        }
        let entry = catalog
            .entries
            .get(self.selected)
            .and_then(Option::as_ref)
            .ok_or(STATE)?;
        if entry.config.members() != self.members
            || entry.config.profile() != Some(self.profile)
            || entry.config.references().map_err(|_| STATE)? != (self.string(3)?, self.string(4)?)
        {
            return Err(STATE);
        }
        let status = unsafe {
            journal::openiec61850_arena_scl_journal_check(
                o.journal_source,
                o.journal_source_length,
                o.journal,
                o.journal_length,
                ptr::null(),
            )
        };
        if status != 0 {
            return Err(status);
        }
        if unsafe { journal::read_state(o.journal, o.journal_length) }
            .ok_or(STATE)?
            .source_namespace
            != self.journal_namespace
        {
            return Err(STATE);
        }
        unsafe {
            super::super::with_named_model(
                o.model,
                o.model_length,
                self.identity,
                0,
                |model, set| {
                    if model.version() != Some(self.version)
                        || set.list().owner.is_some()
                        || set.list().deletable
                    {
                        return Err(STATE);
                    }
                    set.validate_mapped_reference(self.string(3)?, self.members)
                        .map_err(|_| STATE)
                },
            )
        }?
    }
}
/// Query additional source-checkpoint storage; original runtime layouts remain unchanged APIs.
/// # Safety
/// Aligned writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_log_source_layout(
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    boundary(|| {
        region(out, 1).ok_or(ARG)?;
        unsafe {
            out.write(OpenIec61850ArenaReportOutboxLayout {
                bytes: mem::size_of::<Source>(),
                alignment: mem::align_of::<Source>(),
            });
        }
        Ok(())
    })
}
/// Install original fresh LG/control/catalog and atomically publish its live source checkpoint.
/// Requires a unique nonzero namespace for all three fresh runtime lifetimes and a versioned
/// model. Uses the existing complete SCL initializer and schema scratch; no allocator or I/O.
/// Failure leaves all four target prefixes inactive. Input model/list/journal owners survive.
/// Source plan/graph may be released after success; every captured owner remains stable/live.
/// # Safety
/// Original immutable plan; all queried owner/checkpoint/scratch regions pairwise disjoint and
/// outside every plan capacity. New target/checkpoint prefixes zero; exclusive serialization.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_log_init_tracked(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclLogConfig,
    owner: OpenIec61850ArenaSclLogInstance,
    namespace: u64,
    checkpoint: *mut c_void,
    length: usize,
    schema: *mut c_void,
    schema_length: usize,
) -> i32 {
    unsafe {
        openiec61850_arena_scl_log_capacity_init_tracked(
            plan,
            index,
            resources,
            1,
            owner,
            namespace,
            checkpoint,
            length,
            schema,
            schema_length,
        )
    }
}
/// Install the original fresh tracked SCL log with explicit catalog capacity (1..64).
/// Query scl_log_capacity_layout first. Only the source-declared first destination is active;
/// the spare catalog positions are inactive until an original producer transaction admits them.
/// # Safety
/// Same stable/disjoint/zero-prefix owner/checkpoint/schema contract as scl_log_init_tracked,
/// using the capacity-qualified queried catalog extent. No allocation, callbacks or I/O.
#[unsafe(no_mangle)]
#[cfg(feature = "hosted")]
pub unsafe extern "C" fn openiec61850_arena_scl_log_capacity_init_tracked(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    resources: OpenIec61850ArenaSclLogConfig,
    catalog_capacity: usize,
    owner: OpenIec61850ArenaSclLogInstance,
    namespace: u64,
    checkpoint: *mut c_void,
    length: usize,
    schema: *mut c_void,
    schema_length: usize,
) -> i32 {
    let p = match unsafe { read_caller_plan(plan) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    unsafe {
        initialize_tracked(
            super::plan::Plan::Hosted(p, index),
            resources,
            catalog_capacity,
            owner,
            namespace,
            checkpoint,
            length,
            schema,
            schema_length,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One original source-qualified log installation over explicit caller owners"
)]
pub(super) unsafe fn initialize_tracked(
    p: super::plan::Plan<'_>,
    resources: OpenIec61850ArenaSclLogConfig,
    catalog_capacity: usize,
    owner: OpenIec61850ArenaSclLogInstance,
    namespace: u64,
    checkpoint: *mut c_void,
    length: usize,
    schema: *mut c_void,
    schema_length: usize,
) -> i32 {
    boundary(|| {
        if namespace == 0
            || length < mem::size_of::<Source>()
            || !checkpoint.addr().is_multiple_of(mem::align_of::<Source>())
        {
            return Err(ARG);
        }
        let owners = owner.regions()?;
        let regions = [
            owners[0],
            owners[1],
            owners[2],
            owners[3],
            owners[4],
            owners[5],
            region(checkpoint.cast::<u8>(), length).ok_or(ARG)?,
            region(schema.cast::<u8>(), schema_length).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        if unsafe { checkpoint.cast::<u64>().read() } != 0 {
            return Err(STATE);
        }
        unsafe { p.validate(&regions)? };
        let fields = unsafe { p.fields()? };
        let mut text = [[0; 256]; 5];
        let lengths = fields.map(<[u8]>::len);
        for (field, out) in fields.iter().zip(&mut text) {
            if field.len() > out.len() {
                return Err(ARG);
            }
            out[..field.len()].copy_from_slice(field);
        }
        let (version, identity) = unsafe { p.bind(owner.model, owner.model_length)? };
        let journal_namespace = unsafe { journal::read_state(owner.journal, owner.journal_length) }
            .ok_or(STATE)?
            .source_namespace;
        let status = unsafe {
            super::initialize_view(
                p,
                resources,
                owner.model,
                owner.model_length,
                owner.journal,
                owner.journal_length,
                owner.journal_source,
                owner.journal_source_length,
                owner.control,
                owner.control_length,
                owner.service,
                owner.service_length,
                owner.catalog,
                owner.catalog_length,
                schema,
                schema_length,
                catalog_capacity,
            )
        };
        if status != 0 {
            return Err(status);
        }
        // Successful original initialization proved all three base states. Publish without fallible steps.
        unsafe {
            (*owner.control.cast::<log_control::StateData>()).source_namespace = namespace;
            (*owner.service.cast::<lcb::StateData>()).source_namespace = namespace;
            (*owner.catalog.cast::<lcb::catalog::StateData>()).source_namespace = namespace;
            checkpoint.cast::<Source>().write(Source {
                magic: MAGIC,
                length,
                owner,
                namespace,
                journal_namespace,
                version,
                identity,
                members: p.members()?,
                profile: CallerMmsLcbMetadata {
                    maximum_entry_id: resources.metadata.maximum_entry_id,
                    includes_date: resources.metadata.includes_date != 0,
                },
                catalog_count: 1,
                selected: 0,
                origin: p.origin(),
                text,
                lengths,
            });
        }
        Ok(())
    })
}
/// Check original owner addresses/lifetimes, fixed binding/schema, model version and static
/// definition generation, plus optional exact graph origin. Runtime flags/timers/history may
/// change. This validates current binding lineage, not authentication or journal record contents.
/// # Safety
/// Original live checkpoint and original allocated owner extents, pairwise disjoint/serialized,
/// plus optional live graph. An owner deinit/reinit stales this checkpoint; keep allocations
/// valid until it is retired. NULL graph permits source release.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_log_check(
    checkpoint: *const c_void,
    length: usize,
    expected: OpenIec61850ArenaSclLogInstance,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        let s = unsafe { source(checkpoint, length)? };
        if s.owner != expected {
            return Err(STATE);
        }
        let owners = expected.regions()?;
        let regions = [
            owners[0],
            owners[1],
            owners[2],
            owners[3],
            owners[4],
            owners[5],
            region(checkpoint.cast::<u8>(), length).ok_or(ARG)?,
            region(graph, usize::from(!graph.is_null())).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        if !graph.is_null()
            && !unsafe { crate::source_identity::matches(graph, s.origin.as_ref())? }
        {
            return Err(STATE);
        }
        unsafe { s.check() }
    })
}
/// Copy retained domain/LN/LG name/DatSet/LogRef (fields 0..4) after plan release.
/// No terminator/borrowed pointer. SMALL changes required only; not a live authorization grant.
/// # Safety
/// Original live checkpoint/owners, writable output/required disjoint from every owner and each other.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_log_source_text(
    checkpoint: *const c_void,
    length: usize,
    field: usize,
    out: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let s = unsafe { source(checkpoint, length)? };
        let owners = s.owner.regions()?;
        let regions = [
            owners[0],
            owners[1],
            owners[2],
            owners[3],
            owners[4],
            owners[5],
            region(checkpoint.cast::<u8>(), length).ok_or(ARG)?,
            region(out, capacity).ok_or(ARG)?,
            region(required, 1).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        let n = *s.lengths.get(field).ok_or(ARG)?;
        if capacity < n {
            unsafe {
                required.write(n);
            }
            return Err(SMALL);
        }
        if n != 0 {
            unsafe {
                ptr::copy_nonoverlapping(s.text[field].as_ptr(), out, n);
            }
        }
        unsafe {
            required.write(n);
        }
        Ok(())
    })
}
/// Retire the source checkpoint only; original model/LG/catalog/journal owners remain live.
/// # Safety
/// Original exclusive live checkpoint exactly once; no check/dispatch/copy in progress.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_log_source_deinit(
    checkpoint: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        unsafe {
            source(checkpoint, length)?;
            (*checkpoint.cast::<Source>()).magic = 0;
            ptr::drop_in_place(checkpoint.cast::<Source>());
        }
        Ok(())
    })
}
/// Dispatch retained native DATA through the original LCB/catalog/model/journal handler after
/// checking captured live lineage. Exact endpoint names and destinations come from the checkpoint,
/// not replacement caller text. Existing access/lease/history/event/response guards still apply.
/// No heap, automatic sampling, time conversion or I/O. Drain saved replies; never redispatch a
/// committed mutation for transport retry. A current binding receipt grants no runtime access.
/// # Safety
/// Original exclusive stable checkpoint/all owners and server/event region, pairwise disjoint.
/// Readable record/tag/event descriptors and callback contexts outside every complete region;
/// same explicit producer/clock/quiescence contract as dispatch_lcb_catalog_model, no reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_scl_log(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    checkpoint: *const c_void,
    length: usize,
    policy: crate::OpenIec61850ArenaModelPolicy,
    lcb_policy: crate::OpenIec61850ArenaServerRcbPolicy,
    events: crate::OpenIec61850ArenaEventStaging,
    record: crate::OpenIec61850ArenaJournalRecordInput,
    read: crate::OpenIec61850ArenaJournalReadPolicy,
) -> i32 {
    boundary(|| {
        let s = unsafe { source(checkpoint, length)? };
        if s.catalog_count != 1 {
            return Err(STATE);
        }
        let owners = s.owner.regions()?;
        let regions = [
            owners[0],
            owners[1],
            owners[2],
            owners[3],
            owners[4],
            owners[5],
            region(checkpoint.cast::<u8>(), length).ok_or(ARG)?,
            region(server.cast::<u8>(), server_length).ok_or(ARG)?,
            region(events.arena.cast::<u8>(), events.length).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        unsafe { s.check() }?;
        let raw = regions.map(|(p, n)| (p.cast_mut().cast::<c_void>(), n));
        let store =
            unsafe { journal::read_state(s.owner.journal, s.owner.journal_length) }.ok_or(STATE)?;
        if !unsafe { crate::arena_server::rcb::events::validate(&raw, events) }
            || !journal::valid_record(&raw, store.config, record)
            || !journal::valid_dispatch_regions(&raw, policy, read)
        {
            return Err(ARG);
        }
        let owner = s.owner;
        let bytes = |index| crate::OpenIec61850Bytes {
            data: s.field(index).as_ptr(),
            length: s.field(index).len(),
        };
        let endpoint = crate::OpenIec61850ArenaLcbEndpoint {
            arena: owner.service,
            length: owner.service_length,
            log: crate::OpenIec61850ArenaLogBinding {
                arena: owner.control,
                length: owner.control_length,
                events,
            },
            domain: bytes(0),
            logical_node: bytes(1),
            name: bytes(2),
            data_set: bytes(3),
            log_reference: bytes(4),
            policy: lcb_policy,
        };
        let input = crate::OpenIec61850ArenaLcbDestinationInput {
            journal: crate::OpenIec61850ArenaJournalBinding {
                arena: owner.journal,
                length: owner.journal_length,
                record,
                read,
            },
            events,
        };
        let catalog = crate::OpenIec61850ArenaLcbCatalog {
            arena: owner.catalog,
            length: owner.catalog_length,
            inputs: &raw const input,
            count: 1,
        };
        let status = unsafe {
            lcb::openiec61850_arena_server_dispatch_lcb_catalog_model(
                server,
                server_length,
                now,
                owner.model,
                owner.model_length,
                policy,
                endpoint,
                catalog,
            )
        };
        if status != 0 {
            return Err(status);
        }
        Ok(())
    })
}
