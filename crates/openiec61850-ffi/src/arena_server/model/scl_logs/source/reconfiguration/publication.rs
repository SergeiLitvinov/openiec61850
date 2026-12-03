//! Fixed-binding SCL log receipts installed by the original atomic model publication.
use super::super::{ARG, MAGIC, STATE, Source, boundary, c_void, mem, read_caller_plan, source};
use super::{Prepared, Region, scratch};
use crate::{
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaModelPublication,
    OpenIec61850ArenaModelVersion, OpenIec61850ArenaSclLogInstance, OpenIec61850SclCallerPlan,
    arena_server::{
        log_control,
        model::{
            lcb,
            lcb_group::Slots,
            model_publication::{PublicationGuard, commit_guarded},
        },
        reports::outbox::snapshots,
    },
};
use core::{mem::MaybeUninit, slice};
use openiec61850_mms::server::{
    CallerMmsModel, CallerMmsModelVersion, CallerMmsReadLimits, CallerNamedListRegistry,
};

/// One current original LCB source refreshed atomically with a staged model publication.
/// Dataset/catalog/member cardinality, journals and control configuration remain fixed here.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSclLogModelRefresh {
    /// Current live checkpoint. An already stale checkpoint cannot authorize this operation.
    pub source: *const c_void,
    /// Exact original checkpoint extent.
    pub source_length: usize,
    /// Exact original owners; control must be an explicit kind-2 publication consumer.
    pub expected: OpenIec61850ArenaSclLogInstance,
    /// Unique nonzero replacement lifetime marker, different from every supplied old marker.
    pub namespace: u64,
    /// Immutable SCL plan proving the retained selected DataSet against candidate schemas.
    pub plan: *const OpenIec61850SclCallerPlan,
    /// Original log index in this plan. Domain/LN/LCB/DatSet/LogRef must remain identical.
    pub index: usize,
    /// Fresh source-layout checkpoint. First eight bytes zero; full extent remains caller-owned.
    pub checkpoint: *mut c_void,
    /// Exact reserved checkpoint extent, at least scl_log_source_layout.bytes.
    pub checkpoint_length: usize,
}
struct Refresh<'a> {
    original: &'a Source,
    plan: &'a OpenIec61850SclCallerPlan,
    index: usize,
    namespace: u64,
    output: Region,
}
const _: () = {
    assert!(mem::size_of::<Refresh<'static>>() <= mem::size_of::<Prepared<'static>>());
    assert!(mem::align_of::<Refresh<'static>>() <= mem::align_of::<Prepared<'static>>());
};
struct Guard<'a, 's> {
    rows: &'a [OpenIec61850ArenaSclLogModelRefresh],
    prepared: Slots<'s, Refresh<'a>>,
}
impl Guard<'_, '_> {
    unsafe fn plans(&self, owners: &[Region]) -> Result<(), i32> {
        // Fence differently typed plan handles before creating any plan/source reference.
        for row in self.rows {
            if !snapshots::array(owners, row.plan, 1) {
                return Err(ARG);
            }
            for other in self.rows {
                if !snapshots::array(&extra(other), row.plan, 1) {
                    return Err(ARG);
                }
            }
            let plan = unsafe { read_caller_plan(row.plan) }?;
            for &(address, length) in owners {
                if plan.overlaps_storage(address.cast(), length) {
                    return Err(ARG);
                }
            }
            for other in self.rows {
                for (address, length) in extra(other) {
                    if plan.overlaps_storage(address.cast(), length) {
                        return Err(ARG);
                    }
                }
            }
        }
        Ok(())
    }
}
fn extra(row: &OpenIec61850ArenaSclLogModelRefresh) -> [Region; 6] {
    let o = row.expected;
    [
        (row.source.cast_mut(), row.source_length),
        (row.checkpoint, row.checkpoint_length),
        (o.journal_source.cast_mut(), o.journal_source_length),
        (o.journal, o.journal_length),
        (o.service, o.service_length),
        (o.catalog, o.catalog_length),
    ]
}
impl PublicationGuard for Guard<'_, '_> {
    unsafe fn prepare(
        &mut self,
        owners: &[Region],
        model: Region,
        request: OpenIec61850ArenaModelPublication,
    ) -> Result<(), i32> {
        // Complete byte-region admission precedes every original Source/owner/plan reference.
        for (i, row) in self.rows.iter().enumerate() {
            if self.rows[..i].iter().any(|other| {
                other.expected.control == row.expected.control || other.namespace == row.namespace
            }) {
                return Err(ARG);
            }
            row.expected.regions()?;
            for (kind, region) in extra(row).into_iter().enumerate() {
                if !snapshots::array(owners, region.0.cast::<u8>(), region.1) {
                    return Err(ARG);
                }
                for (j, other) in self.rows.iter().enumerate() {
                    for (other_kind, other_region) in extra(other).into_iter().enumerate() {
                        if i == j && kind == other_kind {
                            continue;
                        }
                        let shared =
                            kind == other_kind && matches!(kind, 2 | 3) && region == other_region;
                        if !shared
                            && crate::ranges_overlap(
                                region.0.cast(),
                                region.1,
                                other_region.0.cast(),
                                other_region.1,
                            )
                        {
                            return Err(ARG);
                        }
                    }
                }
            }
        }
        unsafe { self.plans(owners) }?;
        let consumers = if request.consumer_count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(request.consumers, request.consumer_count) }
        };
        for row in self.rows {
            if row.checkpoint_length < mem::size_of::<Source>()
                || !row
                    .checkpoint
                    .addr()
                    .is_multiple_of(mem::align_of::<Source>())
            {
                return Err(ARG);
            }
            if unsafe { row.checkpoint.cast::<u64>().read() } != 0 {
                return Err(STATE);
            }
            let original = unsafe { source(row.source, row.source_length) }?;
            if original.owner != row.expected
                || (row.expected.model, row.expected.model_length) != model
                || row.namespace == 0
                || self.rows.iter().any(|other| {
                    unsafe { source(other.source, other.source_length) }
                        .is_ok_and(|source| source.namespace == row.namespace)
                })
                || !consumers.iter().any(|c| {
                    c.kind == 2
                        && (c.arena, c.length)
                            == (row.expected.control, row.expected.control_length)
                })
            {
                return Err(STATE);
            }
            unsafe { original.check() }?;
            let plan = unsafe { read_caller_plan(row.plan) }?;
            let (log, _) = plan.log(row.index).ok_or(ARG)?;
            if log.members != original.members
                || log
                    .text
                    .iter()
                    .enumerate()
                    .any(|(i, text)| text.as_slice() != original.field(i))
            {
                return Err(STATE);
            }
            self.prepared.push(Refresh {
                original,
                plan,
                index: row.index,
                namespace: row.namespace,
                output: (row.checkpoint, row.checkpoint_length),
            });
        }
        Ok(())
    }
    fn candidate(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        lists: &CallerNamedListRegistry<'_, '_>,
        limits: CallerMmsReadLimits,
    ) -> Result<(), i32> {
        for row in self.prepared.as_mut() {
            let (_, set) = row.plan.log(row.index).ok_or(ARG)?;
            let definition = set.definition_for_model(model).map_err(|_| STATE)?;
            let (identity, _) = openiec61850_mms::server::validate_caller_static_data_set(
                definition,
                set.reference(),
                model,
                lists,
                limits,
            )
            .map_err(|_| STATE)?;
            if identity != row.original.identity {
                return Err(STATE);
            }
        }
        Ok(())
    }
    fn committed(&mut self, version: CallerMmsModelVersion) {
        for row in self.prepared.as_mut() {
            let original = row.original;
            let next = Source {
                magic: MAGIC,
                length: row.output.1,
                owner: original.owner,
                namespace: row.namespace,
                journal_namespace: original.journal_namespace,
                version,
                identity: original.identity,
                members: original.members,
                profile: original.profile,
                catalog_count: original.catalog_count,
                selected: original.selected,
                origin: Some(row.plan.source_origin().clone()),
                text: original.text,
                lengths: original.lengths,
            };
            unsafe {
                (*original.owner.control.cast::<log_control::StateData>()).source_namespace =
                    row.namespace;
                (*original.owner.service.cast::<lcb::StateData>()).source_namespace = row.namespace;
                (*original.owner.catalog.cast::<lcb::catalog::StateData>()).source_namespace =
                    row.namespace;
                row.output.0.cast::<Source>().write(next);
            }
        }
    }
}
/// Publish staged model rows and install all supplied LCB source replacements in one commit.
/// Uses original model publication/drain/consumer/list validation, with added current-source
/// and candidate-SCL proof. Reuses initialized scl_log_rebind workspace, up to its queried
/// source capacity (1..64). No allocation, XML, callbacks, I/O, enable, counter/history reset,
/// destination switch or second commit. Failed publication leaves every new prefix inactive;
/// successful publication stales old receipts by generation and rotated owner markers.
/// Caller retires old checkpoints separately; journals and their source origins remain live.
/// This refreshes fixed current bindings only; use original producer reconfiguration for
/// definitions, members or catalog changes. It neither discovers unknown owners nor repairs
/// stale sources. All affected connections/producers and physical drain remain explicit.
/// # Safety
/// Original serialized complete model/two-bank/workspace/connection/consumer/LCB/journal/plan
/// owners, live old checkpoints and fresh queried outputs. All complete regions/descriptors/
/// output disjoint, except exactly shared journals/journal checkpoints. Hold engineering
/// quiescence through return and preserve all original owner allocations until source retirement.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "explicit original model, source staging and copied replacement descriptors"
)]
pub unsafe extern "C" fn openiec61850_arena_model_publication_commit_scl_logs(
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: OpenIec61850ArenaModelPublication,
    workspace: *mut c_void,
    workspace_length: usize,
    sources: *const OpenIec61850ArenaSclLogModelRefresh,
    source_count: usize,
    out: *mut OpenIec61850ArenaModelVersion,
) -> i32 {
    boundary(|| {
        let roots = [
            (model, model_length),
            (workspace, workspace_length),
            (out.cast(), mem::size_of::<OpenIec61850ArenaModelVersion>()),
        ];
        if !snapshots::regions_valid(&roots)
            || source_count == 0
            || source_count > 64
            || !snapshots::array(&roots, sources, source_count)
        {
            return Err(ARG);
        }
        let scratch = unsafe { scratch(workspace, workspace_length) }?;
        if source_count > scratch.slots.len() {
            return Err(RESOURCE);
        }
        // The same queried uninitialized staging bytes can hold the smaller refresh payload.
        let slots = unsafe {
            slice::from_raw_parts_mut(
                scratch
                    .slots
                    .as_mut_ptr()
                    .cast::<MaybeUninit<Refresh<'_>>>(),
                scratch.slots.len(),
            )
        };
        let mut guard = Guard {
            rows: unsafe { slice::from_raw_parts(sources, source_count) },
            prepared: Slots::new(slots),
        };
        let extras = [
            (workspace, workspace_length),
            (sources.cast_mut().cast(), mem::size_of_val(guard.rows)),
        ];
        let status =
            unsafe { commit_guarded(model, model_length, now, request, out, &extras, &mut guard) };
        if status == 0 { Ok(()) } else { Err(status) }
    })
}
