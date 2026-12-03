//! Original producer transaction plus prepared replacement LCB source checkpoints.
use super::{
    ARG, MAGIC as SOURCE_MAGIC, OpenIec61850ArenaReportOutboxLayout,
    OpenIec61850ArenaSclLogInstance, Origin, STATE, Source, boundary, c_void, journal, lcb,
    log_control, mem, ptr, read_caller_plan, region, source,
};
use crate::arena_server::reports::outbox::{Regions, snapshots};
use crate::{
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaProducerReconfiguration,
    OpenIec61850SclCallerPlan, arena_server::model as native,
};
use core::{mem::MaybeUninit, slice};
use native::reconfiguration::CommitGuard;
use openiec61850_mms::{
    server::{CallerMmsLcbMetadata, CallerNamedListIdentity},
    variable_access::decode_define_named_variable_list_request_borrowed,
};
mod publication;
pub use publication::*;
type Region = (*mut c_void, usize);
const MAGIC: u64 = 0x6185_0a00_16c5_0002;
/// A new live receipt published atomically with one original disabled LCB's reconfiguration.
/// Old receipt/source owners stay live until return; old receipt retirement remains explicit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSclLogRebind {
    /// Position in transaction.definitions.controls. At most one receipt per control.
    pub control_index: usize,
    /// Original live construction/binding checkpoint; stale checkpoints cannot authorize refresh.
    pub source: *const c_void,
    /// Exact original checkpoint extent.
    pub source_length: usize,
    /// Exact original model/journal/source/control/service/catalog owners.
    pub expected: OpenIec61850ArenaSclLogInstance,
    /// Final owners: model/control/service/catalog stay fixed; journal/source may change only
    /// under the original retained-history reachability and exact journal-checkpoint rules.
    pub replacement: OpenIec61850ArenaSclLogInstance,
    /// New unique nonzero lineage namespace, distinct from the old runtime lifetime marker.
    /// This is neither wire ConfRev nor authority. All three actual owner markers change together.
    pub namespace: u64,
    /// Immutable caller plan proving the new LCB/DataSet declaration against actual model schemas.
    /// Domain/LN/LCB name stay fixed. Exact final definition, member order and catalog must match.
    pub plan: *const OpenIec61850SclCallerPlan,
    /// Original LCB position in that plan.
    pub index: usize,
    /// Fresh queried source-checkpoint region, distinct from every old checkpoint and owner.
    /// Only its initial eight bytes must be zero. Failure leaves it inactive and outputs unchanged.
    pub checkpoint: *mut c_void,
    /// Exact reserved replacement checkpoint extent, at least scl_log_source_layout.bytes.
    pub checkpoint_length: usize,
}
struct Prepared<'a> {
    original: &'a Source,
    owner: OpenIec61850ArenaSclLogInstance,
    namespace: u64,
    journal_namespace: u64,
    origin: &'a Origin,
    text: [&'a [u8]; 5],
    members: usize,
    profile: CallerMmsLcbMetadata,
    catalog_count: usize,
    selected: usize,
    output: Region,
    control: usize,
    plan: &'a OpenIec61850SclCallerPlan,
    index: usize,
}
#[repr(C)]
struct Scratch {
    magic: u64,
    length: usize,
    slots: &'static mut [MaybeUninit<Prepared<'static>>],
}
fn layout(maximum: usize) -> Option<(OpenIec61850ArenaReportOutboxLayout, usize)> {
    if !(1..=64).contains(&maximum) {
        return None;
    }
    let mut r = Regions::new::<Scratch>();
    let offset = r.reserve::<MaybeUninit<Prepared<'static>>>(maximum)?;
    Some((r.layout(), offset))
}
unsafe fn scratch<'a>(p: *mut c_void, n: usize) -> Result<&'a mut Scratch, i32> {
    if n < mem::size_of::<Scratch>()
        || !p.addr().is_multiple_of(mem::align_of::<Scratch>())
        || region(p.cast::<u8>(), n).is_none()
    {
        return Err(ARG);
    }
    if unsafe { p.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let s = unsafe { &mut *p.cast::<Scratch>() };
    if s.length != n {
        return Err(STATE);
    }
    Ok(s)
}
/// Query separate bounded receipt staging; query ordinary producer storage independently.
/// # Safety
/// Writable aligned output, preserved on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_log_rebind_layout(
    maximum_sources: usize,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    boundary(|| {
        region(out, 1).ok_or(ARG)?;
        let (l, _) = layout(maximum_sources).ok_or(ARG)?;
        unsafe {
            out.write(l);
        }
        Ok(())
    })
}
/// Initialize receipt staging; only the first eight bytes must be zero. No original owners change.
/// # Safety
/// Original exclusive stable queried/aligned caller region, serialized until deinit.
#[unsafe(no_mangle)]
#[allow(
    clippy::cast_ptr_alignment,
    reason = "Queried reserve offset establishes typed alignment"
)]
pub unsafe extern "C" fn openiec61850_arena_scl_log_rebind_init(
    arena: *mut c_void,
    length: usize,
    maximum_sources: usize,
) -> i32 {
    boundary(|| {
        let (l, o) = layout(maximum_sources).ok_or(ARG)?;
        if length < l.bytes
            || !arena.addr().is_multiple_of(l.alignment)
            || region(arena.cast::<u8>(), length).is_none()
        {
            return Err(ARG);
        }
        if unsafe { arena.cast::<u64>().read() } != 0 {
            return Err(STATE);
        }
        let p = unsafe { arena.byte_add(o).cast::<MaybeUninit<Prepared<'static>>>() };
        for i in 0..maximum_sources {
            unsafe {
                p.add(i).write(MaybeUninit::uninit());
            }
        }
        unsafe {
            arena.cast::<Scratch>().write(Scratch {
                magic: MAGIC,
                length,
                slots: slice::from_raw_parts_mut(p, maximum_sources),
            });
        }
        Ok(())
    })
}
/// Retire idle staging only. Live old/new source checkpoints use scl_log_source_deinit separately.
/// # Safety
/// Original exclusive initialized queried region; no commit in progress.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_log_rebind_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        let s = unsafe { scratch(arena, length) }?;
        s.magic = 0;
        unsafe {
            ptr::drop_in_place(s);
        }
        Ok(())
    })
}
struct Guard<'a, 's> {
    rows: &'a [OpenIec61850ArenaSclLogRebind],
    prepared: native::lcb_group::Slots<'s, Prepared<'a>>,
    request: Option<OpenIec61850ArenaProducerReconfiguration>,
}
impl Guard<'_, '_> {
    unsafe fn plans(
        &self,
        owners: &[Region],
        additional: &[Region],
        request: OpenIec61850ArenaProducerReconfiguration,
    ) -> Result<(), i32> {
        let r = request.definitions;
        for row in self.rows {
            if !snapshots::array(owners, row.plan, 1) || !snapshots::array(additional, row.plan, 1)
            {
                return Err(ARG);
            }
            for other in self.rows {
                if !snapshots::array(&extra(other), row.plan, 1) {
                    return Err(ARG);
                }
            }
            let p = unsafe { read_caller_plan(row.plan) }?;
            for &(address, length) in owners.iter().chain(additional) {
                if p.overlaps_storage(address.cast(), length) {
                    return Err(ARG);
                }
            }
            for other in self.rows {
                for (address, length) in extra(other) {
                    if p.overlaps_storage(address.cast(), length) {
                        return Err(ARG);
                    }
                }
            }
            for (address, length) in [
                (
                    r.definition_identities.cast::<u8>(),
                    r.update_count * mem::size_of::<crate::OpenIec61850ArenaNamedListIdentity>(),
                ),
                (
                    r.control_identities.cast(),
                    r.control_count * mem::size_of::<crate::OpenIec61850ArenaNamedListIdentity>(),
                ),
                (
                    request.report_identities.cast(),
                    request.report_count
                        * mem::size_of::<crate::OpenIec61850ArenaNamedListIdentity>(),
                ),
            ] {
                if p.overlaps_storage(address, length) {
                    return Err(ARG);
                }
            }
        }
        Ok(())
    }
}
fn extra(row: &OpenIec61850ArenaSclLogRebind) -> [Region; 4] {
    [
        (row.source.cast_mut(), row.source_length),
        (row.checkpoint, row.checkpoint_length),
        (
            row.expected.journal_source.cast_mut(),
            row.expected.journal_source_length,
        ),
        (
            row.replacement.journal_source.cast_mut(),
            row.replacement.journal_source_length,
        ),
    ]
}
fn bytes(value: crate::OpenIec61850Bytes) -> &'static [u8] {
    if value.length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(value.data, value.length) }
    }
}
impl CommitGuard for Guard<'_, '_> {
    unsafe fn publication_region(
        &self,
        owners: &[Region],
        publication: Region,
        request: OpenIec61850ArenaProducerReconfiguration,
    ) -> Result<(), i32> {
        let region = [publication];
        for row in self.rows {
            for (address, length) in extra(row) {
                if !snapshots::array(&region, address.cast::<u8>(), length) {
                    return Err(ARG);
                }
            }
        }
        unsafe { self.plans(owners, &region, request) }
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Admit every original/candidate source and output before one original producer commit"
    )]
    unsafe fn prepare(
        &mut self,
        owners: &[Region],
        additional: &[Region],
        model: Region,
        request: OpenIec61850ArenaProducerReconfiguration,
        counts: &[usize],
        mut validate: impl FnMut(Region) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let descriptor = (self.rows.as_ptr().cast::<u8>(), mem::size_of_val(self.rows));
        if owners.iter().any(|&(p, n)| {
            (p.cast::<u8>().cast_const(), n) != descriptor
                && crate::ranges_overlap(p.cast(), n, descriptor.0, descriptor.1)
        }) || !snapshots::array(additional, self.rows.as_ptr(), self.rows.len())
        {
            return Err(ARG);
        }
        if crate::ranges_overlap(
            descriptor.0,
            descriptor.1,
            request.report_identities.cast(),
            request.report_count * mem::size_of::<crate::OpenIec61850ArenaNamedListIdentity>(),
        ) {
            return Err(ARG);
        }
        let r = request.definitions;
        for (output, n) in [
            (r.definition_identities, r.update_count),
            (r.control_identities, r.control_count),
        ] {
            if crate::ranges_overlap(
                descriptor.0,
                descriptor.1,
                output.cast(),
                n * mem::size_of::<crate::OpenIec61850ArenaNamedListIdentity>(),
            ) {
                return Err(ARG);
            }
        }
        for (i, row) in self.rows.iter().enumerate() {
            if row.control_index >= r.control_count
                || self.rows[..i].iter().any(|other| {
                    other.control_index == row.control_index || other.namespace == row.namespace
                })
            {
                return Err(ARG);
            }
            for (kind, region) in extra(row).into_iter().enumerate() {
                validate(region)?;
                if crate::ranges_overlap(descriptor.0, descriptor.1, region.0.cast(), region.1) {
                    return Err(ARG);
                }
                for (j, other) in self.rows.iter().enumerate() {
                    for (other_kind, other_region) in extra(other).into_iter().enumerate() {
                        if i == j && kind == other_kind {
                            continue;
                        }
                        let shared_journal = kind >= 2 && other_kind >= 2 && region == other_region;
                        if !shared_journal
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
        unsafe { self.plans(owners, additional, request) }?;
        let controls = unsafe { slice::from_raw_parts(r.controls, r.control_count) };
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
                || row.namespace == 0
                || row.namespace == original.namespace
            {
                return Err(STATE);
            }
            unsafe { original.check() }?;
            let old = row.expected;
            let next = row.replacement;
            let target = controls[row.control_index];
            let catalog_count = counts
                .get(row.control_index)
                .copied()
                .unwrap_or(target.catalog.count);
            if (old.model, old.model_length) != model
                || (next.model, next.model_length) != model
                || next.control != old.control
                || next.control_length != old.control_length
                || next.service != old.service
                || next.service_length != old.service_length
                || next.catalog != old.catalog
                || next.catalog_length != old.catalog_length
                || target.endpoint.log.arena != old.control
                || target.endpoint.log.length != old.control_length
                || target.endpoint.arena != old.service
                || target.endpoint.length != old.service_length
                || target.catalog.arena != old.catalog
                || target.catalog.length != old.catalog_length
                || target.catalog.count != original.catalog_count
                || !(1..=64).contains(&catalog_count)
                || target.selected >= catalog_count
                || CallerNamedListIdentity::from(target.expected) != original.identity
            {
                return Err(STATE);
            }
            for (i, value) in [
                target.endpoint.domain,
                target.endpoint.logical_node,
                target.endpoint.name,
            ]
            .into_iter()
            .enumerate()
            {
                if bytes(value) != original.field(i) {
                    return Err(STATE);
                }
            }
            let previous = unsafe { &*target.catalog.inputs.add(original.selected) };
            let proposed = unsafe { &*target.inputs.add(target.selected) };
            let entry = unsafe { &*target.entries.add(target.selected) };
            if (previous.journal.arena, previous.journal.length)
                != (old.journal, old.journal_length)
                || (proposed.journal.arena, proposed.journal.length)
                    != (next.journal, next.journal_length)
            {
                return Err(STATE);
            }
            let status = unsafe {
                journal::openiec61850_arena_scl_journal_check(
                    next.journal_source,
                    next.journal_source_length,
                    next.journal,
                    next.journal_length,
                    ptr::null(),
                )
            };
            if status != 0 {
                return Err(status);
            }
            let journal_namespace =
                unsafe { journal::read_state(next.journal, next.journal_length) }
                    .ok_or(STATE)?
                    .source_namespace;
            let p = unsafe { read_caller_plan(row.plan) }?;
            let (log, _) = p.log(row.index).ok_or(ARG)?;
            let text = log.text.each_ref().map(Vec::as_slice);
            if text.iter().any(|t| t.len() > 256)
                || (0..3).any(|i| text[i] != original.field(i))
                || bytes(entry.data_set) != text[3]
                || bytes(entry.log_reference) != text[4]
                || entry.members != log.members
                || entry.metadata.maximum_entry_id == 0
            {
                return Err(STATE);
            }
            self.prepared.push(Prepared {
                original,
                owner: next,
                namespace: row.namespace,
                journal_namespace,
                origin: p.source_origin(),
                text,
                members: log.members,
                profile: CallerMmsLcbMetadata {
                    maximum_entry_id: entry.metadata.maximum_entry_id,
                    includes_date: entry.metadata.includes_date != 0,
                },
                catalog_count,
                selected: target.selected,
                output: (row.checkpoint, row.checkpoint_length),
                control: row.control_index,
                plan: p,
                index: row.index,
            });
        }
        self.request = Some(request);
        Ok(())
    }
    fn validate_model(
        &mut self,
        model: &openiec61850_mms::server::CallerMmsModel<'_, '_, '_, '_>,
        registry: &openiec61850_mms::server::CallerNamedListRegistry<'_, '_>,
        limits: openiec61850_mms::server::CallerMmsReadLimits,
        variables: openiec61850_mms::variable_access::VariableAccessLimits,
    ) -> Result<(), i32> {
        let request = self.request.expect("source owner preflight").definitions;
        for candidate in self.prepared.as_mut() {
            let (_, set) = candidate.plan.log(candidate.index).ok_or(ARG)?;
            let proven = set.definition_for_model(model).map_err(|_| STATE)?;
            let target = unsafe { &*request.controls.add(candidate.control) };
            if target.definition_update == usize::MAX {
                let (id, _) = openiec61850_mms::server::validate_caller_static_data_set(
                    proven,
                    set.reference(),
                    model,
                    registry,
                    limits,
                )
                .map_err(|_| STATE)?;
                if id != candidate.original.identity {
                    return Err(STATE);
                }
            } else {
                if target.definition_update >= request.update_count {
                    return Err(ARG);
                }
                let update = unsafe { &*request.updates.add(target.definition_update) };
                if update.kind == 3 || update.has_owner != 0 || update.deletable != 0 {
                    return Err(STATE);
                }
                let proposed = if update.plan.is_null() {
                    decode_define_named_variable_list_request_borrowed(
                        bytes(update.definition),
                        variables,
                    )
                    .map_err(|_| ARG)?
                    .1
                } else {
                    unsafe { crate::scl_data_set::read(update.plan) }?
                        .plan
                        .definition_for_model(model)
                        .map_err(|_| STATE)?
                };
                if proposed.name != proven.name
                    || !proposed.variables.iter().eq(proven.variables.iter())
                {
                    return Err(STATE);
                }
            }
        }
        Ok(())
    }
    fn committed(
        &mut self,
        identities: &[CallerNamedListIdentity],
        _reports: &[CallerNamedListIdentity],
        version: Option<openiec61850_mms::server::CallerMmsModelVersion>,
    ) {
        for candidate in self.prepared.as_mut() {
            // Everything here was admitted before the only fallible producer commit. All
            // original producer/model loans have ended; no new lookup or callback occurs.
            let mut text = [[0; 256]; 5];
            let lengths = candidate.text.map(<[u8]>::len);
            for (out, input) in text.iter_mut().zip(candidate.text) {
                out[..input.len()].copy_from_slice(input);
            }
            let next = Source {
                magic: SOURCE_MAGIC,
                length: candidate.output.1,
                owner: candidate.owner,
                namespace: candidate.namespace,
                journal_namespace: candidate.journal_namespace,
                version: version.unwrap_or(candidate.original.version),
                identity: identities[candidate.control],
                members: candidate.members,
                profile: candidate.profile,
                catalog_count: candidate.catalog_count,
                selected: candidate.selected,
                origin: Some(candidate.origin.clone()),
                text,
                lengths,
            };
            unsafe {
                (*candidate.owner.control.cast::<log_control::StateData>()).source_namespace =
                    candidate.namespace;
                (*candidate.owner.service.cast::<lcb::StateData>()).source_namespace =
                    candidate.namespace;
                (*candidate.owner.catalog.cast::<lcb::catalog::StateData>()).source_namespace =
                    candidate.namespace;
                candidate.output.0.cast::<Source>().write(next);
            }
        }
    }
}
/// Reconfigure original definitions/LCBs/optional RCBs and publish new live LCB source receipts.
/// Requires current old receipts, disabled/quiescent original producers and complete new SCL
/// declarations. Fresh outputs use scl_log_source_layout; old receipts become stale via rotated
/// markers and must be retired separately. Histories/counters and journal origins are preserved;
/// nonempty old histories must remain reachable under the original producer transaction.
/// Nothing repairs stale receipts, migrates model storage, authenticates sources or performs I/O.
/// No allocation, implicit enable, callback, history rewrite or second producer commit occurs.
/// # Safety
/// Original live serialized caller workspaces/model/producers/journal checkpoints/plans; all
/// complete owner, source and replacement-output regions disjoint, except exact shared journals
/// and journal receipts. Immutable input/definition/record spans and writable identity outputs
/// are external to all owners/checkpoints/plans. Hold complete external engineering quiescence.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_commit_scl_logs(
    workspace: *mut c_void,
    workspace_length: usize,
    source_workspace: *mut c_void,
    source_workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    transaction: OpenIec61850ArenaProducerReconfiguration,
    catalog_counts: *const usize,
    sources: *const OpenIec61850ArenaSclLogRebind,
    source_count: usize,
) -> i32 {
    unsafe {
        commit_sources(
            workspace,
            workspace_length,
            source_workspace,
            source_workspace_length,
            model,
            model_length,
            now,
            transaction,
            catalog_counts,
            sources,
            source_count,
            None,
            None,
        )
    }
}
/// Atomically publish staged model rows, final DataSets/catalogs/RCBs/LCBs and replacement
/// SCL log checkpoints through the existing Rust coordinator. Candidate schemas, complete
/// retained-history reachability and current source proofs precede the single row swap.
/// publication.consumers contains OTHER owners only; mutable transaction targets/outboxes
/// are already represented and must not be repeated. CO/SGCB and RCB source receipts remain
/// external; stale bindings never gain authority. Original two-bank model, reconfiguration
/// workspace and scl_log_rebind source staging are required. No allocation, XML, callbacks,
/// I/O, implicit enable/ConfRev/history purge or second commit. Explicit commands apply last.
/// On refusal live/staged models, original producers/history, identity/version outputs and
/// fresh checkpoint prefixes remain unchanged; caller scratch may change.
/// # Safety
/// Same complete original/exclusive/disjoint owner/plan/checkpoint contract as commit_scl_logs,
/// plus every original healthy drained source, other consumer and external version output.
/// Preserve complete application/device/kernel/peer quiescence and all lifetimes through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_publish_scl_logs(
    workspace: *mut c_void,
    workspace_length: usize,
    source_workspace: *mut c_void,
    source_workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: crate::OpenIec61850ArenaModelProducerReconfiguration,
    catalog_counts: *const usize,
    sources: *const OpenIec61850ArenaSclLogRebind,
    source_count: usize,
) -> i32 {
    let mut publication =
        native::reconfiguration::PublicationAdmission::new(request.publication, request.version);
    unsafe {
        commit_sources(
            workspace,
            workspace_length,
            source_workspace,
            source_workspace_length,
            model,
            model_length,
            now,
            request.producers,
            catalog_counts,
            sources,
            source_count,
            Some(&mut publication),
            None,
        )
    }
}
/// Publish model, final DataSets/RCB/LCB/catalogs and SCL log receipts while rebinding the
/// actual original CO group and optional SGCB table through the same Rust coordinator.
/// Service registration, committed/private settings, replay/counters and activation history
/// survive. Existing CO/SGCB names and exact active SG/metadata image must fit the candidate.
/// Every retained private edit, including an expired but unretired edit, or nonidle CO/output
/// refuses before any live mutation. No actuation, callback, XML, allocation, I/O or implicit
/// cleanup. RCB source receipts and changed source engineering remain separately managed.
/// On refusal the stage, all original owners/history and all outputs remain unchanged.
/// # Safety
/// Same complete exclusive/disjoint contract as publish_scl_logs, plus original installed
/// service owners and queried settings scratch/descriptor array. Settings permissions must
/// be zero, activation callbacks absent and contexts NULL. Declare every affected original
/// owner/source/other consumer and establish physical quiescence before calling.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_publish_scl_services(
    workspace: *mut c_void,
    workspace_length: usize,
    source_workspace: *mut c_void,
    source_workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: crate::OpenIec61850ArenaModelProducerReconfiguration,
    services: crate::OpenIec61850ArenaModelServiceOwners,
    catalog_counts: *const usize,
    sources: *const OpenIec61850ArenaSclLogRebind,
    source_count: usize,
) -> i32 {
    let mut publication =
        native::reconfiguration::PublicationAdmission::new(request.publication, request.version);
    publication.services = Some(services);
    unsafe {
        commit_sources(
            workspace,
            workspace_length,
            source_workspace,
            source_workspace_length,
            model,
            model_length,
            now,
            request.producers,
            catalog_counts,
            sources,
            source_count,
            Some(&mut publication),
            None,
        )
    }
}
/// Publish model/CO/SGCB/producers and explicit fresh SCL report/log receipts together.
/// At least one report receipt is required; log_count may be zero. Both queried source
/// workspaces remain explicit. Old receipts must be current; success rotates each original
/// producer marker and records actual committed model/DataSet generations. No receipt repair
/// after a separate commit, allocation, callback, I/O or implicit BRCB history discard occurs.
/// Original producer/history quiescence restrictions remain mandatory.
/// # Safety
/// Same exclusive/disjoint contract as publish_scl_services, plus original report staging,
/// descriptors, sources, outputs and plans. Keep all owners stable and serialized; supply
/// complete drained sources/other consumers and establish physical drain externally.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_publish_scl_graph(
    workspace: *mut c_void,
    workspace_length: usize,
    source_workspace: *mut c_void,
    source_workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: crate::OpenIec61850ArenaModelProducerReconfiguration,
    services: crate::OpenIec61850ArenaModelServiceOwners,
    catalog_counts: *const usize,
    logs: *const OpenIec61850ArenaSclLogRebind,
    log_count: usize,
    reports: crate::OpenIec61850ArenaSclReportRebindings,
) -> i32 {
    let mut publication =
        native::reconfiguration::PublicationAdmission::new(request.publication, request.version);
    publication.services = Some(services);
    unsafe {
        commit_sources(
            workspace,
            workspace_length,
            source_workspace,
            source_workspace_length,
            model,
            model_length,
            now,
            request.producers,
            catalog_counts,
            logs,
            log_count,
            Some(&mut publication),
            Some(reports),
        )
    }
}
/// Publish the complete SCL graph and explicitly change capture epochs of original disabled
/// BRCB histories in the same transaction. Qualified old records retain their source and bytes.
/// Each history maps to a buffered report transaction position; duplicates, active histories,
/// legacy nonempty histories, stale ingress or insufficient member capacity refuse atomically.
/// No implicit purge, reservation/cursor reset, clock advance, callback or I/O occurs.
/// # Safety
/// Same complete exclusive/disjoint contract as publish_scl_graph. The history descriptor
/// table and every original history region must be disjoint from all other owners/inputs/
/// outputs, and histories must not be repeated in publication.consumers. Declare all affected
/// owners and drained sources; preserve physical quiescence and lifetimes through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_publish_scl_graph_history(
    workspace: *mut c_void,
    workspace_length: usize,
    source_workspace: *mut c_void,
    source_workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: crate::OpenIec61850ArenaModelProducerReconfiguration,
    services: crate::OpenIec61850ArenaModelServiceOwners,
    catalog_counts: *const usize,
    logs: *const OpenIec61850ArenaSclLogRebind,
    log_count: usize,
    reports: crate::OpenIec61850ArenaSclReportRebindings,
    histories: crate::OpenIec61850ArenaBrcbHistoryReconfigurations,
) -> i32 {
    let mut publication =
        native::reconfiguration::PublicationAdmission::new(request.publication, request.version);
    publication.services = Some(services);
    publication.histories = Some(histories);
    unsafe {
        commit_sources(
            workspace,
            workspace_length,
            source_workspace,
            source_workspace_length,
            model,
            model_length,
            now,
            request.producers,
            catalog_counts,
            logs,
            log_count,
            Some(&mut publication),
            Some(reports),
        )
    }
}
/// Publish staged model, final producers, original compatible SGCB owners, explicit SCL CO
/// bindings and report/log source receipts in the same original graph transaction. The complete
/// control index table is in original endpoint order. Control count and original lifecycle
/// policies are unchanged. New exact source/target schemas and names are admitted; names and
/// canonical references are copied to the group's inactive bank. Success switches that bank
/// after the core commit; failure preserves all live bindings, replay/output state and outputs.
/// histories may be all-zero to omit epoch changes. No allocation, callback, actuation or I/O.
/// # Safety
/// Same complete exclusive/disjoint contract as publish_scl_graph_history, plus a live immutable
/// control plan and external index table. Use queried group layout from the current binary.
/// Keep all original owners stable/serialized and establish complete source/physical drain.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_publish_scl_control_graph(
    workspace: *mut c_void,
    workspace_length: usize,
    source_workspace: *mut c_void,
    source_workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: crate::OpenIec61850ArenaModelProducerReconfiguration,
    services: crate::OpenIec61850ArenaModelServiceOwners,
    catalog_counts: *const usize,
    logs: *const OpenIec61850ArenaSclLogRebind,
    log_count: usize,
    reports: crate::OpenIec61850ArenaSclReportRebindings,
    histories: crate::OpenIec61850ArenaBrcbHistoryReconfigurations,
    controls: crate::OpenIec61850ArenaSclControlRebindings,
) -> i32 {
    let mut publication =
        native::reconfiguration::PublicationAdmission::new(request.publication, request.version);
    publication.services = Some(services);
    publication.controls = Some(controls.into());
    if histories.count != 0 {
        publication.histories = Some(histories);
    } else if !histories.targets.is_null() {
        return ARG;
    }
    unsafe {
        commit_sources(
            workspace,
            workspace_length,
            source_workspace,
            source_workspace_length,
            model,
            model_length,
            now,
            request.producers,
            catalog_counts,
            logs,
            log_count,
            Some(&mut publication),
            Some(reports),
        )
    }
}
/// Publish prepared original SGCB declarations with the full model/CO/report/log/history graph.
/// The optional CO descriptor may be all-zero for compatible bindings. Prepared SGCB source
/// proofs and internal banks switch only after the original checked core transaction succeeds.
/// Refusal retains proposals and every original owner. No allocation, proof destruction,
/// callback, activation, expiry, purge or I/O occurs.
/// # Safety
/// Same complete disjoint serialized-owner/source/drain contract as publish_scl_control_graph.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_publish_scl_service_declarations_graph(
    workspace: *mut c_void,
    workspace_length: usize,
    source_workspace: *mut c_void,
    source_workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: crate::OpenIec61850ArenaModelProducerReconfiguration,
    services: crate::OpenIec61850ArenaModelServiceOwners,
    catalog_counts: *const usize,
    logs: *const OpenIec61850ArenaSclLogRebind,
    log_count: usize,
    reports: crate::OpenIec61850ArenaSclReportRebindings,
    histories: crate::OpenIec61850ArenaBrcbHistoryReconfigurations,
    controls: crate::OpenIec61850ArenaSclControlRebindings,
) -> i32 {
    let mut publication =
        native::reconfiguration::PublicationAdmission::new(request.publication, request.version);
    publication.services = Some(services);
    publication.setting_declarations = true;
    if controls.count != 0 {
        publication.controls = Some(controls.into());
    } else if !controls.plan.is_null() || !controls.indices.is_null() {
        return ARG;
    }
    if histories.count != 0 {
        publication.histories = Some(histories);
    } else if !histories.targets.is_null() {
        return ARG;
    }
    unsafe {
        commit_sources(
            workspace,
            workspace_length,
            source_workspace,
            source_workspace_length,
            model,
            model_length,
            now,
            request.producers,
            catalog_counts,
            logs,
            log_count,
            Some(&mut publication),
            Some(reports),
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Shared original transaction boundary and optional source-family composition"
)]
unsafe fn commit_sources(
    workspace: *mut c_void,
    workspace_length: usize,
    source_workspace: *mut c_void,
    source_workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    transaction: OpenIec61850ArenaProducerReconfiguration,
    catalog_counts: *const usize,
    sources: *const OpenIec61850ArenaSclLogRebind,
    source_count: usize,
    publication: Option<&mut native::reconfiguration::PublicationAdmission>,
    reports: Option<crate::OpenIec61850ArenaSclReportRebindings>,
) -> i32 {
    boundary(|| {
        let roots = [
            (workspace, workspace_length),
            (source_workspace, source_workspace_length),
            (model, model_length),
            publication.as_deref().map_or((ptr::null_mut(), 0), |p| {
                (
                    p.output.cast(),
                    mem::size_of::<crate::OpenIec61850ArenaModelVersion>(),
                )
            }),
            reports.map_or((ptr::null_mut(), 0), |r| r.regions()[0]),
            reports.map_or((ptr::null_mut(), 0), |r| r.regions()[1]),
        ];
        if !snapshots::regions_valid(&roots)
            || (source_count == 0 && reports.is_none())
            || source_count > 64
            || !snapshots::array(&roots, sources, source_count)
        {
            return Err(ARG);
        }
        let s = unsafe { scratch(source_workspace, source_workspace_length) }?;
        if source_count > s.slots.len() {
            return Err(RESOURCE);
        }
        let slots = unsafe {
            slice::from_raw_parts_mut(
                s.slots.as_mut_ptr().cast::<MaybeUninit<Prepared<'_>>>(),
                s.slots.len(),
            )
        };
        let mut guard = Guard {
            rows: if source_count == 0 {
                &[]
            } else {
                unsafe { slice::from_raw_parts(sources, source_count) }
            },
            prepared: native::lcb_group::Slots::new(slots),
            request: None,
        };
        let status = if let Some(reports) = reports {
            unsafe {
                reports.with_guard(&roots[..4], |reports| {
                    let mut both = (guard, reports);
                    let status = native::reconfiguration::commit_mode(
                        (workspace, workspace_length),
                        (model, model_length),
                        now,
                        transaction,
                        catalog_counts,
                        &[
                            (source_workspace, source_workspace_length),
                            (
                                sources.cast_mut().cast(),
                                source_count * mem::size_of::<OpenIec61850ArenaSclLogRebind>(),
                            ),
                            roots[4],
                            roots[5],
                        ],
                        &mut both,
                        publication,
                    );
                    Ok(status)
                })
            }?
        } else {
            unsafe {
                native::reconfiguration::commit_mode(
                    (workspace, workspace_length),
                    (model, model_length),
                    now,
                    transaction,
                    catalog_counts,
                    &[
                        (source_workspace, source_workspace_length),
                        (sources.cast_mut().cast(), mem::size_of_val(guard.rows)),
                    ],
                    &mut guard,
                    publication,
                )
            }
        };
        if status == 0 { Ok(()) } else { Err(status) }
    })
}
