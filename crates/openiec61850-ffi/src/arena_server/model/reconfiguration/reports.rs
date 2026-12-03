//! Complete native report-owner admission and scoped inactive-bank preparation.
use super::{
    ARGUMENT, CallerNamedListIdentity, OpenIec61850ArenaNamedListIdentity as Identity,
    OpenIec61850ArenaNamedListUpdate as Update, OpenIec61850ArenaReconfiguration as Request,
    RESOURCE, STATE, Slots, StateData, c_void, mem, rcb, regions, slice, snapshots, storage,
};
use crate::{
    OpenIec61850ArenaReportOutboxRef, OpenIec61850ArenaServerRcbAssociation,
    OpenIec61850ArenaServerRcbBinding, OpenIec61850ArenaServerRcbCommand,
    OpenIec61850ArenaServerRcbMember, arena_server::reports::outbox,
};
use core::mem::MaybeUninit;
use openiec61850_mms::server::{
    CallerMmsRcbReconfiguration, CallerMmsRcbReconfigurationSlot, CallerMmsReportChangeBuffer,
    CallerMmsReportCommand,
};
pub(super) type Target<'a> =
    CallerMmsRcbReconfiguration<'a, 'a, 'static, 'static, 'static, 'static, 'static, 'static>;
pub(super) struct Owner<'a> {
    config: &'a mut crate::OpenIec61850ArenaServerRcbConfig,
    bank: &'a mut usize,
    members: usize,
    revision: u32,
    options: [u8; 2],
}
pub(super) struct Memory {
    pub targets: &'static mut [MaybeUninit<Target<'static>>],
    pub owners: &'static mut [MaybeUninit<Owner<'static>>],
    pub candidates: &'static mut [CallerMmsRcbReconfigurationSlot],
    pub replacements:
        &'static mut [Option<CallerMmsReportChangeBuffer<'static, 'static, 'static>>],
    pub references: &'static mut [Option<&'static str>],
    pub identities: &'static mut [CallerNamedListIdentity],
    pub commands: &'static mut [CallerMmsReportCommand],
}
impl Memory {
    pub(super) fn clear(&mut self) {
        self.replacements.fill_with(|| None);
        self.references.fill(None);
        self.identities.fill(storage::EMPTY_ID);
        self.commands.fill(CallerMmsReportCommand::Enable(false));
    }
}
/// One original RCB and its complete final owned engineering. No supplied pointer survives return.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaRcbReconfiguration {
    /// Original initialized exclusive RCB arena, stable through deinit.
    pub arena: *mut c_void,
    /// Exact original extent.
    pub length: usize,
    /// Original empty outbox; exact shared aliases permitted, partial overlap refused.
    pub outbox: OpenIec61850ArenaReportOutboxRef,
    /// Complete proposed copied engineering; endpoint domain/LN/name/class stays fixed.
    pub binding: OpenIec61850ArenaServerRcbBinding,
    /// Complete ordered proposed copied member references.
    pub members: *const OpenIec61850ArenaServerRcbMember,
    /// Final member count, bounded by the original arena's reserved capacity.
    pub count: usize,
    /// Proposed shared OptFlds; original optional commands may override them.
    pub options: [u8; 2],
    /// Explicit final ConfRev; never automatically incremented.
    pub configuration_revision: u32,
    /// Original captured dataset identity.
    pub expected: crate::OpenIec61850ArenaNamedListIdentity,
    /// Definition operation index, or SIZE_MAX to retain the exact original version.
    pub definition_update: usize,
    /// Original runtime owner id and generation, not authentication.
    pub association: OpenIec61850ArenaServerRcbAssociation,
    /// Optional original local command batch, bounded by maximum_commands.
    pub commands: *const OpenIec61850ArenaServerRcbCommand,
    /// 0..maximum_commands; the original must already be disabled and changes empty.
    pub command_count: usize,
}
/// Complete joint transient transaction over one initialized reconfiguration workspace.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaProducerReconfiguration {
    /// Existing definition/LCB request and its complete outputs.
    pub definitions: super::OpenIec61850ArenaReconfiguration,
    /// Distinct original report owners; null only for zero count.
    pub reports: *const OpenIec61850ArenaRcbReconfiguration,
    /// 0..maximum_controls, independently of the LCB count.
    pub report_count: usize,
    /// Writable report_count final captured identities, external to every owner and used input.
    pub report_identities: *mut crate::OpenIec61850ArenaNamedListIdentity,
}
pub(super) unsafe fn inputs(
    s: &StateData,
    used: usize,
    request: Request,
    updates: &[Update],
    reports: &[OpenIec61850ArenaRcbReconfiguration],
    pointer: *const OpenIec61850ArenaRcbReconfiguration,
) -> Result<(), i32> {
    unsafe {
        external_inputs(
            &s.regions[..used],
            s.config,
            request,
            updates,
            reports,
            pointer,
        )
    }
}
unsafe fn external_inputs(
    owners: &[super::Region],
    config: super::OpenIec61850ArenaReconfigurationConfig,
    request: Request,
    updates: &[Update],
    reports: &[OpenIec61850ArenaRcbReconfiguration],
    pointer: *const OpenIec61850ArenaRcbReconfiguration,
) -> Result<(), i32> {
    if !unsafe { regions::external(owners, request, updates, pointer, reports.len()) } {
        return Err(ARGUMENT);
    }
    let mut total = 0usize;
    for report in reports {
        total = total.checked_add(report.count).ok_or(RESOURCE)?;
        if total > config.maximum_catalog_entries || report.command_count > config.maximum_commands
        {
            return Err(RESOURCE);
        }
        if !unsafe { regions::external(owners, request, updates, report.members, report.count) }
            || !unsafe {
                regions::external(
                    owners,
                    request,
                    updates,
                    report.commands,
                    report.command_count,
                )
            }
        {
            return Err(ARGUMENT);
        }
        for input in [
            report.binding.domain,
            report.binding.logical_node,
            report.binding.name,
            report.binding.report_id,
            report.binding.data_set,
        ] {
            if !unsafe { regions::external(owners, request, updates, input.data, input.length) } {
                return Err(ARGUMENT);
            }
        }
        for member in unsafe { regions::list(report.members, report.count) } {
            if !unsafe {
                regions::external(
                    owners,
                    request,
                    updates,
                    member.reference.data,
                    member.reference.length,
                )
            } {
                return Err(ARGUMENT);
            }
        }
    }
    Ok(())
}
pub(super) struct Frame<'a> {
    pub targets: Slots<'a, Target<'a>>,
    owners: Slots<'a, Owner<'a>>,
    pub candidates: &'a mut [CallerMmsRcbReconfigurationSlot],
    output: *mut Identity,
}
impl Frame<'_> {
    pub(super) fn finish(mut self) {
        for (i, target) in self.targets.as_mut().iter().enumerate() {
            let id = *target.identity;
            unsafe {
                self.output.add(i).write(Identity {
                    namespace: id.namespace,
                    slot: id.slot,
                    generation: id.generation,
                });
            }
        }
        drop(self.targets);
        for owner in self.owners.as_mut() {
            owner.config.members = owner.members;
            owner.config.configuration_revision = owner.revision;
            owner.config.options = owner.options;
            *owner.bank = 1 - *owner.bank;
        }
    }
}
pub(super) unsafe fn build<'a>(
    memory: &'a mut Memory,
    reports: &[OpenIec61850ArenaRcbReconfiguration],
    maximum_commands: usize,
    output: *mut Identity,
) -> Result<Frame<'a>, i32> {
    let mut targets = Slots::new(unsafe {
        slice::from_raw_parts_mut(
            memory
                .targets
                .as_mut_ptr()
                .cast::<MaybeUninit<Target<'a>>>(),
            memory.targets.len(),
        )
    });
    let mut owners = Slots::new(unsafe {
        slice::from_raw_parts_mut(
            memory.owners.as_mut_ptr().cast::<MaybeUninit<Owner<'a>>>(),
            memory.owners.len(),
        )
    });
    let mut references = &mut memory.references[..];
    for (((report, replacement), identity), commands) in reports
        .iter()
        .zip(memory.replacements.iter_mut())
        .zip(memory.identities.iter_mut())
        .zip(memory.commands.chunks_mut(maximum_commands))
    {
        let (current, remaining) = references.split_at_mut(report.count);
        references = remaining;
        let prepared = unsafe {
            rcb::engineering::prepare(
                report.arena,
                report.length,
                report.binding,
                regions::list(report.members, report.count),
                report.options,
                report.configuration_revision,
                current,
            )
        }?;
        for (target, source) in commands
            .iter_mut()
            .zip(unsafe { regions::list(report.commands, report.command_count) })
        {
            *target = rcb::decode_command(*source).ok_or(ARGUMENT)?;
        }
        *replacement = Some(prepared.replacement);
        *identity = report.expected.into();
        let queue = unsafe { outbox::read_queue(report.outbox.arena, report.outbox.length) }
            .ok_or(STATE)?;
        targets.push(Target {
            runtime: prepared.runtime,
            binding: prepared.binding,
            identity,
            proposed: prepared.proposed,
            references: current,
            replacement: Some(replacement),
            outbox: queue,
            association: report.association.into(),
            definition_update: (report.definition_update != usize::MAX)
                .then_some(report.definition_update),
            commands: &commands[..report.command_count],
        });
        owners.push(Owner {
            config: prepared.config,
            bank: prepared.bank,
            members: report.count,
            revision: report.configuration_revision,
            options: report.options,
        });
    }
    Ok(Frame {
        targets,
        owners,
        candidates: memory.candidates,
        output,
    })
}
/// Atomically reconfigure original definition/LCB/RCB owners; no allocation, callback or I/O.
/// RCB text/references/values stay inside its own two banks. Original pending changes and
/// outboxes must be empty; lower transport draining and all consumer quiescence are external.
/// Success copies complete report engineering and returns identities; every refusal preserves
/// active definitions, producers, catalogs, counters, queues and outputs. Inactive spare bytes
/// may change on refusal. Capacity bounds come from the original queried workspace and RCBs.
/// # Safety
/// Valid initialized exact exclusive owner arenas and immutable complete used descriptors/plans;
/// aligned writable output arrays outside every owner, plan allocation and used input. Serialize
/// against all dispatch/poll/destruction; no retained views or reentry. Shared journals/outboxes
/// are read-only during admission; complete mutable RCB/LCB/catalog/LG owners must be disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_commit_producers(
    workspace: *mut c_void,
    workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: OpenIec61850ArenaProducerReconfiguration,
) -> i32 {
    unsafe {
        openiec61850_arena_reconfiguration_resize_catalogs(
            workspace,
            workspace_length,
            model,
            model_length,
            now,
            request,
            core::ptr::null(),
        )
    }
}
/// Joint original-producer transaction with optional new active catalog counts.
/// final_counts has one element per definitions.control_count, or is null to retain counts.
/// Proposed entries/inputs arrays use the corresponding new count; catalog.inputs/count still
/// describe the complete original catalog. Counts must be 1..64 and fit reserved capacities.
/// Nonempty original histories must remain reachable. Empty removed stores are not destroyed.
/// Success clears inactive catalog tail entries; all original transaction guarantees apply.
/// # Safety
/// Same complete live owner, external input/output and serialization contract as joint commit.
/// A nonnull counts span is valid, immutable and external to every owner, plan and output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_resize_catalogs(
    workspace: *mut c_void,
    workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: OpenIec61850ArenaProducerReconfiguration,
    final_counts: *const usize,
) -> i32 {
    unsafe {
        commit_from_sources(
            (workspace, workspace_length),
            (model, model_length),
            now,
            request,
            final_counts,
            &[],
        )
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Keep original-source region admission, scoped producer staging and unconditional cleanup in one transaction"
)]
pub(super) unsafe fn commit_from_sources(
    workspace: (*mut c_void, usize),
    model: (*mut c_void, usize),
    now: u64,
    request: OpenIec61850ArenaProducerReconfiguration,
    final_counts: *const usize,
    sources: &[super::Region],
) -> i32 {
    unsafe {
        commit_guarded(
            workspace,
            model,
            now,
            request,
            final_counts,
            sources,
            &mut NoGuard,
        )
    }
}
/// Scoped extra-owner/source admission; commit must only publish already prepared evidence.
pub(in crate::arena_server) trait CommitGuard {
    /// Admit publication descriptor/owner regions before reading nested typed views.
    unsafe fn publication_region(
        &self,
        _owners: &[super::Region],
        _extra: super::Region,
        _request: OpenIec61850ArenaProducerReconfiguration,
    ) -> Result<(), i32> {
        Ok(())
    }
    /// Called before any live owner changes. The supplied validator protects ordinary inputs
    /// and all writable outputs from each additional checkpoint region.
    unsafe fn prepare(
        &mut self,
        owners: &[super::Region],
        additional: &[super::Region],
        model: super::Region,
        request: OpenIec61850ArenaProducerReconfiguration,
        counts: &[usize],
        validate: impl FnMut(super::Region) -> Result<(), i32>,
    ) -> Result<(), i32>;
    /// Check source declarations against the live or proposed model before any owner changes.
    fn validate_model(
        &mut self,
        _model: &openiec61850_mms::server::CallerMmsModel<'_, '_, '_, '_>,
        _registry: &openiec61850_mms::server::CallerNamedListRegistry<'_, '_>,
        _limits: super::CallerMmsReadLimits,
        _variables: openiec61850_mms::variable_access::VariableAccessLimits,
    ) -> Result<(), i32> {
        Ok(())
    }
    fn committed(
        &mut self,
        identities: &[CallerNamedListIdentity],
        reports: &[CallerNamedListIdentity],
        version: Option<openiec61850_mms::server::CallerMmsModelVersion>,
    );
}
pub(super) struct NoGuard;
impl CommitGuard for NoGuard {
    unsafe fn prepare(
        &mut self,
        _: &[super::Region],
        _: &[super::Region],
        _: super::Region,
        _: OpenIec61850ArenaProducerReconfiguration,
        _: &[usize],
        _: impl FnMut(super::Region) -> Result<(), i32>,
    ) -> Result<(), i32> {
        Ok(())
    }
    fn committed(
        &mut self,
        _: &[CallerNamedListIdentity],
        _: &[CallerNamedListIdentity],
        _: Option<openiec61850_mms::server::CallerMmsModelVersion>,
    ) {
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One original producer commit with complete optional source evidence admission"
)]
pub(in crate::arena_server) unsafe fn commit_guarded(
    workspace: super::Region,
    model: super::Region,
    now: u64,
    request: OpenIec61850ArenaProducerReconfiguration,
    final_counts: *const usize,
    sources: &[super::Region],
    guard: &mut impl CommitGuard,
) -> i32 {
    unsafe {
        commit_mode(
            workspace,
            model,
            now,
            request,
            final_counts,
            sources,
            guard,
            None,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one original prepared producer frame with optional joint model publication"
)]
pub(in crate::arena_server::model) unsafe fn commit_mode(
    workspace: super::Region,
    model: super::Region,
    now: u64,
    request: OpenIec61850ArenaProducerReconfiguration,
    final_counts: *const usize,
    sources: &[super::Region],
    guard: &mut impl CommitGuard,
    mut publication: Option<&mut super::publication::Admission>,
) -> i32 {
    let (workspace, workspace_length) = workspace;
    let (model, model_length) = model;
    let Some(read) = (unsafe { storage::read(workspace, workspace_length) }) else {
        return STATE;
    };
    if request.report_count > read.config.maximum_controls
        || sources.len() > (read.config.maximum_controls + 1).max(4)
    {
        return RESOURCE;
    }
    let original = [
        (workspace, workspace_length),
        (model, model_length),
        (
            request.report_identities.cast(),
            request.report_count * mem::size_of::<Identity>(),
        ),
    ];
    if !snapshots::array(
        &original[..2],
        request.report_identities,
        request.report_count,
    ) {
        return ARGUMENT;
    }
    let count = if request.report_count == 0 { 2 } else { 3 };
    let mut base = [(core::ptr::null_mut(), 0); 68];
    base[..count].copy_from_slice(&original[..count]);
    base[count..count + sources.len()].copy_from_slice(sources);
    let base = &base[..count + sources.len()];
    let (updates, controls, counts) =
        match unsafe { regions::initial(base, read.config, request.definitions, final_counts) } {
            Ok(v) => v,
            Err(e) => return e,
        };
    if !unsafe {
        regions::external(
            base,
            request.definitions,
            updates,
            request.reports,
            request.report_count,
        )
    } {
        return ARGUMENT;
    }
    let reports = unsafe { regions::list(request.reports, request.report_count) };
    let Some(s) = (unsafe { storage::state(workspace, workspace_length) }) else {
        return STATE;
    };
    let result = (|| {
        let mut used =
            unsafe { regions::collect(s, base, request.definitions, updates, controls, counts) }?;
        unsafe {
            inputs(
                s,
                used,
                request.definitions,
                updates,
                reports,
                request.reports,
            )
        }?;
        used = unsafe { collect_report_owners(s, used, reports, updates) }?;
        unsafe {
            regions::inputs(
                &s.regions[..used],
                request.definitions,
                updates,
                controls,
                s.config,
                counts,
            )
        }?;
        unsafe {
            inputs(
                s,
                used,
                request.definitions,
                updates,
                reports,
                request.reports,
            )
        }?;
        {
            let native_owners = &s.regions[..used];
            let validate = |extra: super::Region| unsafe {
                let owners = [extra];
                if !snapshots::array(native_owners, extra.0.cast::<u8>(), extra.1) {
                    return Err(ARGUMENT);
                }
                if crate::ranges_overlap(
                    extra.0.cast(),
                    extra.1,
                    request.report_identities.cast(),
                    request.report_count * mem::size_of::<Identity>(),
                ) {
                    return Err(ARGUMENT);
                }
                regions::inputs(
                    &owners,
                    request.definitions,
                    updates,
                    controls,
                    s.config,
                    counts,
                )?;
                external_inputs(
                    &owners,
                    s.config,
                    request.definitions,
                    updates,
                    reports,
                    request.reports,
                )
            };
            if let Some(publication) = publication.as_deref_mut() {
                unsafe {
                    publication.prepare(native_owners, (model, model_length), |extra| {
                        guard.publication_region(native_owners, extra, request)?;
                        validate(extra)
                    })
                }?;
            }
            let additional = publication
                .as_deref()
                .map_or(&[][..], super::publication::Admission::regions);
            unsafe {
                guard.prepare(
                    native_owners,
                    additional,
                    (model, model_length),
                    request,
                    counts,
                    |extra| {
                        if let Some(publication) = publication.as_deref() {
                            publication.control_region(extra)?;
                        }
                        if !snapshots::array(additional, extra.0.cast::<u8>(), extra.1) {
                            return Err(ARGUMENT);
                        }
                        validate(extra)
                    },
                )
            }?;
        }
        {
            let state = unsafe { super::model_state(model, model_length) }.ok_or(STATE)?;
            let validation = if let Some(publication) = publication.as_deref() {
                state.proposed_model(publication.request)?
            } else {
                &state.model
            };
            guard.validate_model(
                validation,
                &state.lists,
                super::CallerMmsReadLimits {
                    data: super::data_limits(state.config),
                    max_response_bytes: state.config.maximum_pdu,
                    max_projection_work: state.config.maximum_work,
                    allow_branch_structure: publication
                        .as_deref()
                        .is_some_and(|p| p.request.allow_branch_structure != 0),
                },
                super::variable_limits(state.config),
            )?;
        }
        unsafe { super::engineering::prepare(s, used, controls, counts) }?;
        let additional = super::frame::Additional {
            reports,
            output: request.report_identities,
            counts,
        };
        let version = if let Some(publication) = publication.as_deref() {
            Some(unsafe {
                publication.with_owners(now, |context| {
                    super::frame::run_publication(
                        s,
                        model,
                        model_length,
                        now,
                        request.definitions,
                        additional,
                        context,
                    )
                })
            }?)
        } else {
            unsafe {
                super::frame::run(s, model, model_length, now, request.definitions, additional)
            }?;
            None
        };
        guard.committed(
            &s.identities[..request.definitions.control_count],
            &s.reports.identities[..request.report_count],
            version,
        );
        if let (Some(publication), Some(version)) = (publication.as_deref(), version) {
            unsafe { publication.committed(version) };
        }
        Ok(())
    })();
    s.clear();
    result.map_or_else(|e| e, |()| 0)
}

unsafe fn collect_report_owners(
    s: &mut StateData,
    mut used: usize,
    reports: &[OpenIec61850ArenaRcbReconfiguration],
    updates: &[Update],
) -> Result<usize, i32> {
    for report in reports {
        regions::append(s, &mut used, (report.arena, report.length), 1, updates)?;
        unsafe { rcb::read_runtime(report.arena, report.length) }?;
        regions::append(
            s,
            &mut used,
            (report.outbox.arena, report.outbox.length),
            5,
            updates,
        )?;
        unsafe { outbox::read_queue(report.outbox.arena, report.outbox.length) }.ok_or(STATE)?;
    }
    Ok(used)
}
