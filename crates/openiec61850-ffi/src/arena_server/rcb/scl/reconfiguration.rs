//! Replacement report-source receipts participate in the existing producer commit.
use super::{
    ARG, CallerMmsModelVersion, CallerNamedListIdentity, Config, LIMIT, MAGIC, OpenIec61850Bytes,
    OpenIec61850SclCallerPlan, Origin, STATE, Signature, Source, boundary, c_void, mem, model,
    openiec61850_arena_scl_report_check, ptr, read_caller_plan, region, source, state,
};
use crate::{
    OpenIec61850ArenaProducerReconfiguration,
    arena_server::{
        model::reconfiguration::CommitGuard,
        reports::outbox::{Regions, snapshots},
    },
};
use core::{mem::MaybeUninit, slice};
use openiec61850_mms::{
    server::{CallerMmsModel, CallerMmsReadLimits, CallerNamedListRegistry},
    variable_access::{VariableAccessLimits, decode_define_named_variable_list_request_borrowed},
};
type Region = (*mut c_void, usize);
const STAGING_MAGIC: u64 = 0x6185_0a00_2cb5_0002;
/// One fresh report-source checkpoint published with its original RCB engineering.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSclReportRebind {
    /// Position in the producer transaction's reports array; each appears at most once.
    pub report_index: usize,
    /// Current original source receipt; stale receipts cannot authorize replacement.
    pub source: *const c_void,
    /// Exact original receipt extent.
    pub source_length: usize,
    /// New unique nonzero lifetime marker, distinct from the original namespace.
    pub namespace: u64,
    /// Immutable caller plan proving exact proposed RCB metadata, member order and schemas.
    pub plan: *const OpenIec61850SclCallerPlan,
    /// Report index in that plan, independent of the transaction position.
    pub index: usize,
    /// Fresh scl_report_layout source region; only its first eight bytes must be zero.
    pub checkpoint: *mut c_void,
    /// Exact original reserved extent; preserved inactive on refusal.
    pub checkpoint_length: usize,
}
/// Separate queried source staging and temporary replacement rows; no runtime is cloned.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSclReportRebindings {
    /// Initialized scl_report_rebind workspace.
    pub workspace: *mut c_void,
    /// Exact original initialized extent.
    pub length: usize,
    /// Immutable aligned rows outside all complete owners and receipt regions.
    pub sources: *const OpenIec61850ArenaSclReportRebind,
    /// 1..64, bounded by queried staging capacity.
    pub count: usize,
}
struct Prepared<'a> {
    row: OpenIec61850ArenaSclReportRebind,
    rcb: Region,
    model: Region,
    old_version: CallerMmsModelVersion,
    origin: &'a Origin,
    signature: Option<Signature>,
    plan: &'a OpenIec61850SclCallerPlan,
}
#[repr(C)]
struct Scratch {
    magic: u64,
    length: usize,
    slots: &'static mut [MaybeUninit<Prepared<'static>>],
}
fn staging_layout(count: usize) -> Option<(crate::OpenIec61850ArenaReportOutboxLayout, usize)> {
    if !(1..=64).contains(&count) {
        return None;
    }
    let mut r = Regions::new::<Scratch>();
    let offset = r.reserve::<MaybeUninit<Prepared<'static>>>(count)?;
    Some((r.layout(), offset))
}
unsafe fn scratch<'a>(p: *mut c_void, n: usize) -> Result<&'a mut Scratch, i32> {
    if n < mem::size_of::<Scratch>()
        || !p.addr().is_multiple_of(mem::align_of::<Scratch>())
        || region(p.cast::<u8>(), n).is_none()
    {
        return Err(ARG);
    }
    if unsafe { p.cast::<u64>().read() } != STAGING_MAGIC {
        return Err(STATE);
    }
    let s = unsafe { &mut *p.cast::<Scratch>() };
    if s.length != n {
        return Err(STATE);
    }
    Ok(s)
}
/// Query bounded no-heap staging for replacement report-source receipts.
/// # Safety
/// Aligned writable output, unchanged on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_report_rebind_layout(
    maximum_sources: usize,
    out: *mut crate::OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    boundary(|| {
        region(out, 1).ok_or(ARG)?;
        let (layout, _) = staging_layout(maximum_sources).ok_or(ARG)?;
        unsafe {
            out.write(layout);
        }
        Ok(())
    })
}
/// Initialize queried report-source staging; only its initial eight bytes must be zero.
/// # Safety
/// Stable exclusive queried/aligned region until deinit; serialize all operations.
#[unsafe(no_mangle)]
#[allow(
    clippy::cast_ptr_alignment,
    reason = "Queried typed reserve offset establishes slot alignment"
)]
pub unsafe extern "C" fn openiec61850_arena_scl_report_rebind_init(
    arena: *mut c_void,
    length: usize,
    maximum_sources: usize,
) -> i32 {
    boundary(|| {
        let (layout, offset) = staging_layout(maximum_sources).ok_or(ARG)?;
        if length < layout.bytes
            || !arena.addr().is_multiple_of(layout.alignment)
            || region(arena.cast::<u8>(), length).is_none()
        {
            return Err(ARG);
        }
        if unsafe { arena.cast::<u64>().read() } != 0 {
            return Err(STATE);
        }
        let slots = unsafe {
            arena
                .byte_add(offset)
                .cast::<MaybeUninit<Prepared<'static>>>()
        };
        for index in 0..maximum_sources {
            unsafe {
                slots.add(index).write(MaybeUninit::uninit());
            }
        }
        unsafe {
            arena.cast::<Scratch>().write(Scratch {
                magic: STAGING_MAGIC,
                length,
                slots: slice::from_raw_parts_mut(slots, maximum_sources),
            });
        }
        Ok(())
    })
}
/// Retire idle staging; old and new source receipts remain independently owned.
/// # Safety
/// Original initialized exclusive region, no transaction in progress.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_report_rebind_deinit(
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
pub(in crate::arena_server) struct ReportSourceGuard<'a> {
    input: OpenIec61850ArenaSclReportRebindings,
    slots: &'a mut [MaybeUninit<Prepared<'a>>],
    initialized: usize,
    request: Option<OpenIec61850ArenaProducerReconfiguration>,
}
impl Drop for ReportSourceGuard<'_> {
    fn drop(&mut self) {
        for slot in &mut self.slots[..self.initialized] {
            unsafe {
                slot.assume_init_drop();
            }
            *slot = MaybeUninit::uninit();
        }
    }
}
impl OpenIec61850ArenaSclReportRebindings {
    pub(in crate::arena_server) fn regions(self) -> [Region; 2] {
        [
            (self.workspace, self.length),
            (
                self.sources.cast_mut().cast(),
                self.count
                    .saturating_mul(mem::size_of::<OpenIec61850ArenaSclReportRebind>()),
            ),
        ]
    }
    pub(in crate::arena_server) unsafe fn with_guard<T>(
        self,
        roots: &[Region],
        call: impl FnOnce(ReportSourceGuard<'_>) -> Result<T, i32>,
    ) -> Result<T, i32> {
        if !(1..=64).contains(&self.count)
            || !snapshots::regions_valid(&self.regions())
            || self
                .regions()
                .iter()
                .any(|r| !snapshots::array(roots, r.0.cast::<u8>(), r.1))
            || !snapshots::array(&[], self.sources, self.count)
        {
            return Err(ARG);
        }
        let s = unsafe { scratch(self.workspace, self.length) }?;
        if self.count > s.slots.len() {
            return Err(LIMIT);
        }
        let slots =
            unsafe { slice::from_raw_parts_mut(s.slots.as_mut_ptr().cast(), s.slots.len()) };
        call(ReportSourceGuard {
            input: self,
            slots,
            initialized: 0,
            request: None,
        })
    }
}
/// Reconfigure original producers/final DataSets and replace explicitly proved report-source
/// receipts in one ordinary producer transaction. No model-bank publication is performed.
/// Old receipts must be current, original runtimes disabled/empty and reservations admitted;
/// exact source metadata, member order and schemas must match. Success rotates the original
/// RCB marker. No allocation, XML, I/O, implicit enable, expiration, history purge or second
/// commit. Complete quiescence and retained BRCB history coordination remain external.
/// # Safety
/// Complete original owners, staging, source/output/descriptor/plan regions, used inputs and
/// identity outputs must remain stable, disjoint and serialized through return and teardown.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_commit_scl_reports(
    workspace: *mut c_void,
    workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: OpenIec61850ArenaProducerReconfiguration,
    reports: OpenIec61850ArenaSclReportRebindings,
) -> i32 {
    boundary(|| unsafe {
        reports.with_guard(
            &[(workspace, workspace_length), (model, model_length)],
            |mut guard| {
                let status = model::reconfiguration::commit_guarded(
                    (workspace, workspace_length),
                    (model, model_length),
                    now,
                    request,
                    ptr::null(),
                    &reports.regions(),
                    &mut guard,
                );
                if status == 0 { Ok(()) } else { Err(status) }
            },
        )
    })
}
impl ReportSourceGuard<'_> {
    unsafe fn rows(
        &self,
        owners: &[Region],
        additional: &[Region],
    ) -> Result<&[OpenIec61850ArenaSclReportRebind], i32> {
        let descriptors = self.input.regions()[1];
        for &owner in owners {
            if owner != descriptors
                && !snapshots::array(&[owner], self.input.sources, self.input.count)
            {
                return Err(ARG);
            }
        }
        if !snapshots::array(additional, self.input.sources, self.input.count) {
            return Err(ARG);
        }
        Ok(unsafe { slice::from_raw_parts(self.input.sources, self.input.count) })
    }
    unsafe fn plans(&self, owners: &[Region], additional: &[Region]) -> Result<(), i32> {
        let rows = unsafe { self.rows(owners, additional) }?;
        for row in rows {
            if !snapshots::array(owners, row.plan, 1) || !snapshots::array(additional, row.plan, 1)
            {
                return Err(ARG);
            }
            for other in rows {
                if !snapshots::array(&receipt_regions(*other), row.plan, 1) {
                    return Err(ARG);
                }
            }
            let p = unsafe { read_caller_plan(row.plan) }?;
            for &(address, length) in owners.iter().chain(additional) {
                if p.overlaps_storage(address.cast(), length) {
                    return Err(ARG);
                }
            }
            for other in rows {
                for (address, length) in receipt_regions(*other) {
                    if p.overlaps_storage(address.cast(), length) {
                        return Err(ARG);
                    }
                }
            }
        }
        Ok(())
    }
}
fn receipt_regions(row: OpenIec61850ArenaSclReportRebind) -> [Region; 2] {
    [
        (row.source.cast_mut(), row.source_length),
        (row.checkpoint, row.checkpoint_length),
    ]
}
fn raw(value: OpenIec61850Bytes) -> &'static [u8] {
    if value.length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(value.data, value.length) }
    }
}
impl CommitGuard for ReportSourceGuard<'_> {
    unsafe fn publication_region(
        &self,
        owners: &[Region],
        extra: Region,
        _: OpenIec61850ArenaProducerReconfiguration,
    ) -> Result<(), i32> {
        for row in unsafe { self.rows(owners, &[extra]) }? {
            for (address, length) in receipt_regions(*row) {
                if !snapshots::array(&[extra], address.cast::<u8>(), length) {
                    return Err(ARG);
                }
            }
        }
        unsafe { self.plans(owners, &[extra]) }
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Complete source/owner/metadata admission precedes every prepared replacement receipt"
    )]
    unsafe fn prepare(
        &mut self,
        owners: &[Region],
        additional: &[Region],
        model: Region,
        request: OpenIec61850ArenaProducerReconfiguration,
        _: &[usize],
        mut validate: impl FnMut(Region) -> Result<(), i32>,
    ) -> Result<(), i32> {
        unsafe { self.plans(owners, additional) }?;
        // All source/output/plan regions precede any typed source or final metadata loan.
        let rows = unsafe { self.rows(owners, additional) }?;
        for (index, row) in rows.iter().enumerate() {
            if row.report_index >= request.report_count || row.namespace == 0 {
                return Err(ARG);
            }
            let extras = receipt_regions(*row);
            if !snapshots::regions_valid(&extras) {
                return Err(ARG);
            }
            for extra in extras {
                if !snapshots::array(owners, extra.0.cast::<u8>(), extra.1)
                    || !snapshots::array(additional, extra.0.cast::<u8>(), extra.1)
                {
                    return Err(ARG);
                }
                validate(extra)?;
                for other in &rows[..index] {
                    if !snapshots::array(&receipt_regions(*other), extra.0.cast::<u8>(), extra.1)
                        || other.report_index == row.report_index
                        || other.namespace == row.namespace
                    {
                        return Err(ARG);
                    }
                }
            }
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
        }
        // The rows remain immutable; rebuilding this view releases the short self borrow.
        for row in unsafe { slice::from_raw_parts(self.input.sources, self.input.count) } {
            let target = unsafe { &*request.reports.add(row.report_index) };
            let old = unsafe { source(row.source, row.source_length) }?;
            if unsafe {
                openiec61850_arena_scl_report_check(
                    row.source,
                    row.source_length,
                    target.arena,
                    target.length,
                    model.0,
                    model.1,
                    ptr::null(),
                )
            } != 0
                || old.namespace == row.namespace
                || target.expected.namespace != old.identity.namespace
                || target.expected.slot != old.identity.slot
                || target.expected.generation != old.identity.generation
            {
                return Err(STATE);
            }
            let p = unsafe { read_caller_plan(row.plan) }?;
            let (r, set) = p.report(row.index).ok_or(ARG)?;
            let current = unsafe { state(target.arena, target.length) }.ok_or(STATE)?;
            let config = Config {
                members: target.count,
                options: target.options,
                configuration_revision: target.configuration_revision,
                ..current.config
            };
            if config.class_ != r.class
                || config.members != r.references.len()
                || config.configuration_revision != r.revision
                || config.options != r.options
                || config.buffer_time_ms != r.buffer
                || config.integrity_period_ms != r.period
                || config.trigger_options != r.triggers
            {
                return Err(STATE);
            }
            let text = [
                r.domain.as_slice(),
                r.node.as_slice(),
                r.name.as_slice(),
                r.id.as_slice(),
                set.reference().as_bytes(),
            ];
            let proposed = [
                target.binding.domain,
                target.binding.logical_node,
                target.binding.name,
                target.binding.report_id,
                target.binding.data_set,
            ];
            if proposed.into_iter().map(raw).ne(text) {
                return Err(STATE);
            }
            let members = if target.count == 0 {
                &[]
            } else {
                unsafe { slice::from_raw_parts(target.members, target.count) }
            };
            for (member, expected) in members.iter().zip(&r.references) {
                if member.present != u32::from(!expected.is_empty())
                    || raw(member.reference) != expected
                {
                    return Err(STATE);
                }
            }
            let signature = Signature::new(config, text)?;
            self.slots[self.initialized].write(Prepared {
                row: *row,
                rcb: (target.arena, target.length),
                model,
                old_version: old.version,
                origin: p.source_origin(),
                signature: Some(signature),
                plan: p,
            });
            self.initialized += 1;
        }
        self.request = Some(request);
        Ok(())
    }
    fn validate_model(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        registry: &CallerNamedListRegistry<'_, '_>,
        limits: CallerMmsReadLimits,
        variables: VariableAccessLimits,
    ) -> Result<(), i32> {
        let request = self.request.expect("prepared report source owners");
        for slot in &self.slots[..self.initialized] {
            let candidate = unsafe { slot.assume_init_ref() };
            let (_, set) = candidate.plan.report(candidate.row.index).ok_or(ARG)?;
            let proven = set.definition_for_model(model).map_err(|_| STATE)?;
            let target = unsafe { &*request.reports.add(candidate.row.report_index) };
            if target.definition_update == usize::MAX {
                let (id, _) = openiec61850_mms::server::validate_caller_static_data_set(
                    proven,
                    set.reference(),
                    model,
                    registry,
                    limits,
                )
                .map_err(|_| STATE)?;
                if id != target.expected.into() {
                    return Err(STATE);
                }
            } else {
                if target.definition_update >= request.definitions.update_count {
                    return Err(ARG);
                }
                let update = unsafe { &*request.definitions.updates.add(target.definition_update) };
                if update.kind == 3 || update.has_owner != 0 || update.deletable != 0 {
                    return Err(STATE);
                }
                let proposed = if update.plan.is_null() {
                    decode_define_named_variable_list_request_borrowed(
                        raw(update.definition),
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
        _: &[CallerNamedListIdentity],
        reports: &[CallerNamedListIdentity],
        version: Option<CallerMmsModelVersion>,
    ) {
        for slot in &mut self.slots[..self.initialized] {
            let c = unsafe { slot.assume_init_mut() };
            let next = Source {
                magic: MAGIC,
                length: c.row.checkpoint_length,
                rcb: c.rcb.0.addr(),
                rcb_length: c.rcb.1,
                model: c.model.0.addr(),
                model_length: c.model.1,
                namespace: c.row.namespace,
                version: version.unwrap_or(c.old_version),
                identity: reports[c.row.report_index],
                origin: Some(c.origin.clone()),
                signature: c.signature.take().expect("prepared report signature"),
            };
            unsafe {
                (*c.rcb.0.cast::<super::super::RcbState>()).source_namespace = c.row.namespace;
                c.row.checkpoint.cast::<Source>().write(next);
            }
        }
    }
}
