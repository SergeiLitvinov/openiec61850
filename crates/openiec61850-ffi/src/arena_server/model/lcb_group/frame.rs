//! Complete-region validation and scoped owner initialization before the native callback.
use super::super::{model_state, policy};
use super::{
    ARGUMENT, Batch, Destination, Endpoint, Log, OpenIec61850ArenaLcbGroup, Region, STATE, Slots,
    StateData, journal, lcb, ptr, routing, slice, snapshots, state,
};
use crate::{
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaModelPolicy,
    arena_server::{log_control, rcb},
};
use core::ffi::c_void;
use openiec61850_mms::server::{
    CallerMmsLcbBinding, CallerMmsLogControl, CallerMmsLogJournalDestination,
    CallerMmsPreparedLogControl, CallerMmsReportEventStaging, CallerMmsReportEventTarget,
    CallerMmsSharedLogEventTarget,
};

pub(super) struct Owner {
    pub workspace: &'static mut lcb::StateData,
    pub binding: CallerMmsLcbBinding<'static>,
    pub control: &'static mut CallerMmsLogControl,
    pub journal: usize,
    pub record: Option<openiec61850_mms::server::CallerMmsJournalRecord<'static>>,
    pub staging: CallerMmsReportEventStaging<'static, 'static, 'static>,
    pub permissions: lcb::dispatch::Permissions,
}
pub(super) struct JournalPool {
    pub region: Region,
    pub store:
        &'static mut openiec61850_mms::journal::CallerJournalStore<'static, 'static, 'static>,
    pub config: crate::OpenIec61850ArenaJournalStoreConfig,
    pub read: crate::OpenIec61850ArenaJournalReadPolicy,
    pub producers: usize,
}
pub(in crate::arena_server::model) struct Frame<'a> {
    pub(super) state: &'a mut StateData,
    pub(super) inputs: &'a [crate::OpenIec61850ArenaLcbJournal],
    pub(super) streams: &'a [crate::OpenIec61850ArenaEventStream],
    pub(super) catalogs: usize,
    pub owners: usize,
    pub reports: usize,
    pub journals: usize,
    touched_logs: usize,
    touched_reports: usize,
}
impl Drop for Frame<'_> {
    fn drop(&mut self) {
        for slot in &mut self.state.reports[..self.reports] {
            unsafe {
                slot.assume_init_drop();
            }
            *slot = core::mem::MaybeUninit::uninit();
        }
        for slot in &mut self.state.owners[..self.owners] {
            unsafe {
                slot.assume_init_drop();
            }
            *slot = core::mem::MaybeUninit::uninit();
        }
        for slot in &mut self.state.pools[..self.journals] {
            unsafe {
                slot.assume_init_drop();
            }
            *slot = core::mem::MaybeUninit::uninit();
        }
        self.state.tags.fill(&[]);
        for stream in &self.streams[..self.touched_reports] {
            unsafe {
                rcb::events::clear(stream.events.arena, stream.events.length);
            }
        }
        for input in &self.inputs[..self.touched_logs] {
            unsafe {
                rcb::events::clear(
                    input.endpoint.log.events.arena,
                    input.endpoint.log.events.length,
                );
            }
        }
        for slot in &mut self.state.catalogs[..self.catalogs] {
            unsafe {
                slot.assume_init_drop();
            }
            *slot = core::mem::MaybeUninit::uninit();
        }
        self.state.selected.fill(core::mem::MaybeUninit::uninit());
        self.state.regions.fill((ptr::null_mut(), 0));
        self.state.region_kinds.fill(0);
    }
}
impl Frame<'_> {
    pub(in crate::arena_server::model) fn maximum_batch(&self) -> usize {
        self.state.config.maximum_batch
    }
    unsafe fn prepare(
        &mut self,
        region_count: usize,
        policy: OpenIec61850ArenaModelPolicy,
    ) -> Result<(), i32> {
        let regions: &'static [Region] =
            unsafe { slice::from_raw_parts(self.state.regions.as_ptr(), region_count) };
        // Each record keeps its own row borrowed until publication. Derive all rows
        // from one pointer so preparing a later owner cannot reborrow earlier rows.
        let tags = self.state.tags.as_mut_ptr();
        let inputs = self.inputs;
        for (index, input) in inputs.iter().enumerate() {
            let endpoint = input.endpoint;
            if !rcb::valid_policy(endpoint.policy)
                || endpoint.policy.association.id != policy.association
                || endpoint.policy.association.generation
                    != self.inputs[0].endpoint.policy.association.generation
            {
                return Err(ARGUMENT);
            }
            let binding = if self.catalogs == 0 {
                lcb::binding(regions, endpoint)
            } else {
                unsafe { self.state.catalogs[index].assume_init_ref() }.binding(regions, endpoint)
            }
            .ok_or(ARGUMENT)?;
            if self.state.owners[..self.owners].iter().any(|other| {
                let b = unsafe { other.assume_init_ref() }.binding;
                b.domain == binding.domain
                    && b.logical_node == binding.logical_node
                    && b.name == binding.name
            }) {
                return Err(ARGUMENT);
            }
            let workspace = unsafe { lcb::state(endpoint.arena, endpoint.length) }.ok_or(STATE)?;
            if workspace.maximum < self.state.config.maximum_batch {
                return Err(RESOURCE);
            }
            let j = input.journal;
            if !journal::valid_dispatch_regions(regions, policy, j.read) {
                return Err(ARGUMENT);
            }
            let journal = unsafe { self.journal_for(j, policy.association) }?;
            let store = unsafe { self.state.pools[journal].assume_init_ref() };
            let (domain, item) = binding.log_reference.split_once('/').ok_or(ARGUMENT)?;
            if store.store.name()
                != (openiec61850_mms::variable_access::ObjectName::DomainSpecific {
                    domain_id: domain.as_bytes(),
                    item_id: item.as_bytes(),
                })
                || !journal::valid_record(regions, store.config, j.record)
            {
                return Err(ARGUMENT);
            }
            let maximum = self.state.config.maximum_batch;
            let tags: &'static mut [&'static [u8]] =
                unsafe { slice::from_raw_parts_mut(tags.add(index * maximum), maximum) };
            let record = unsafe { journal::borrow_record(regions, store.config, j.record, tags) }?;
            if let (Some(profile), Some(record)) = (workspace.metadata, record)
                && !profile.accepts(record.entry_id, record.time)
            {
                return Err(ARGUMENT);
            }
            let control = unsafe { log_control::control(endpoint.log.arena, endpoint.log.length) }?;
            if self.catalogs != 0
                && !unsafe { self.state.catalogs[index].assume_init_ref() }.accepts(
                    control.members(),
                    workspace.metadata,
                    workspace.metadata_permissions,
                )
            {
                return Err(STATE);
            }
            if control
                .integrity_period()
                .is_some_and(|p| p > u64::from(u32::MAX))
            {
                return Err(ARGUMENT);
            }
            self.touched_logs = index + 1;
            let staging = unsafe { rcb::events::prepare(regions, endpoint.log.events, None) }?;
            self.state.visibility[index] =
                workspace.metadata.is_some() && workspace.metadata_permissions & 1 != 0;
            let permissions = lcb::dispatch::Permissions(
                endpoint.policy,
                workspace.metadata_permissions,
                policy.permissions,
            );
            self.state.owners[index].write(Owner {
                workspace,
                binding,
                control,
                journal,
                record,
                staging,
                permissions,
            });
            self.owners = index + 1;
        }
        unsafe { self.prepare_reports(regions) }
    }
    unsafe fn prepare_reports(&mut self, regions: &[Region]) -> Result<(), i32> {
        for (index, stream) in self.streams.iter().enumerate() {
            let runtime = unsafe { rcb::runtime(stream.arena, stream.length) }?;
            self.touched_reports = index + 1;
            let staging = unsafe { rcb::events::prepare(regions, stream.events, Some(runtime)) }?;
            self.state.reports[index].write(CallerMmsReportEventTarget::new(runtime, staging));
            self.reports = index + 1;
        }
        Ok(())
    }
    unsafe fn journal_for(
        &mut self,
        input: crate::OpenIec61850ArenaJournalBinding,
        association: u64,
    ) -> Result<usize, i32> {
        let region = (input.arena, input.length);
        if let Some(index) = self.state.pools[..self.journals]
            .iter()
            .position(|pool| unsafe { pool.assume_init_ref() }.region == region)
        {
            let pool = unsafe { self.state.pools[index].assume_init_mut() };
            if !journal::same_read_policy(pool.read, input.read) {
                return Err(ARGUMENT);
            }
            pool.producers += 1;
            return Ok(index);
        }
        let state = unsafe { journal::state(input.arena, input.length) }.ok_or(STATE)?;
        if state.owner.is_some_and(|owner| owner != association) {
            return Err(STATE);
        }
        if self.state.pools[..self.journals]
            .iter()
            .any(|pool| unsafe { pool.assume_init_ref() }.store.name() == state.store.name())
        {
            return Err(ARGUMENT);
        }
        let index = self.journals;
        self.state.pools[index].write(JournalPool {
            region,
            store: &mut state.store,
            config: state.config,
            read: input.read,
            producers: 1,
        });
        self.journals += 1;
        Ok(index)
    }
}
/// All supplied slots belong to the initialized prefix and remain live for this frame.
pub(super) unsafe fn pools(slots: &[core::mem::MaybeUninit<JournalPool>]) -> &[JournalPool] {
    unsafe { slice::from_raw_parts(slots.as_ptr().cast(), slots.len()) }
}
/// All supplied slots are the initialized owner prefix for the current native frame.
pub(super) unsafe fn owners(slots: &mut [core::mem::MaybeUninit<Owner>]) -> &mut [Owner] {
    unsafe { slice::from_raw_parts_mut(slots.as_mut_ptr().cast(), slots.len()) }
}
/// Active journal views are always borrowed from the unique pool, including catalog alternatives.
pub(super) unsafe fn prepare_catalog<'a>(
    runtime: &'a mut lcb::catalog::Runtime<'_>,
    selected: usize,
    pools: &'a [JournalPool],
) -> Result<lcb::catalog::Prepared<'a>, ()> {
    unsafe {
        runtime.prepare_using(&*pools[selected].store, |region| {
            pools
                .iter()
                .find(|pool| pool.region == region)
                .map(|pool| &*pool.store)
        })
    }
}
/// Dispatch arrays of distinct original LCB/journals and optional RCB streams with one model.
/// Named/explicit LG Read/Write, LG Define, aggregate schemas and merged discovery reuse Rust
/// services; process Write atomically admits every selected journal and RCB before committing.
/// ReadJournal routes to its exact original destination and independent read/clock policy.
/// Negative replies use the supplied model policy's finite error profile for the whole group.
/// No allocation or driver I/O. Drain saved replies without replaying committed operations.
/// # Safety
/// All complete regions (server/model/group and every LG/control/event/journal/RCB) are live,
/// stable, exclusive and pairwise disjoint, including unused tails. Every descriptor array,
/// metadata/record/event span and callback context is outside every region. Serialized calls,
/// no concurrent views, callback reentry or input mutation. Group descriptors are transient.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_lcb_group_model(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaLcbGroup,
) -> i32 {
    unsafe {
        run(
            (server, server_length),
            (model, model_length),
            now,
            policy,
            group,
            None,
        )
    }
}
pub(super) unsafe fn run(
    server: Region,
    model: Region,
    now: u64,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaLcbGroup,
    catalogs: Option<&[crate::OpenIec61850ArenaLcbCatalog]>,
) -> i32 {
    if group.count == 0 {
        return ARGUMENT;
    }
    let result = unsafe {
        with_frame(
            server,
            model,
            policy,
            group,
            catalogs,
            true,
            &[],
            |_| Ok(()),
            |frame, model| {
                let mut context = routing::Context {
                    frame,
                    model,
                    policy,
                    now,
                };
                let status = crate::arena_server::openiec61850_arena_server_dispatch(
                    server.0,
                    server.1,
                    now,
                    Some(dispatch),
                    ptr::from_mut(&mut context).cast(),
                );
                if status == 0 { Ok(()) } else { Err(status) }
            },
        )
    };
    match result {
        Ok(()) => 0,
        Err(status) => status,
    }
}
/// One original publication-owner loan. No second RCB/LCB/journal reference is reconstructed.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Complete validation and scoped teardown precede a caller's original transaction"
)]
pub(in crate::arena_server::model) unsafe fn with_frame<T>(
    primary: Region,
    model: Region,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaLcbGroup,
    catalogs: Option<&[crate::OpenIec61850ArenaLcbCatalog]>,
    directory: bool,
    extra_owners: &[Region],
    validate: impl FnOnce(&[Region]) -> Result<(), i32>,
    call: impl FnOnce(&mut Frame<'_>, &mut super::super::ModelState) -> Result<T, i32>,
) -> Result<T, i32> {
    unsafe {
        with_extended_frame(
            primary,
            model,
            policy,
            group,
            catalogs,
            directory,
            |slots| {
                if extra_owners.len() > slots.len() {
                    return Err(RESOURCE);
                }
                slots[..extra_owners.len()].copy_from_slice(extra_owners);
                Ok(extra_owners.len())
            },
            validate,
            call,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Complete union of original owners before native service loans"
)]
pub(super) unsafe fn with_extended_frame<T>(
    primary: Region,
    model: Region,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaLcbGroup,
    catalogs: Option<&[crate::OpenIec61850ArenaLcbCatalog]>,
    directory: bool,
    foreign: impl FnOnce(&mut [Region]) -> Result<usize, i32>,
    validate: impl FnOnce(&[Region]) -> Result<(), i32>,
    call: impl FnOnce(&mut Frame<'_>, &mut super::super::ModelState) -> Result<T, i32>,
) -> Result<T, i32> {
    unsafe {
        with_owner_frame(
            primary,
            model,
            policy,
            group,
            catalogs,
            foreign,
            validate,
            |frame| {
                let state = model_state(model.0, model.1).ok_or(STATE)?;
                if directory && state.model.len() > frame.state.config.maximum_model_rows {
                    return Err(RESOURCE);
                }
                call(frame, state)
            },
        )
    }
}
/// Protect the complete model region without reconstructing a model reference.
/// Each original LCB/catalog/journal loan ends before returning to the common IED engine.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Complete original owner union before temporary log service views"
)]
pub(super) unsafe fn with_owner_frame<T>(
    primary: Region,
    model: Region,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaLcbGroup,
    catalogs: Option<&[crate::OpenIec61850ArenaLcbCatalog]>,
    foreign: impl FnOnce(&mut [Region]) -> Result<usize, i32>,
    validate: impl FnOnce(&[Region]) -> Result<(), i32>,
    call: impl FnOnce(&mut Frame<'_>) -> Result<T, i32>,
) -> Result<T, i32> {
    let base = [primary, model, (group.arena, group.length)];
    if !snapshots::regions_valid(&base)
        || !policy::valid_policy(policy)
        || (group.count == 0 && group.stream_count == 0)
        || catalogs.is_some_and(|c| c.len() != group.count)
        || group.count > 64
        || group.stream_count > 64
        || !snapshots::array(&base, group.endpoints, group.count)
        || !snapshots::array(&base, group.streams, group.stream_count)
    {
        return Err(ARGUMENT);
    }
    let Some(s) = (unsafe { state(group.arena, group.length) }) else {
        return Err(STATE);
    };
    if group.count > s.config.maximum_controls || group.stream_count > s.config.maximum_streams {
        return Err(RESOURCE);
    }
    let inputs = if group.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(group.endpoints, group.count) }
    };
    let streams = if group.stream_count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(group.streams, group.stream_count) }
    };
    s.regions[..3].copy_from_slice(&base);
    let mut count = basic_regions(s, inputs, streams);
    let mut frame = Frame {
        state: s,
        inputs,
        streams,
        owners: 0,
        reports: 0,
        journals: 0,
        catalogs: 0,
        touched_logs: 0,
        touched_reports: 0,
    };
    if let Some(catalogs) = catalogs {
        count = unsafe { super::catalogs::regions(&mut frame, group, catalogs) }?;
    }

    let maximum = frame.state.maximum_foreign_regions;
    let foreign_count = foreign(&mut frame.state.regions[count..count + maximum])?;
    if foreign_count > maximum {
        return Err(RESOURCE);
    }
    count += foreign_count;
    let regions = &frame.state.regions[..count];
    if !snapshots::regions_valid(regions)
        || !snapshots::array(regions, group.endpoints, group.count)
        || !snapshots::array(regions, group.streams, group.stream_count)
        || frame
            .inputs
            .iter()
            .any(|i| !unsafe { rcb::events::validate(regions, i.endpoint.log.events) })
        || streams
            .iter()
            .any(|s| !unsafe { rcb::events::validate(regions, s.events) })
    {
        return Err(ARGUMENT);
    }
    validate(regions)?;
    if let Some(catalogs) = catalogs {
        if !snapshots::array(regions, catalogs.as_ptr(), catalogs.len()) {
            return Err(ARGUMENT);
        }
        if foreign_count != 0 {
            unsafe { lcb::catalog::compatible(catalogs, regions) }?;
        }
        let regions: &'static [Region] =
            unsafe { slice::from_raw_parts(frame.state.regions.as_ptr(), count) };
        for catalog in catalogs {
            let runtime = unsafe { lcb::catalog::resolve(*catalog, regions, policy) }?;
            frame.state.catalogs[frame.catalogs].write(runtime);
            frame.catalogs += 1;
        }
        frame.inputs =
            unsafe { slice::from_raw_parts(frame.state.selected.as_ptr().cast(), group.count) };
    }
    unsafe { frame.prepare(count, policy) }?;
    call(&mut frame)
}
unsafe extern "C" fn dispatch(
    context: *mut c_void,
    request: *const u8,
    length: usize,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    let context = unsafe { &mut *context.cast::<routing::Context<'_, '_>>() };
    match context.dispatch(unsafe { slice::from_raw_parts(request, length) }, unsafe {
        slice::from_raw_parts_mut(response, capacity)
    }) {
        Ok(n) => {
            unsafe {
                used.write(n);
            }
            0
        }
        Err(()) => RESOURCE,
    }
}

/// Reborrow arena slot storage with the dispatch's actual lifetime rather than retaining
/// a reference to any external owner after callback return. Slots drops its initialized prefix.
pub(super) fn endpoint_slots<'a>(
    slots: &'a mut [core::mem::MaybeUninit<Endpoint<'static>>],
) -> Slots<'a, Endpoint<'a>> {
    Slots::new(unsafe { slice::from_raw_parts_mut(slots.as_mut_ptr().cast(), slots.len()) })
}
pub(super) fn prepared_slots<'a>(
    slots: &'a mut [core::mem::MaybeUninit<lcb::catalog::Prepared<'static>>],
) -> Slots<'a, lcb::catalog::Prepared<'a>> {
    Slots::new(unsafe { slice::from_raw_parts_mut(slots.as_mut_ptr().cast(), slots.len()) })
}
/// Every runtime in this slice belongs to the initialized catalog prefix. All service/prepared
/// views have ended; committed indices can now update the original workspace's disclosure profile.
pub(super) unsafe fn refresh_metadata(
    owners: &mut [Owner],
    runtimes: &[core::mem::MaybeUninit<lcb::catalog::Runtime<'_>>],
) {
    for (owner, runtime) in owners.iter_mut().zip(runtimes) {
        (
            owner.workspace.metadata,
            owner.workspace.metadata_permissions,
        ) = unsafe { runtime.assume_init_ref() }.metadata();
    }
}
pub(super) fn log_slots<'a>(
    slots: &'a mut [core::mem::MaybeUninit<Log<'static>>],
) -> Slots<'a, Log<'a>> {
    Slots::new(unsafe { slice::from_raw_parts_mut(slots.as_mut_ptr().cast(), slots.len()) })
}
pub(super) fn destination_slots<'a>(
    slots: &'a mut [core::mem::MaybeUninit<Destination<'static>>],
) -> Slots<'a, Destination<'a>> {
    Slots::new(unsafe { slice::from_raw_parts_mut(slots.as_mut_ptr().cast(), slots.len()) })
}

fn basic_regions(
    state: &mut StateData,
    inputs: &[crate::OpenIec61850ArenaLcbJournal],
    streams: &[crate::OpenIec61850ArenaEventStream],
) -> usize {
    let mut count = 3;
    for input in inputs {
        let e = input.endpoint;
        state.regions[count..count + 4].copy_from_slice(&[
            (e.arena, e.length),
            (e.log.arena, e.log.length),
            (e.log.events.arena, e.log.events.length),
            (input.journal.arena, input.journal.length),
        ]);
        count += 4;
    }
    for stream in streams {
        state.regions[count..count + 2].copy_from_slice(&[
            (stream.arena, stream.length),
            (stream.events.arena, stream.events.length),
        ]);
        count += 2;
    }
    count
}

/// Reborrow each unique original producer/history once for one synchronous transaction.
pub(in crate::arena_server::model) fn with_publication<T>(
    frame: &mut Frame<'_>,
    call: impl FnOnce(
        &mut [super::buffered::Target<'_, '_>],
        openiec61850_mms::server::CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
        &[Option<&CallerMmsLcbBinding<'_>>],
    ) -> T,
) -> T {
    let state = &mut *frame.state;
    let owners: &mut [Owner] =
        unsafe { slice::from_raw_parts_mut(state.owners.as_mut_ptr().cast(), frame.owners) };
    let pools: &mut [JournalPool] =
        unsafe { slice::from_raw_parts_mut(state.pools.as_mut_ptr().cast(), frame.journals) };
    let mut destinations = destination_slots(state.destinations);
    let mut cells = &mut state.journal_pending[..frame.owners];
    for pool in pools {
        let (pending, tail) = cells.split_at_mut(pool.producers);
        cells = tail;
        destinations.push(CallerMmsLogJournalDestination {
            journal: &mut *pool.store,
            pending,
        });
    }
    let mut logs = log_slots(state.logs);
    let mut bindings = [None; 64];
    for (owner, binding) in owners.iter_mut().zip(&mut bindings) {
        *binding = Some(&owner.binding);
        logs.push(Log {
            destination: owner.journal,
            producer: CallerMmsSharedLogEventTarget {
                control: &mut *owner.control,
                record: owner.record,
                staging: owner.staging.reborrow(),
            },
        });
    }
    // All pending references are scoped to this call and cleared by the original transaction.
    let pending = unsafe {
        slice::from_raw_parts_mut(
            state
                .pending
                .as_mut_ptr()
                .cast::<Option<CallerMmsPreparedLogControl<'_>>>(),
            frame.owners,
        )
    };
    let batches = unsafe {
        slice::from_raw_parts_mut(
            state.batches.as_mut_ptr().cast::<Option<Batch<'_>>>(),
            frame.journals,
        )
    };
    let reports = unsafe {
        slice::from_raw_parts_mut(
            state
                .reports
                .as_mut_ptr()
                .cast::<super::buffered::Target<'_, '_>>(),
            frame.reports,
        )
    };
    call(
        reports,
        openiec61850_mms::server::CallerMmsRoutedLogGroup {
            destinations: destinations.as_mut(),
            logs: logs.as_mut(),
            pending: openiec61850_mms::server::CallerMmsRoutedLogPending {
                controls: pending,
                journals: batches,
            },
        },
        &bindings[..frame.owners],
    )
}
