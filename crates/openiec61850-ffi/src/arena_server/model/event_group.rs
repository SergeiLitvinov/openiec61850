//! Caller-region group frame: scoped native owner borrows over the original Rust transaction.
use super::{OpenIec61850ArenaModelPolicy, buffered, journal, lcb, model_state, policy};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaEventStaging,
    OpenIec61850ArenaJournalBinding, OpenIec61850ArenaLogBinding,
    OpenIec61850ArenaReportOutboxLayout,
    arena_server::{
        log_control, rcb,
        reports::outbox::{Regions, snapshots},
    },
    valid_byte_range,
};
use core::{
    ffi::c_void,
    mem::{self, MaybeUninit},
    ptr, slice,
};
use openiec61850_mms::server::CallerMmsReportEventTarget;
type Target = buffered::Target<'static, 'static>;
type Region = (*mut c_void, usize);
const MAGIC: u64 = 0x6185_0a00_e600_0003;
/// One distinct original RCB and its independent event workspace/declarations.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaEventStream {
    /// Original initialized RCB base; duplicate or overlapping owners refuse.
    pub arena: *mut c_void,
    /// Exact original RCB extent.
    pub length: usize,
    /// Independent event workspace and transient mappings.
    pub events: OpenIec61850ArenaEventStaging,
}
/// One transient group binding. No stream/declaration pointer is retained after dispatch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaEventGroup {
    /// Original initialized fixed group workspace.
    pub arena: *mut c_void,
    /// Exact initialized group extent.
    pub length: usize,
    /// Immutable aligned stream array outside all complete participating regions.
    pub streams: *const OpenIec61850ArenaEventStream,
    /// Streams, zero through the configured maximum. Zero supports log-only process updates.
    pub count: usize,
}
#[repr(C)]
struct StateData {
    magic: u64,
    length: usize,
    maximum: usize,
    targets: &'static mut [MaybeUninit<Target>],
    sources: &'static mut [MaybeUninit<buffered::NamedSource>],
    regions: &'static mut [Region],
}
fn layout(maximum: usize) -> Option<OpenIec61850ArenaReportOutboxLayout> {
    if !(1..=64).contains(&maximum) {
        return None;
    }
    let mut r = Regions::new::<StateData>();
    r.reserve::<MaybeUninit<Target>>(maximum)?;
    r.reserve::<MaybeUninit<buffered::NamedSource>>(maximum)?;
    r.reserve::<Region>(maximum * 2 + 7)?;
    Some(r.layout())
}
unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut StateData> {
    if length < mem::size_of::<StateData>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<StateData>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let s = unsafe { &mut *arena.cast::<StateData>() };
    (s.length == length).then_some(s)
}
/// Query exact group-frame storage for 1..=64 distinct RCB streams; no stack-sized array is used.
/// # Safety
/// Writable aligned output, preserved on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_event_group_layout(
    maximum: usize,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !snapshots::array(&[], out, 1) {
        return ARGUMENT;
    }
    let Some(value) = layout(maximum) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(value);
    }
    0
}
/// Initialize private scoped-reference/region slots in caller memory, without allocator or I/O.
/// # Safety
/// Queried aligned exclusive extent with zero eight-byte header, stable until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_event_group_init(
    arena: *mut c_void,
    length: usize,
    maximum: usize,
) -> i32 {
    let Some(required) = layout(maximum) else {
        return ARGUMENT;
    };
    if length < required.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(required.alignment)
    {
        return ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let Some(value) = (unsafe { build(arena, length, maximum) }) else {
        return ARGUMENT;
    };
    unsafe {
        arena.cast::<StateData>().write(value);
    }
    0
}
unsafe fn build(arena: *mut c_void, length: usize, maximum: usize) -> Option<StateData> {
    let mut r = Regions::new::<StateData>();
    let targets = unsafe {
        arena
            .byte_add(r.reserve::<MaybeUninit<Target>>(maximum)?)
            .cast::<MaybeUninit<Target>>()
    };
    let sources = unsafe {
        arena
            .byte_add(r.reserve::<MaybeUninit<buffered::NamedSource>>(maximum)?)
            .cast::<MaybeUninit<buffered::NamedSource>>()
    };
    let regions = unsafe {
        arena
            .byte_add(r.reserve::<Region>(maximum * 2 + 7)?)
            .cast::<Region>()
    };
    for n in 0..maximum {
        unsafe {
            targets.add(n).write(MaybeUninit::uninit());
            sources.add(n).write(MaybeUninit::uninit());
        }
    }
    for n in 0..maximum * 2 + 7 {
        unsafe {
            regions.add(n).write((ptr::null_mut(), 0));
        }
    }
    Some(StateData {
        magic: MAGIC,
        length,
        maximum,
        targets: unsafe { slice::from_raw_parts_mut(targets, maximum) },
        sources: unsafe { slice::from_raw_parts_mut(sources, maximum) },
        regions: unsafe { slice::from_raw_parts_mut(regions, maximum * 2 + 7) },
    })
}
/// End an idle group workspace without changing any model/RCB/log/journal or freeing bytes.
/// # Safety
/// Original exclusive initialized region, no active dispatch or callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_event_group_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    s.magic = 0;
    unsafe {
        ptr::drop_in_place(s);
    }
    0
}
struct Frame<'a> {
    state: &'a mut StateData,
    streams: &'a [OpenIec61850ArenaEventStream],
    identities: Option<&'a [crate::OpenIec61850ArenaNamedListIdentity]>,
    initialized: usize,
    touched: usize,
    log: Option<OpenIec61850ArenaLogBinding>,
    log_touched: bool,
}
impl Drop for Frame<'_> {
    fn drop(&mut self) {
        // Every owner borrow ends before reclaiming the event descriptors it referenced.
        for target in &mut self.state.targets[..self.initialized] {
            unsafe {
                target.assume_init_drop();
            }
            *target = MaybeUninit::uninit();
        }
        for stream in &self.streams[..self.touched] {
            unsafe {
                rcb::events::clear(stream.events.arena, stream.events.length);
            }
        }
        if self.log_touched
            && let Some(log) = self.log
        {
            unsafe {
                rcb::events::clear(log.events.arena, log.events.length);
            }
        }
        self.state.sources.fill_with(MaybeUninit::uninit);
        self.state.regions.fill((ptr::null_mut(), 0));
    }
}
impl Frame<'_> {
    unsafe fn prepare(&mut self, count: usize) -> Result<(), i32> {
        let regions = &self.state.regions[..count];
        for (n, stream) in self.streams.iter().enumerate() {
            self.touched = n + 1;
            let (runtime, binding) =
                unsafe { rcb::runtime_and_binding(stream.arena, stream.length) }?;
            let staging = unsafe { rcb::events::prepare(regions, stream.events, Some(runtime)) }?;
            self.state.targets[n].write(CallerMmsReportEventTarget::new(runtime, staging));
            if let Some(identities) = self.identities {
                self.state.sources[n].write((identities[n].into(), binding));
            }
            self.initialized = n + 1;
        }
        Ok(())
    }
}
/// Dispatch protected ordinary/named Write across all distinct original RCBs atomically.
/// Null journal means no history; journal without LCB logs every Write and requires metadata.
/// A nonnull LCB requires a journal and independently selects declared change/update events;
/// no selected log event means no journal admission. ReadJournal uses its separate permission
/// and mapper without observing RCB/LCB clocks. No callback, allocation or I/O during commit.
/// Positive/declared negative replies preflight before policy; recover saved ACKs without replay.
/// # Safety
/// Every complete server/model/group/RCB/event/journal/LCB region is live, exclusive, stable and
/// pairwise disjoint. All readable immutable aligned input descriptors/spans and callback contexts
/// are outside all regions. No concurrent access, callback reentry or retained application views.
/// The library drops every scoped owner borrow and clears transient references before returning.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_event_group(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaEventGroup,
    journal_input: *const OpenIec61850ArenaJournalBinding,
    log_input: *const OpenIec61850ArenaLogBinding,
) -> i32 {
    unsafe {
        dispatch_group(
            (server, server_length),
            now,
            (model, model_length),
            policy,
            group,
            (journal_input, log_input),
            (None, None),
        )
    }
}
/// Dispatch one protected model Write atomically to several version-qualified original RCBs.
/// The identities array has exactly group.count entries in original stream order. Original RCB
/// bindings supply DatSet/ConfRev; the actual model registry resolves every source in the shared
/// Rust engine. Optional journal admission is in the same transaction. No LCB is implicit.
/// Non-Write retains normal dispatch; saved replies drain without replaying a committed Write.
/// # Safety
/// Same complete-region/input lifetime, alias and exclusive-access contract as ordinary event
/// groups. The aligned readable identity array is outside every participating region and is not
/// retained after return. No allocator, callbacks during commit, concurrency or reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_named_event_group(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaEventGroup,
    identities: *const crate::OpenIec61850ArenaNamedListIdentity,
    journal: *const OpenIec61850ArenaJournalBinding,
) -> i32 {
    unsafe {
        dispatch_group(
            (server, server_length),
            now,
            (model, model_length),
            policy,
            group,
            (journal, ptr::null()),
            (None, Some(identities)),
        )
    }
}
/// Dispatch LG configuration/Read and protected model/list/discovery/ReadJournal together with
/// atomic process events for every original group RCB and this original LCB/history destination.
/// LG Read/Write claims the entire request; mixed or foreign LG names refuse. Independent LG
/// permissions and matching authenticated association are mandatory. Zero streams is log-only.
/// No allocation, driver I/O or retained transient descriptor. Poll saved replies without replay.
/// # Safety
/// All complete group, stream, event, model, server, LG workspace, LCB and journal regions are
/// live, stable, exclusive and pairwise disjoint. Every immutable descriptor/span and callback
/// context is outside all regions. No concurrency, reentry or retained application views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_event_group_lcb(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaEventGroup,
    endpoint: crate::OpenIec61850ArenaLcbEndpoint,
    journal: OpenIec61850ArenaJournalBinding,
) -> i32 {
    unsafe {
        dispatch_group(
            (server, server_length),
            now,
            (model, model_length),
            policy,
            group,
            (ptr::from_ref(&journal), ptr::from_ref(&endpoint.log)),
            (Some(endpoint), None),
        )
    }
}
/// Protected model/list/LG/discovery/journal dispatch with one original LCB and several
/// version-qualified original RCB windows. Identity order/count matches group streams;
/// current registry definitions and actual Write mappings are resolved by the shared Rust
/// transaction before model/window/log publication. Late refusal preserves all participants.
/// LG requests retain the original endpoint policy; no RCB source is observed on non-Write.
/// Saved replies must drain without redispatch. No heap, I/O or retained transient pointers.
/// # Safety
/// Same complete-region, alias and exclusive-access contract as event_group_lcb. The aligned
/// identities array has group.count entries, is outside all participating regions and lives
/// through this synchronous call. Trusted original policies; no callback reentry/concurrency.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_named_event_group_lcb(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaEventGroup,
    identities: *const crate::OpenIec61850ArenaNamedListIdentity,
    endpoint: crate::OpenIec61850ArenaLcbEndpoint,
    journal: OpenIec61850ArenaJournalBinding,
) -> i32 {
    unsafe {
        dispatch_group(
            (server, server_length),
            now,
            (model, model_length),
            policy,
            group,
            (ptr::from_ref(&journal), ptr::from_ref(&endpoint.log)),
            (Some(endpoint), Some(identities)),
        )
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "complete-region validation precedes every scoped owner borrow"
)]
unsafe fn dispatch_group(
    server: Region,
    now: u64,
    model: Region,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaEventGroup,
    inputs: (
        *const OpenIec61850ArenaJournalBinding,
        *const OpenIec61850ArenaLogBinding,
    ),
    mode: (
        Option<crate::OpenIec61850ArenaLcbEndpoint>,
        Option<*const crate::OpenIec61850ArenaNamedListIdentity>,
    ),
) -> i32 {
    let (endpoint, identities) = mode;
    let (server, server_length) = server;
    let (model, model_length) = model;
    let (journal_input, log_input) = inputs;
    let base = [
        (server, server_length),
        (model, model_length),
        (group.arena, group.length),
    ];
    if !snapshots::regions_valid(&base)
        || !policy::valid_policy(policy)
        || identities.is_some_and(|p| !snapshots::array(&base, p, group.count))
        || group.count > 64
        || !snapshots::array(&base, group.streams, group.count)
        || (!journal_input.is_null() && !snapshots::array(&base, journal_input, 1))
        || (!log_input.is_null() && !snapshots::array(&base, log_input, 1))
    {
        return ARGUMENT;
    }
    let journal = if journal_input.is_null() {
        None
    } else {
        Some(unsafe { journal_input.read() })
    };
    let log = if log_input.is_null() {
        None
    } else {
        Some(unsafe { log_input.read() })
    };
    if log.is_some() && journal.is_none() {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(group.arena, group.length) }) else {
        return STATE;
    };
    if group.count > s.maximum {
        return RESOURCE;
    }
    let streams = if group.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(group.streams, group.count) }
    };
    s.regions[..3].copy_from_slice(&base);
    let mut count = 3;
    for stream in streams {
        s.regions[count] = (stream.arena, stream.length);
        s.regions[count + 1] = (stream.events.arena, stream.events.length);
        count += 2;
    }
    if let Some(journal) = journal {
        s.regions[count] = (journal.arena, journal.length);
        count += 1;
    }
    if let Some(log) = log {
        s.regions[count] = (log.arena, log.length);
        s.regions[count + 1] = (log.events.arena, log.events.length);
        count += 2;
    }
    if let Some(endpoint) = endpoint {
        s.regions[count] = (endpoint.arena, endpoint.length);
        count += 1;
    }
    let frame = Frame {
        state: s,
        streams,
        identities: identities.map(|p| {
            if group.count == 0 {
                &[][..]
            } else {
                unsafe { slice::from_raw_parts(p, group.count) }
            }
        }),
        initialized: 0,
        touched: 0,
        log,
        log_touched: false,
    };
    let regions = &frame.state.regions[..count];
    if !snapshots::regions_valid(regions)
        || !snapshots::array(regions, group.streams, group.count)
        || identities.is_some_and(|p| !snapshots::array(regions, p, group.count))
        || (!journal_input.is_null() && !snapshots::array(regions, journal_input, 1))
        || (!log_input.is_null() && !snapshots::array(regions, log_input, 1))
        || streams
            .iter()
            .any(|s| !unsafe { rcb::events::validate(regions, s.events) })
        || log.is_some_and(|l| !unsafe { rcb::events::validate(regions, l.events) })
    {
        return ARGUMENT;
    }
    let prepared_journal = match unsafe { prepare_journal(regions, policy, journal) } {
        Ok(j) => j,
        Err(e) => return e,
    };
    let lg = if let Some(endpoint) = endpoint {
        match unsafe { prepare_lg(regions, policy, endpoint, prepared_journal.as_ref()) } {
            Ok(lg) => Some(lg),
            Err(e) => return e,
        }
    } else {
        None
    };
    unsafe {
        execute(
            frame,
            count,
            (server, server_length),
            (model, model_length),
            now,
            policy,
            (prepared_journal, lg),
        )
    }
}
unsafe fn prepare_lg<'a>(
    regions: &[Region],
    policy: OpenIec61850ArenaModelPolicy,
    endpoint: crate::OpenIec61850ArenaLcbEndpoint,
    journal: Option<&journal::Dispatch<'_>>,
) -> Result<lcb::dispatch::Lg<'a>, i32> {
    if !rcb::valid_policy(endpoint.policy) || endpoint.policy.association.id != policy.association {
        return Err(ARGUMENT);
    }
    let binding = lcb::binding(regions, endpoint).ok_or(ARGUMENT)?;
    let workspace = unsafe { lcb::state(endpoint.arena, endpoint.length) }.ok_or(STATE)?;
    let store = journal.ok_or(ARGUMENT)?;
    let (domain, item) = binding.log_reference.split_once('/').ok_or(ARGUMENT)?;
    if store.store.name()
        != (openiec61850_mms::variable_access::ObjectName::DomainSpecific {
            domain_id: domain.as_bytes(),
            item_id: item.as_bytes(),
        })
    {
        return Err(ARGUMENT);
    }
    let control = unsafe { log_control::control(endpoint.log.arena, endpoint.log.length) }?;
    if control
        .integrity_period()
        .is_some_and(|p| p > u64::from(u32::MAX))
    {
        return Err(ARGUMENT);
    }
    Ok(lcb::dispatch::Lg {
        workspace,
        binding,
        policy: endpoint.policy,
    })
}
unsafe fn prepare_journal<'a>(
    regions: &[Region],
    policy: OpenIec61850ArenaModelPolicy,
    binding: Option<OpenIec61850ArenaJournalBinding>,
) -> Result<Option<journal::Dispatch<'a>>, i32> {
    let Some(j) = binding else {
        return Ok(None);
    };
    if !journal::valid_dispatch_regions(regions, policy, j.read) {
        return Err(ARGUMENT);
    }
    let s = unsafe { journal::state(j.arena, j.length) }.ok_or(STATE)?;
    if s.owner.is_some_and(|owner| owner != policy.association) {
        return Err(STATE);
    }
    if !journal::valid_record(regions, s.config, j.record) {
        return Err(ARGUMENT);
    }
    unsafe { s.prepare(j.record, j.read) }
        .map(Some)
        .ok_or(ARGUMENT)
}
unsafe fn execute(
    mut frame: Frame<'_>,
    count: usize,
    server: Region,
    model: Region,
    now: u64,
    policy: OpenIec61850ArenaModelPolicy,
    services: (Option<journal::Dispatch<'_>>, Option<lcb::dispatch::Lg<'_>>),
) -> i32 {
    let (prepared_journal, lg) = services;
    let (server, server_length) = server;
    let (model, model_length) = model;
    let log = frame.log;
    let Some(model) = (unsafe { model_state(model, model_length) }) else {
        return STATE;
    };
    if let Err(status) = unsafe { frame.prepare(count) } {
        return status;
    }
    let log = if let Some(log) = log {
        let control = match unsafe { log_control::control(log.arena, log.length) } {
            Ok(c) => c,
            Err(e) => return e,
        };
        frame.log_touched = true;
        let staging = match unsafe {
            rcb::events::prepare(&frame.state.regions[..count], log.events, None)
        } {
            Ok(s) => s,
            Err(e) => return e,
        };
        Some((control, staging))
    } else {
        None
    };
    // SAFETY: the initialized prefix consists exclusively of distinct validated owners. Frame
    // retains every original region and drops exactly this prefix before clearing descriptors.
    let targets = unsafe {
        slice::from_raw_parts_mut(
            frame.state.targets.as_mut_ptr().cast::<Target>(),
            frame.streams.len(),
        )
    };
    let context = buffered::Context {
        named: frame.identities.map(|_| {
            buffered::NamedSources::Group(unsafe {
                slice::from_raw_parts(
                    frame.state.sources.as_ptr().cast::<buffered::NamedSource>(),
                    frame.streams.len(),
                )
            })
        }),
        model,
        targets,
        log,
        policy,
        now,
        journal: prepared_journal,
    };
    let mut context = GroupContext { inner: context, lg };
    unsafe {
        crate::arena_server::openiec61850_arena_server_dispatch(
            server,
            server_length,
            now,
            Some(dispatch),
            ptr::from_mut(&mut context).cast(),
        )
    }
}

struct GroupContext<'a, 'runtime, 'work, 'journal, 'lg> {
    inner: buffered::Context<'a, 'runtime, 'work, 'journal>,
    lg: Option<lcb::dispatch::Lg<'lg>>,
}
unsafe extern "C" fn dispatch(
    context: *mut c_void,
    request: *const u8,
    length: usize,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    let c = unsafe { &mut *context.cast::<GroupContext<'_, '_, '_, '_, '_>>() };
    let request = unsafe { slice::from_raw_parts(request, length) };
    let output = unsafe { slice::from_raw_parts_mut(response, capacity) };
    let result = if let Some(lg) = c.lg.as_mut() {
        lg.dispatch(&mut c.inner, request, output)
    } else {
        c.inner.dispatch(request, output)
    };
    match result {
        Ok(n) => {
            unsafe {
                used.write(n);
            }
            0
        }
        Err(()) => RESOURCE,
    }
}
