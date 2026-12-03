//! Configured multi-scope C model discovery through the existing bounded batch engine.
mod refresh;
use super::super::discovery::{query, scan::bounds};
use super::{
    OpenIec61850ArenaListName, OpenIec61850ArenaTypeInfo, OpenIec61850ArenaTypeNode, TypeLimits,
    copy_tree, valid_outputs, walk_type,
};
use crate::arena_client::{
    FAILED, Infallible, MmsPhase, ModelDiscovery, OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850ArenaClientConfig, OpenIec61850ArenaClientLayout, OpenIec61850ArenaNameQuery,
    OpenIec61850ArenaNameScanConfig, c_void, checkpoint, layout, mem, output, ptr, ranges_overlap,
    slice, state, valid_byte_range,
};
use openiec61850_mms::{
    runner::{
        CallerMmsDiscoveryBatch, CallerMmsDiscoveryBatchLimits, CallerMmsDiscoveryLimits,
        CallerMmsDiscoveryPlan, CallerMmsDiscoveryState, CallerMmsSchemaSlot,
    },
    services::{
        CallerNameListScan, CallerNameListSlot, ObjectClass, ObjectScope,
        encode_get_name_list_request_into,
    },
    variable_access::{ObjectName, type_description::BorrowedVariableAttributes},
};
pub use refresh::*;
type Plan = CallerMmsDiscoveryPlan<'static, 'static, 'static, 'static>;
/// Per-scope storage and whole-observation resource budgets; no allocator or implicit clamping.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaDiscoveryConfig {
    /// Per-scope whole-name policy.
    pub names: OpenIec61850ArenaNameScanConfig,
    /// Reserved distinct configured scopes, 1..=16.
    pub maximum_scopes: usize,
    /// Complete attributes PDU capacity per variable, 256..=1048576, no larger than client PDU cap.
    pub maximum_schema_bytes: usize,
    /// Copied complete attributes PDU budget per scope.
    pub maximum_scope_attribute_bytes: usize,
    /// Accepted pages across scopes.
    pub maximum_total_pages: usize,
    /// Observed identifiers across scopes.
    pub maximum_total_identifiers: usize,
    /// Copied name bytes across scopes.
    pub maximum_total_name_bytes: usize,
    /// Accepted duplicate-comparison accounting across scopes.
    pub maximum_total_comparisons: usize,
    /// Copied attributes PDU bytes across scopes.
    pub maximum_total_attribute_bytes: usize,
}
/// Whole-observation progress; incomplete variables/types are never published.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaDiscoveryProgress {
    /// 1 names, 2 attributes, 3 complete, 4 cancelled.
    pub state: u32,
    /// 0 absent, 1 one owned operation is pending.
    pub has_pending: u32,
    /// Original owned ID, otherwise zero.
    pub invoke_id: u32,
    /// Active scope count; zero before automatic catalog completion or after cancellation.
    pub scopes: usize,
    /// Fully observed scopes.
    pub completed_scopes: usize,
    /// Accepted directory pages.
    pub pages: usize,
    /// Accepted variable identifiers.
    pub identifiers: usize,
    /// Copied name bytes.
    pub name_bytes: usize,
    /// Accepted exact comparisons.
    pub comparisons: usize,
    /// Accepted complete attributes responses.
    pub attributes: usize,
    /// Copied complete attributes PDU bytes.
    pub attribute_bytes: usize,
    /// Original absolute observation deadline.
    pub deadline_ms: u64,
}
struct Storage {
    end: usize,
    plans: usize,
    names: usize,
    domains: usize,
    name_bytes: usize,
    schemas: usize,
    schema_bytes: usize,
}
fn storage(end: usize, c: OpenIec61850ArenaDiscoveryConfig) -> Option<Storage> {
    bounds(c.names)?;
    let variables = c.maximum_scopes.checked_mul(c.names.maximum_identifiers)?;
    if !(1..=16).contains(&c.maximum_scopes)
        || !(256..=1_048_576).contains(&c.maximum_schema_bytes)
        || c.maximum_scope_attribute_bytes == 0
        || c.maximum_scope_attribute_bytes
            > c.names
                .maximum_identifiers
                .checked_mul(c.maximum_schema_bytes)?
        || c.maximum_total_pages == 0
        || c.maximum_total_identifiers == 0
        || c.maximum_total_name_bytes == 0
        || c.maximum_total_comparisons == 0
        || c.maximum_total_attribute_bytes == 0
        || c.maximum_total_attribute_bytes
            > c.maximum_scopes
                .checked_mul(c.maximum_scope_attribute_bytes)?
    {
        return None;
    }
    let align = |n: usize, a: usize| n.checked_add(a - 1).map(|n| n / a * a);
    let plans = align(end, mem::align_of::<Plan>())?;
    let names = align(
        plans.checked_add(mem::size_of::<Plan>().checked_mul(c.maximum_scopes)?)?,
        mem::align_of::<CallerNameListSlot>(),
    )?;
    let domains =
        names.checked_add(mem::size_of::<CallerNameListSlot>().checked_mul(variables)?)?;
    let name_bytes = domains.checked_add(c.maximum_scopes.checked_mul(256)?)?;
    let schemas = align(
        name_bytes.checked_add(c.maximum_scopes.checked_mul(c.names.maximum_name_bytes)?)?,
        mem::align_of::<CallerMmsSchemaSlot<'_>>(),
    )?;
    let schema_bytes =
        schemas.checked_add(mem::size_of::<CallerMmsSchemaSlot<'_>>().checked_mul(variables)?)?;
    Some(Storage {
        end: schema_bytes.checked_add(variables.checked_mul(c.maximum_schema_bytes)?)?,
        plans,
        names,
        domains,
        name_bytes,
        schemas,
        schema_bytes,
    })
}
fn type_limits(c: OpenIec61850ArenaDiscoveryConfig) -> TypeLimits {
    TypeLimits {
        max_pdu_size: c.maximum_schema_bytes,
        ..TypeLimits::default()
    }
}
fn batch_limits(c: OpenIec61850ArenaDiscoveryConfig) -> CallerMmsDiscoveryBatchLimits {
    CallerMmsDiscoveryBatchLimits {
        max_scopes: c.maximum_scopes,
        max_pages: c.maximum_total_pages,
        max_identifiers: c.maximum_total_identifiers,
        max_name_bytes: c.maximum_total_name_bytes,
        max_name_comparisons: c.maximum_total_comparisons,
        max_attribute_bytes: c.maximum_total_attribute_bytes,
    }
}
struct DomainStorage {
    model: Storage,
    slots: usize,
    bytes: usize,
    end: usize,
}
fn domain_storage(
    end: usize,
    c: OpenIec61850ArenaDiscoveryConfig,
    domains: OpenIec61850ArenaNameScanConfig,
) -> Option<DomainStorage> {
    bounds(domains)?;
    if domains.maximum_identifiers > c.maximum_scopes {
        return None;
    }
    let model = storage(end, c)?;
    let a = mem::align_of::<CallerNameListSlot>();
    let slots = model.end.checked_add(a - 1)? / a * a;
    let bytes = slots.checked_add(
        domains
            .maximum_identifiers
            .checked_mul(mem::size_of::<CallerNameListSlot>())?,
    )?;
    let end = bytes.checked_add(domains.maximum_name_bytes)?;
    Some(DomainStorage {
        model,
        slots,
        bytes,
        end,
    })
}
fn progress(m: &ModelDiscovery) -> OpenIec61850ArenaDiscoveryProgress {
    let u = m.batch.usage();
    let n = u.discovery.names;
    OpenIec61850ArenaDiscoveryProgress {
        state: match m.batch.state() {
            CallerMmsDiscoveryState::Names => 1,
            CallerMmsDiscoveryState::Attributes => 2,
            CallerMmsDiscoveryState::Complete => 3,
            CallerMmsDiscoveryState::Cancelled => 4,
        },
        has_pending: u32::from(m.pending.is_some()),
        invoke_id: m.pending.unwrap_or(0),
        scopes: m.batch.scope_count(),
        completed_scopes: u.completed_scopes,
        pages: n.pages,
        identifiers: n.identifiers,
        name_bytes: n.name_bytes,
        comparisons: n.name_comparisons,
        attributes: u.discovery.attributes,
        attribute_bytes: u.discovery.attribute_bytes,
        deadline_ms: m.batch.deadline_ms(),
    }
}
// SAFETY: validated layout supplies disjoint aligned private records/buffers beyond client state.
unsafe fn plan(
    arena: *mut c_void,
    c: OpenIec61850ArenaDiscoveryConfig,
    s: &Storage,
    index: usize,
    q: OpenIec61850ArenaNameQuery,
    deadline: u64,
    automatic: bool,
) -> Result<Plan, i32> {
    let request = unsafe { query(arena, s.end, q, 256) }.ok_or(FAILED)?;
    let names = unsafe {
        arena
            .byte_add(s.names)
            .cast::<CallerNameListSlot>()
            .add(index * c.names.maximum_identifiers)
    };
    for i in 0..c.names.maximum_identifiers {
        unsafe {
            names.add(i).write(CallerNameListSlot::EMPTY);
        }
    }
    let domain_pointer = unsafe { arena.cast::<u8>().add(s.domains + index * 256) };
    let scope = match request.object_scope {
        ObjectScope::DomainSpecific(v) => {
            if automatic {
                return Err(FAILED);
            }
            let domain = unsafe { slice::from_raw_parts_mut(domain_pointer, 256) };
            domain[..v.len()].copy_from_slice(v);
            ObjectScope::DomainSpecific(&domain[..v.len()])
        }
        v => v,
    };
    let scan = CallerNameListScan::new(
        request.object_class,
        scope,
        bounds(c.names).ok_or(FAILED)?,
        deadline,
        unsafe { slice::from_raw_parts_mut(names, c.names.maximum_identifiers) },
        unsafe {
            slice::from_raw_parts_mut(
                arena
                    .cast::<u8>()
                    .add(s.name_bytes + index * c.names.maximum_name_bytes),
                c.names.maximum_name_bytes,
            )
        },
    )
    .map_err(|_| FAILED)?;
    let schemas = unsafe {
        arena
            .byte_add(s.schemas)
            .cast::<CallerMmsSchemaSlot<'static>>()
            .add(index * c.names.maximum_identifiers)
    };
    for i in 0..c.names.maximum_identifiers {
        let bytes = unsafe {
            slice::from_raw_parts_mut(
                arena.cast::<u8>().add(
                    s.schema_bytes
                        + (index * c.names.maximum_identifiers + i) * c.maximum_schema_bytes,
                ),
                c.maximum_schema_bytes,
            )
        };
        unsafe {
            schemas.add(i).write(CallerMmsSchemaSlot::new(bytes));
        }
    }
    let slots = unsafe { slice::from_raw_parts_mut(schemas, c.names.maximum_identifiers) };
    let limits = CallerMmsDiscoveryLimits {
        types: type_limits(c),
        max_attribute_bytes: c.maximum_schema_bytes,
        max_total_attribute_bytes: c.maximum_scope_attribute_bytes,
    };
    if automatic {
        // The VMD placeholder borrows no domain bytes; this plan owns a separate identity buffer.
        CallerMmsDiscoveryPlan::new_domain(
            scan,
            slots,
            unsafe { slice::from_raw_parts_mut(domain_pointer, 256) },
            limits,
        )
    } else {
        CallerMmsDiscoveryPlan::new(scan, slots, limits)
    }
    .map_err(|_| FAILED)
}
/// Query client-plus-scoped-discovery storage; ordinary client init adopts the enlarged region.
/// # Safety
/// Writable aligned layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaDiscoveryConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(mut l) = layout(client) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(s) = storage(l.bytes, config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if config.maximum_schema_bytes > client.maximum_pdu || !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    l.bytes = s.end;
    l.alignment = l
        .alignment
        .max(mem::align_of::<Plan>())
        .max(mem::align_of::<CallerMmsSchemaSlot<'_>>())
        .max(mem::align_of::<CallerNameListSlot>());
    unsafe {
        out.write(l);
    }
    0
}
/// Query storage for automatic VMD domain enumeration followed by each domain's variables/types.
/// Domain catalog policy is explicit; its maximum identifiers must not exceed maximum_scopes.
/// # Safety
/// Aligned writable layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_domains_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaDiscoveryConfig,
    domains: OpenIec61850ArenaNameScanConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(mut l) = layout(client) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(required) = domain_storage(l.bytes, config, domains) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if config.maximum_schema_bytes > client.maximum_pdu || !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    l.bytes = required.end;
    l.alignment = l
        .alignment
        .max(mem::align_of::<Plan>())
        .max(mem::align_of::<CallerMmsSchemaSlot<'_>>())
        .max(mem::align_of::<CallerNameListSlot>());
    unsafe {
        out.write(l);
    }
    0
}
/// Begin automatic domain/model observation on the original idle associated client.
/// Catalog and independent copied domain identities count toward whole-batch name budgets.
/// Reuse discovery_next/accept/inspect/name/type/end; scope indexes follow catalog order.
/// # Safety
/// Exclusive initialized region sized/aligned by discovery_domains_layout. Keep every byte
/// private and stable and serialize all calls until client deinit. No allocation or I/O.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_domains_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDiscoveryConfig,
    domains: OpenIec61850ArenaNameScanConfig,
) -> i32 {
    unsafe { domains_begin(arena, length, now_ms, deadline_ms, config, domains, false) }
}
/// Discover every domain, then its variable schemas and named-list definitions, in paired
/// scopes. Reserve two scopes per possible domain using discovery_domains_layout.
/// # Safety
/// Same caller storage, exclusive access and lifetime as discovery_domains_begin.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_domains_lists_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDiscoveryConfig,
    domains: OpenIec61850ArenaNameScanConfig,
) -> i32 {
    unsafe { domains_begin(arena, length, now_ms, deadline_ms, config, domains, true) }
}
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
unsafe fn domains_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDiscoveryConfig,
    domains: OpenIec61850ArenaNameScanConfig,
    lists: bool,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.names.is_some()
        || s.models.is_some()
        || s.directory.is_some()
        || s.download.is_some()
        || s.upload.is_some()
        || s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(required) = domain_storage(s.storage_end, config, domains) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < required.end
        || config.maximum_schema_bytes > s.maximum_pdu
        || !arena
            .addr()
            .is_multiple_of(mem::align_of::<Plan>().max(mem::align_of::<CallerMmsSchemaSlot<'_>>()))
        || deadline_ms > s.deadline
        || now_ms >= deadline_ms
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let plans = unsafe { arena.byte_add(required.model.plans).cast::<Plan>() };
    let q = OpenIec61850ArenaNameQuery {
        object_class: 0,
        scope: 1,
        domain: ptr::null(),
        domain_length: 0,
        has_continue_after: 0,
        continue_after: ptr::null(),
        continue_after_length: 0,
    };
    let Some(count) = domains
        .maximum_identifiers
        .checked_mul(if lists { 2 } else { 1 })
        .filter(|n| *n <= config.maximum_scopes)
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    for i in 0..count {
        let q = OpenIec61850ArenaNameQuery {
            object_class: if lists && i % 2 == 1 { 2 } else { 0 },
            ..q
        };
        let p = match unsafe { plan(arena, config, &required.model, i, q, deadline_ms, true) } {
            Ok(p) => p,
            Err(e) => return e,
        };
        unsafe {
            plans.add(i).write(p);
        }
    }
    let slots = unsafe { arena.byte_add(required.slots).cast::<CallerNameListSlot>() };
    for i in 0..domains.maximum_identifiers {
        unsafe {
            slots.add(i).write(CallerNameListSlot::EMPTY);
        }
    }
    let Some(domain_limits) = bounds(domains) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(catalog) = CallerNameListScan::new(
        ObjectClass::Domain,
        ObjectScope::VmdSpecific,
        domain_limits,
        deadline_ms,
        unsafe { slice::from_raw_parts_mut(slots, domains.maximum_identifiers) },
        unsafe {
            slice::from_raw_parts_mut(
                arena.cast::<u8>().add(required.bytes),
                domains.maximum_name_bytes,
            )
        },
    ) else {
        return FAILED;
    };
    let Ok(batch) = (if lists {
        CallerMmsDiscoveryBatch::discover_domains_with_lists
    } else {
        CallerMmsDiscoveryBatch::discover_domains
    })(
        catalog,
        unsafe { slice::from_raw_parts_mut(plans, count) },
        batch_limits(config),
    ) else {
        return FAILED;
    };
    s.models = Some(ModelDiscovery {
        batch,
        pending: None,
        highest_invoke: None,
        invoke_floor: None,
        model_revision: None,
        refresh_allowed: true,
        types: type_limits(config),
    });
    0
}
/// Bind distinct configured VMD/domain/association scopes to an idle original associated client.
/// Each query must use NamedVariable class zero and no initial marker. Domain text is copied.
/// Full scope preflight precedes model storage writes; no requests/I/O/allocation occur.
/// # Safety
/// Exclusive initialized enlarged region, aligned readable query array/text disjoint from
/// entire region. Keep all arena bytes private and fixed; serialize all calls until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDiscoveryConfig,
    scopes: *const OpenIec61850ArenaNameQuery,
    count: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.names.is_some()
        || s.models.is_some()
        || s.directory.is_some()
        || s.download.is_some()
        || s.upload.is_some()
        || s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(required) = storage(s.storage_end, config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(n) = count.checked_mul(mem::size_of::<OpenIec61850ArenaNameQuery>()) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if count == 0
        || count > config.maximum_scopes
        || length < required.end
        || config.maximum_schema_bytes > s.maximum_pdu
        || !arena
            .addr()
            .is_multiple_of(mem::align_of::<Plan>().max(mem::align_of::<CallerMmsSchemaSlot<'_>>()))
        || deadline_ms > s.deadline
        || now_ms >= deadline_ms
        || !valid_byte_range(scopes.cast(), n)
        || !scopes
            .addr()
            .is_multiple_of(mem::align_of::<OpenIec61850ArenaNameQuery>())
        || ranges_overlap(arena.cast(), length, scopes.cast(), n)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let scopes = unsafe { slice::from_raw_parts(scopes, count) };
    for (i, q) in scopes.iter().enumerate() {
        if !matches!(q.object_class, 0 | 2) || q.has_continue_after != 0 {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        let Some(request) = (unsafe { query(arena, length, *q, 256) }) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        if encode_get_name_list_request_into(0, request, s.item).is_err() {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        for previous in &scopes[..i] {
            if unsafe { query(arena, length, *previous, 256) }
                .map(|q| (q.object_scope, q.object_class))
                == Some((request.object_scope, request.object_class))
            {
                return OPENIEC61850_STATUS_INVALID_ARGUMENT;
            }
        }
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let plans = unsafe { arena.byte_add(required.plans).cast::<Plan>() };
    for (i, q) in scopes.iter().enumerate() {
        let p = match unsafe { plan(arena, config, &required, i, *q, deadline_ms, false) } {
            Ok(p) => p,
            Err(e) => return e,
        };
        unsafe {
            plans.add(i).write(p);
        }
    }
    let Ok(batch) = CallerMmsDiscoveryBatch::new(
        unsafe { slice::from_raw_parts_mut(plans, count) },
        deadline_ms,
        batch_limits(config),
    ) else {
        return FAILED;
    };
    s.models = Some(ModelDiscovery {
        batch,
        pending: None,
        highest_invoke: None,
        invoke_floor: None,
        model_revision: None,
        refresh_allowed: true,
        types: type_limits(config),
    });
    0
}
/// Queue the current directory/schema step with explicit ID and original batch deadline.
/// Admission failure preserves pending ownership/history; no I/O or replay.
/// # Safety
/// Exclusive original client/model lease, aligned writable progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaDiscoveryProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let Some(m) = &mut s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !m.refresh_allowed || m.invoke_floor.is_some_and(|floor| id <= floor) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if m.batch
        .queue_step::<Infallible>(&mut s.runner, &mut m.pending, id, now_ms)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    m.highest_invoke = Some(m.highest_invoke.map_or(id, |previous| previous.max(id)));
    unsafe {
        out.write(progress(m));
    }
    0
}
/// Accept only the owned step after shared per-scope/whole-batch preflight. Failure retains
/// history, ID and DATA. Correlated negatives use take_negative, discarding unfinished batch.
/// # Safety
/// Exclusive original client/model lease, aligned writable progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDiscoveryProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data
        || matches!(
            s.runner.runner().received_payload().and_then(|p| p.first()),
            Some(0xa2 | 0xa4)
        )
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(m) = &mut s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if m.batch
        .accept_step::<Infallible>(&mut s.runner, &mut m.pending, now_ms)
        .is_err()
    {
        return FAILED;
    }
    s.awaiting_data = false;
    unsafe {
        out.write(progress(m));
    }
    0
}
/// Inspect aggregate accounting without publishing partial names or schemas.
/// # Safety
/// Exclusive live original client/model lease, aligned output disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaDiscoveryProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(m) = &s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(m));
    }
    0
}
/// Return variable count for one scope only after whole-batch completion.
/// # Safety
/// Exclusive live client/model lease and aligned writable count disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_variable_count(
    arena: *mut c_void,
    length: usize,
    scope: usize,
    out: *mut usize,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(m) = &s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(n) = m.batch.variable_count(scope) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(n);
    }
    0
}
/// Copy one complete observed variable's exact scoped MMS identity. Capacity refusal writes
/// only identity lengths/scope, with NULL pointers; success retains the whole observation.
/// # Safety
/// Exclusive live client/model lease and aligned mutually disjoint writable identity/blob
/// extents disjoint from entire region. NULL blob only with zero capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_name(
    arena: *mut c_void,
    length: usize,
    scope: usize,
    index: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaListName,
) -> i32 {
    if !output(arena, length, out)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaListName>(),
            bytes,
            capacity,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(m) = &s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(name) = m
        .batch
        .variable(scope, index)
        .ok()
        .map(|v| v.name)
        .or_else(|| m.batch.named_list(scope, index).map(|(n, _)| n))
    else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let (kind, domain, item) = match name {
        ObjectName::VmdSpecific(v) => (1, &[][..], v),
        ObjectName::DomainSpecific { domain_id, item_id } => (2, domain_id, item_id),
        ObjectName::AssociationSpecific(v) => (3, &[][..], v),
    };
    let mut meta = OpenIec61850ArenaListName {
        scope: kind,
        domain: ptr::null(),
        domain_length: domain.len(),
        item: ptr::null(),
        item_length: item.len(),
    };
    if domain.len() + item.len() > capacity {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if !domain.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(domain.as_ptr(), bytes, domain.len());
        }
        meta.domain = bytes;
    }
    if !item.is_empty() {
        let dest = unsafe { bytes.add(domain.len()) };
        unsafe {
            ptr::copy_nonoverlapping(item.as_ptr(), dest, item.len());
        }
        meta.item = dest;
    }
    unsafe {
        out.write(meta);
    }
    0
}
/// Copy a complete observation's scope identity, including domains with zero variables.
/// Uses ListName with empty item; capacity refusal writes only lengths/scope and NULL pointers.
/// # Safety
/// Exclusive live client/model lease; aligned writable output and blob mutually disjoint
/// and disjoint from the entire client region. NULL blob only with zero capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_scope(
    arena: *mut c_void,
    length: usize,
    index: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaListName,
) -> i32 {
    if !output(arena, length, out)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaListName>(),
            bytes,
            capacity,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(m) = &s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if m.batch.state() != CallerMmsDiscoveryState::Complete {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(scope) = m.batch.scope(index) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let (kind, domain) = match scope {
        ObjectScope::VmdSpecific => (1, &[][..]),
        ObjectScope::DomainSpecific(v) => (2, v),
        ObjectScope::AssociationSpecific => (3, &[][..]),
    };
    let mut meta = OpenIec61850ArenaListName {
        scope: kind,
        domain: ptr::null(),
        domain_length: domain.len(),
        item: ptr::null(),
        item_length: 0,
    };
    if domain.len() > capacity {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if !domain.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(domain.as_ptr(), bytes, domain.len());
        }
        meta.domain = bytes;
    }
    unsafe {
        out.write(meta);
    }
    0
}
unsafe fn publish(
    attrs: BorrowedVariableAttributes<'_>,
    limits: TypeLimits,
    nodes: *mut OpenIec61850ArenaTypeNode,
    node_capacity: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaTypeInfo,
) -> i32 {
    let mut meta = OpenIec61850ArenaTypeInfo {
        invoke_id: 0,
        deletable: u32::from(attrs.deletable),
        ..Default::default()
    };
    if walk_type(
        attrs.description,
        None,
        usize::MAX,
        1,
        limits,
        &mut meta,
        &mut |_, _, _| Ok(()),
    )
    .is_err()
    {
        return FAILED;
    }
    if meta.nodes > node_capacity || meta.bytes > capacity {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if unsafe { copy_tree(attrs.description, limits, nodes, bytes) }.is_err() {
        return FAILED;
    }
    unsafe {
        out.write(meta);
    }
    0
}
/// Copy one retained resolved schema using the common native preorder tree representation.
/// invoke_id is zero for this complete observation; retries/copies never change observation progress.
/// No CDC, IEC FC or atomic peer snapshot is inferred from MMS names/types.
/// # Safety
/// Exclusive live client/model lease and aligned mutually disjoint writable extents
/// disjoint from entire region; NULL only for zero-capacity node/blob arrays.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_type(
    arena: *mut c_void,
    length: usize,
    scope: usize,
    index: usize,
    nodes: *mut OpenIec61850ArenaTypeNode,
    node_capacity: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaTypeInfo,
) -> i32 {
    if !valid_outputs(arena, length, nodes, node_capacity, bytes, capacity, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(m) = &s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok(v) = m.batch.variable(scope, index) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        publish(
            v.attributes,
            m.types,
            nodes,
            node_capacity,
            bytes,
            capacity,
            out,
        )
    }
}
/// Cancel only the owned pending step, then release model/history lease without scrubbing.
/// Independent requests remain pending; unavailable cancellation requires client deinit.
/// # Safety
/// Exclusive original live client/model lease; copied application results remain independent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_end(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(m) = &s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if let Some(id) = m.pending
        && s.runner.pending_operation(id).is_some()
        && s.runner.cancel::<Infallible>(id).is_err()
    {
        return FAILED;
    }
    s.models = None;
    0
}

/// Copy a completed named-list attributes response, preserving member order and selections.
/// A short buffer receives only the required size. Use discovery_name for the list identity.
/// # Safety
/// Exclusive original lease with mutually disjoint writable outputs outside the arena.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_list_attributes(
    arena: *mut c_void,
    length: usize,
    scope: usize,
    index: usize,
    bytes: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    if !output(arena, length, required)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(required.cast(), mem::size_of::<usize>(), bytes, capacity)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some((_, pdu)) = s
        .models
        .as_ref()
        .and_then(|m| m.batch.named_list(scope, index))
    else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        required.write(pdu.len());
    }
    if capacity < pdu.len() {
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    unsafe {
        ptr::copy_nonoverlapping(pdu.as_ptr(), bytes, pdu.len());
    }
    0
}
