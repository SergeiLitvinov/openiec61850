//! Version-checked retained-list projections through the original model/LCB snapshot engines.
pub(super) mod control_binding;
use super::{journal, model_state};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaListName,
    OpenIec61850ArenaLogSnapshot, OpenIec61850Bytes,
    arena_server::{log_control, reports::outbox::snapshots},
};
pub use control_binding::*;
use core::{ffi::c_void, ptr, slice};
use openiec61850_mms::{
    server::{CallerMmsLogSnapshot, CallerNamedListIdentity},
    variable_access::ObjectName,
};
/// Local versioned definition identity; not authentication, a wire object or IEC ConfRev.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaNamedListIdentity {
    /// Nonzero caller registry namespace/epoch; never reused for freshly initialized model storage.
    pub namespace: u64,
    /// Original retained slot position.
    pub slot: usize,
    /// Original nonwrapping definition generation.
    pub generation: u64,
}
impl From<OpenIec61850ArenaNamedListIdentity> for CallerNamedListIdentity {
    fn from(value: OpenIec61850ArenaNamedListIdentity) -> Self {
        Self {
            namespace: value.namespace,
            slot: value.slot,
            generation: value.generation,
        }
    }
}
/// Complete retained DataSet payload, in original member order.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaDataSetPayload {
    /// Complete length of consecutive MMS Data values.
    pub bytes: usize,
    /// Number of top-level values in the payload.
    pub count: usize,
}

/// Copy a version-checked snapshot of a retained DataSet as consecutive MMS Data values.
/// Uses the original member order and AlternateAccess. The existing snapshot workspace supplies
/// projection limits and staging buffers. BUFFER_TOO_SMALL writes only the result record.
/// Other errors preserve both outputs. The caller authorizes the destination and supplies any
/// GOOSE control identity, timestamp and state-change policy separately.
/// # Safety
/// Exclusive live model and snapshot workspace, mutually disjoint from the entire output and
/// the aligned writable result. Both owners must stay at their original address and length.
/// Serialized calls with no reentry. Null output is allowed with zero capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_copy_named_dataset_payload(
    model: *mut c_void,
    model_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    identity: OpenIec61850ArenaNamedListIdentity,
    association: u64,
    output: *mut u8,
    capacity: usize,
    result: *mut OpenIec61850ArenaDataSetPayload,
) -> i32 {
    let regions = [
        (model, model_length),
        (workspace, workspace_length),
        (output.cast(), capacity),
    ];
    if !snapshots::regions_valid(&regions) || !snapshots::array(&regions, result, 1) {
        return ARGUMENT;
    }
    let output = if capacity == 0 {
        &mut []
    } else {
        unsafe { slice::from_raw_parts_mut(output, capacity) }
    };
    match unsafe {
        copy_named_payload(
            model,
            model_length,
            workspace,
            workspace_length,
            identity,
            association,
            output,
        )
    } {
        Ok(payload) => {
            unsafe { result.write(payload) };
            if capacity < payload.bytes {
                crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL
            } else {
                0
            }
        }
        Err(status) => status,
    }
}

// Every owner and the output are already preflighted and mutually disjoint.
unsafe fn copy_named_payload(
    model: *mut c_void,
    model_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    identity: OpenIec61850ArenaNamedListIdentity,
    association: u64,
    output: &mut [u8],
) -> Result<OpenIec61850ArenaDataSetPayload, i32> {
    let Some(state) = (unsafe { model_state(model, model_length) }) else {
        return Err(STATE);
    };
    let Ok(dataset) = state.lists.bind(identity.into(), association) else {
        return Err(STATE);
    };
    unsafe {
        snapshots::with_named_log_members(
            workspace,
            workspace_length,
            dataset,
            |members, limits, values| {
                state
                    .model
                    .snapshot_data_into(members, limits, values, output)
                    .map(|bytes| OpenIec61850ArenaDataSetPayload {
                        bytes,
                        count: members.len(),
                    })
                    .map_err(|_| RESOURCE)
            },
        )?
    }
}

/// Source and time inputs for direct preparation from a live retained DataSet.
#[cfg(feature = "caller-goose")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaGooseDataSet {
    /// Original snapshot scratch arena.
    pub workspace: *mut c_void,
    /// Exact original snapshot extent.
    pub workspace_length: usize,
    /// Versioned DataSet identity from the original model.
    pub identity: OpenIec61850ArenaNamedListIdentity,
    /// Trusted local list visibility identity.
    pub association: u64,
    /// Candidate state-change UTC. Retransmissions use the accepted UTC.
    pub timestamp: [u8; 8],
}

#[cfg(feature = "caller-goose")]
fn goose_source(
    model: *mut c_void,
    model_length: usize,
    identity: OpenIec61850ArenaNamedListIdentity,
    association: u64,
) -> crate::caller_goose::retained::ModelSource {
    crate::caller_goose::retained::ModelSource {
        model_address: model.addr(),
        model_length,
        identity: identity.into(),
        association,
    }
}

/// Pin a fresh retained GOOSE publisher to the original model and versioned DataSet.
/// The application selects an authorized control and destination. The same binding can be
/// repeated. A different source or a publisher with previously issued tickets refuses.
/// Reinitialize the publisher to change its binding. Bound publishers require model preparation.
/// # Safety
/// Live exclusive retained GOOSE and model arenas, mutually disjoint and stable. Serialize
/// operations and use a unique model namespace on every fresh model initialization.
#[cfg(feature = "caller-goose")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_bind_goose_dataset(
    model: *mut c_void,
    model_length: usize,
    goose: *mut c_void,
    goose_length: usize,
    identity: OpenIec61850ArenaNamedListIdentity,
    association: u64,
) -> i32 {
    if !snapshots::regions_valid(&[(model, model_length), (goose, goose_length)]) {
        return ARGUMENT;
    }
    let Some(state) = (unsafe { model_state(model, model_length) }) else {
        return STATE;
    };
    if state.lists.bind(identity.into(), association).is_err() {
        return STATE;
    }
    let source = goose_source(model, model_length, identity, association);
    unsafe { crate::caller_goose::retained::bind_source(goose, goose_length, source) }
        .err()
        .unwrap_or(0)
}

/// Resolve a frame plan's exact domain-specific DataSet in the installed model. Atomically pin
/// its current generation and the frame engineering. The caller chooses the authorized plan and
/// association. The returned identity can be used for subsequent model preparations. A refusal
/// preserves both publisher bindings and the result. The plan may be released after binding.
/// # Safety
/// Live exclusive model and retained publisher over its complete bound-frame extent. The immutable
/// plan and aligned writable result must be disjoint from both owners and from each other.
/// Keep both owners at their original addresses and serialize every call.
#[cfg(feature = "caller-goose")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_bind_goose_frame_plan(
    model: *mut c_void,
    model_length: usize,
    goose: *mut c_void,
    goose_length: usize,
    plan: *const crate::OpenIec61850GooseFramePlan,
    association: u64,
    out: *mut OpenIec61850ArenaNamedListIdentity,
) -> i32 {
    let owners = [(model, model_length), (goose, goose_length)];
    if !snapshots::regions_valid(&owners) || !snapshots::array(&owners, plan, 1) {
        return ARGUMENT;
    }
    let regions = [
        owners[0],
        owners[1],
        (
            plan.cast_mut().cast(),
            core::mem::size_of::<crate::OpenIec61850GooseFramePlan>(),
        ),
    ];
    if !snapshots::array(&regions, out, 1) {
        return ARGUMENT;
    }
    let descriptor = unsafe { &*plan };
    let Some(reference) = descriptor
        .data_set
        .get(..usize::from(descriptor.reference_lengths[1]))
    else {
        return ARGUMENT;
    };
    let Ok(reference) = core::str::from_utf8(reference) else {
        return ARGUMENT;
    };
    let Some((domain, item)) = reference.split_once('/') else {
        return ARGUMENT;
    };
    if domain.is_empty() || item.is_empty() || item.contains('/') {
        return ARGUMENT;
    }
    let Some(state) = (unsafe { model_state(model, model_length) }) else {
        return STATE;
    };
    let maximum = state.config.maximum_identifier_bytes;
    if domain.len() > maximum || item.len() > maximum {
        return ARGUMENT;
    }
    let name = ObjectName::DomainSpecific {
        domain_id: domain.as_bytes(),
        item_id: item.as_bytes(),
    };
    let Ok(identity) = state.lists.identity(name, association) else {
        return STATE;
    };
    let result = OpenIec61850ArenaNamedListIdentity {
        namespace: identity.namespace,
        slot: identity.slot,
        generation: identity.generation,
    };
    let source = goose_source(model, model_length, result, association);
    if let Err(status) = unsafe {
        crate::caller_goose::retained::bind_plan_and_source(goose, goose_length, plan, source)
    } {
        return status;
    }
    unsafe { out.write(result) };
    0
}

/// Prepare a retained GOOSE ticket directly from a live model DataSet. A pending ticket is
/// returned before reading the model or workspace, preserving the originally sampled payload.
/// A bound publisher first checks that the request matches its pinned model and DataSet.
/// For a new ticket, stale DataSet identities and projection failures preserve accepted state
/// and the result. Scratch may change. The application authorizes the control and destination.
/// # Safety
/// Live initialized exclusive retained GOOSE, model and snapshot arenas, pairwise disjoint
/// and at their original address and extent. Aligned result outside all regions. Serialized calls.
#[cfg(feature = "caller-goose")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_prepare_goose_dataset(
    model: *mut c_void,
    model_length: usize,
    goose: *mut c_void,
    goose_length: usize,
    now_ms: u64,
    manual_ttl_ms: u32,
    source: OpenIec61850ArenaGooseDataSet,
    result: *mut crate::OpenIec61850GooseArenaResult,
) -> i32 {
    let regions = [
        (model, model_length),
        (goose, goose_length),
        (source.workspace, source.workspace_length),
    ];
    if !snapshots::regions_valid(&regions) || !snapshots::array(&regions, result, 1) {
        return ARGUMENT;
    }
    let binding = goose_source(model, model_length, source.identity, source.association);
    if let Err(status) =
        unsafe { crate::caller_goose::retained::check_source(goose, goose_length, Some(binding)) }
    {
        return status;
    }
    unsafe {
        crate::caller_goose::retained::prepare_with(
            goose,
            goose_length,
            now_ms,
            manual_ttl_ms,
            source.timestamp,
            result,
            |output| {
                let payload = copy_named_payload(
                    model,
                    model_length,
                    source.workspace,
                    source.workspace_length,
                    source.identity,
                    source.association,
                    output,
                )?;
                if payload.bytes > output.len() {
                    return Err(RESOURCE);
                }
                Ok((
                    payload.bytes,
                    u32::try_from(payload.count).map_err(|_| RESOURCE)?,
                ))
            },
        )
    }
}
/// Named periodic projection using the original retained definition instead of external members.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaNamedLogSnapshot {
    /// Exact previously captured definition identity, checked on every poll.
    pub identity: OpenIec61850ArenaNamedListIdentity,
    /// Trusted visibility identity for association-specific definitions; not authentication.
    pub association: u64,
    /// Original workspace/journal/record. Members/count are ignored: the retained list supplies them.
    pub snapshot: OpenIec61850ArenaLogSnapshot,
}
/// Install a nonzero local namespace once (idempotent for the same value). Preserve it on model
/// lifetime; use a new unique namespace after fresh initialization. No wire definition changes.
/// # Safety
/// Original exclusive live model region; externally quiescent with dispatch/publication/cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_named_list_namespace(
    arena: *mut c_void,
    length: usize,
    namespace: u64,
) -> i32 {
    if namespace == 0 {
        return ARGUMENT;
    }
    let Some(state) = (unsafe { model_state(arena, length) }) else {
        return STATE;
    };
    state.lists.enable_bindings(namespace).map_or(STATE, |()| 0)
}
/// Capture a visible definition identity. Deletion/redefinition of the same name invalidates it.
/// Identity/association visibility never replaces remote access policy or destination ownership.
/// # Safety
/// Exclusive original model; immutable name spans and writable aligned output outside its full
/// extent. Serialized calls; output is preserved on refusal. Scope follows ArenaListName 1/2/3.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_named_list_identity(
    arena: *mut c_void,
    length: usize,
    name: OpenIec61850ArenaListName,
    association: u64,
    out: *mut OpenIec61850ArenaNamedListIdentity,
) -> i32 {
    let regions = [(arena, length)];
    if !snapshots::array(&regions, out, 1)
        || !(1..=3).contains(&name.scope)
        || (name.scope != 2 && (name.domain_length != 0 || !name.domain.is_null()))
    {
        return ARGUMENT;
    }
    let Some(state) = (unsafe { model_state(arena, length) }) else {
        return STATE;
    };
    let maximum = state.config.maximum_identifier_bytes;
    let Some(item) = super::input(
        arena,
        length,
        OpenIec61850Bytes {
            data: name.item,
            length: name.item_length,
        },
        maximum,
    ) else {
        return ARGUMENT;
    };
    let Some(domain) = super::input(
        arena,
        length,
        OpenIec61850Bytes {
            data: name.domain,
            length: name.domain_length,
        },
        maximum,
    ) else {
        return ARGUMENT;
    };
    if item.is_empty() || (name.scope == 2 && domain.is_empty()) {
        return ARGUMENT;
    }
    let name = match name.scope {
        1 => ObjectName::VmdSpecific(item),
        2 => ObjectName::DomainSpecific {
            domain_id: domain,
            item_id: item,
        },
        _ => ObjectName::AssociationSpecific(item),
    };
    let Ok(identity) = state.lists.identity(name, association) else {
        return STATE;
    };
    unsafe {
        out.write(OpenIec61850ArenaNamedListIdentity {
            namespace: identity.namespace,
            slot: identity.slot,
            generation: identity.generation,
        });
    }
    0
}
/// Poll an original LCB using the exact retained dataset's copied member order/AlternateAccess.
/// A stale namespace, deleted/reused generation or invisible AA list refuses before control time,
/// history or counters change. The snapshot workspace supplies fixed member/value capacity; no
/// external member plan is read. Record labels/time/key remain explicit. Success writes idle/one;
/// errors preserve output and retained owners. No allocation, driver I/O or synthetic Write.
/// This trusted local operation requires external process authorization and log/dataset binding.
/// # Safety
/// Original live exclusive model/control/workspace/journal complete regions, pairwise disjoint.
/// Record spans and aligned output are external to every full region. Serialized calls; no
/// application views/reentry. The model namespace must be unique for freshly initialized storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_control_poll_named_snapshot(
    model: *mut c_void,
    model_length: usize,
    log: *mut c_void,
    log_length: usize,
    now: u64,
    input: OpenIec61850ArenaNamedLogSnapshot,
    out: *mut u32,
) -> i32 {
    let snapshot = input.snapshot;
    let j = snapshot.journal;
    let regions = [
        (model, model_length),
        (log, log_length),
        (snapshot.arena, snapshot.length),
        (j.arena, j.length),
    ];
    if !snapshots::regions_valid(&regions) || !snapshots::array(&regions, out, 1) {
        return ARGUMENT;
    }
    let Some(state) = (unsafe { model_state(model, model_length) }) else {
        return STATE;
    };
    let Ok(dataset) = state.lists.bind(input.identity.into(), input.association) else {
        return STATE;
    };
    let control = match unsafe { log_control::control(log, log_length) } {
        Ok(c) => c,
        Err(e) => return e,
    };
    let Some(store) = (unsafe { journal::state(j.arena, j.length) }) else {
        return STATE;
    };
    if !journal::valid_record(&regions, store.config, j.record) {
        return ARGUMENT;
    }
    let Some(prepared) = (unsafe { store.prepare(j.record, j.read) }) else {
        return ARGUMENT;
    };
    let Some(record) = prepared.record else {
        return ARGUMENT;
    };
    let result = unsafe {
        snapshots::with_named_log_members(
            snapshot.arena,
            snapshot.length,
            dataset,
            |members, projection, values| {
                control
                    .poll_snapshot(
                        now,
                        &state.model,
                        prepared.store,
                        CallerMmsLogSnapshot {
                            members,
                            projection,
                            values,
                            record,
                        },
                    )
                    .map_err(|_| RESOURCE)
            },
        )
    };
    match result {
        Ok(Ok(committed)) => {
            unsafe {
                ptr::write(out, u32::from(committed));
            }
            0
        }
        Ok(Err(error)) | Err(error) => error,
    }
}
