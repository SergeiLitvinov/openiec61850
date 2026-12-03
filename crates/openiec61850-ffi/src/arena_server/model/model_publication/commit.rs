//! Original region overlap preflight and immutable protocol/producer leases.
use super::{ARGUMENT, OpenIec61850ArenaModelVersion, STATE, c_void, mem, model_state, output};
use crate::{
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaEngineeringSource,
    OpenIec61850ArenaModelPolicy,
    arena_server::{
        brcb_history, engineering, log_control,
        model::lcb_group::Slots,
        rcb,
        reports::outbox::{read_queue, snapshots},
    },
};
use core::{mem::MaybeUninit, slice};
use openiec61850_mms::{runner::CallerMmsEngineeringLease, server::CallerMmsModelConsumer};
type Region = (*mut c_void, usize);
pub(in crate::arena_server::model) trait PublicationGuard {
    /// Original owners only; called before borrowing model/source/consumer internals.
    unsafe fn prepare(
        &mut self,
        _regions: &[Region],
        _model: Region,
        _request: OpenIec61850ArenaModelPublication,
    ) -> Result<(), i32> {
        Ok(())
    }
    /// Candidate and current registry borrowed read-only; no raw model loans permitted here.
    fn candidate(
        &mut self,
        _model: &openiec61850_mms::server::CallerMmsModel<'_, '_, '_, '_>,
        _lists: &openiec61850_mms::server::CallerNamedListRegistry<'_, '_>,
        _limits: openiec61850_mms::server::CallerMmsReadLimits,
    ) -> Result<(), i32> {
        Ok(())
    }
    /// Infallible replacement publication after model success and after consumer loans end.
    fn committed(&mut self, _version: openiec61850_mms::server::CallerMmsModelVersion) {}
}
impl PublicationGuard for () {}

/// Original producer/queue region held immutably for native model publication.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaModelConsumer {
    /// 1 native RCB runtime, 2 LogControl, 3 report outbox, 4 disabled/empty BRCB history,
    /// 5 explicitly preserved disabled BRCB history. Kind 5 keeps original records, source
    /// proofs and resume/control state; it never permits capture from a changed source.
    pub kind: u32,
    /// Exact original initialized producer/queue region, disjoint from every other owner.
    pub arena: *mut c_void,
    /// Complete original region extent.
    pub length: usize,
}
/// Transient owners and expected model lineage for one synchronous publication.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaModelPublication {
    /// Exact local model namespace observed while preparing the candidate.
    pub expected_namespace: u64,
    /// Exact local live generation observed while preparing the candidate.
    pub expected_generation: u64,
    /// Original affected connected server sources, external to all used regions/inputs/output.
    pub sources: *const OpenIec61850ArenaEngineeringSource,
    /// 1..64 distinct original connections; the application supplies the complete affected set.
    pub source_count: usize,
    /// Original affected producers/queues, external and disjoint from all other used spans.
    pub consumers: *const OpenIec61850ArenaModelConsumer,
    /// 0..64 distinct producers/queues. No active work is implicitly discarded.
    pub consumer_count: usize,
    /// Zero rejects experimental branch datasets; one admits the documented ordered Structure
    /// profile when validating every retained definition against the complete candidate model.
    pub allow_branch_structure: u32,
}
/// Publish the copied inactive row bank through the shared guarded Rust model transaction.
/// Rechecks expected lineage, every retained dataset's candidate projection, original healthy
/// locally drained sources and disabled/empty original consumers before swapping rows. Named
/// list identities/definitions, scratch and ownership remain in their original storage. The
/// candidate's names/schemas/values and retired rows stay inside the same complete arena;
/// ordinary model_deinit releases both banks. No caller pointer is retained by this call.
/// Application source mapping/completeness, other producers, device/kernel/peer drain and
/// rebuilding dependent CO/SGCB/RCB/LCB/SCL engineering before resuming remain mandatory.
/// No I/O, allocator, callback, history purge or saved-reply discard occurs. Failure preserves
/// live/staged models, lists, producer state and output; successful commit consumes the stage.
/// # Safety
/// Exclusive original model and all declared live serialized owner regions; valid aligned
/// immutable arrays and writable aligned output. All used arrays, full regions and output
/// are mutually disjoint. No concurrent dispatch, reentry or outstanding borrowed views.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "validate every region before borrowing owners and retain all original leases through the single commit boundary"
)]
pub unsafe extern "C" fn openiec61850_arena_model_publication_commit(
    arena: *mut c_void,
    length: usize,
    now: u64,
    request: OpenIec61850ArenaModelPublication,
    out: *mut OpenIec61850ArenaModelVersion,
) -> i32 {
    unsafe { commit_guarded(arena, length, now, request, out, &[], &mut ()) }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one guarded original model publication keeps every preflight before the only row swap"
)]
pub(in crate::arena_server::model) unsafe fn commit_guarded(
    arena: *mut c_void,
    length: usize,
    now: u64,
    request: OpenIec61850ArenaModelPublication,
    out: *mut OpenIec61850ArenaModelVersion,
    extra: &[Region],
    guard: &mut impl PublicationGuard,
) -> i32 {
    if !output(arena, length, out) || request.allow_branch_structure > 1 {
        return ARGUMENT;
    }
    if request.source_count == 0 || request.source_count > 64 || request.consumer_count > 64 {
        return RESOURCE;
    }
    let initial = [
        (arena, length),
        (out.cast(), mem::size_of::<OpenIec61850ArenaModelVersion>()),
    ];
    if !snapshots::array(&initial, request.sources, request.source_count)
        || !snapshots::array(&initial, request.consumers, request.consumer_count)
    {
        return ARGUMENT;
    }
    if extra.len() > 2 {
        return RESOURCE;
    }
    let mut regions = [(core::ptr::null_mut(), 0); 134];
    regions[..2].copy_from_slice(&initial);
    regions[2] = (
        request.sources.cast_mut().cast(),
        request.source_count * mem::size_of::<OpenIec61850ArenaEngineeringSource>(),
    );
    regions[3] = (
        request.consumers.cast_mut().cast(),
        request.consumer_count * mem::size_of::<OpenIec61850ArenaModelConsumer>(),
    );
    // Reject descriptor/output aliases before reading either descriptor array, not just
    // before owner borrows: differently typed overlapping arrays may contain padding.
    regions[4..4 + extra.len()].copy_from_slice(extra);
    if !snapshots::regions_valid(&regions[..4 + extra.len()]) {
        return ARGUMENT;
    }
    let sources = unsafe { slice::from_raw_parts(request.sources, request.source_count) };
    let consumers = if request.consumer_count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(request.consumers, request.consumer_count) }
    };
    for (index, (owner, extent)) in sources
        .iter()
        .map(|s| (s.arena, s.length))
        .chain(consumers.iter().map(|c| (c.arena, c.length)))
        .enumerate()
    {
        if !snapshots::array(&[], owner.cast::<u8>(), extent) {
            return ARGUMENT;
        }
        regions[4 + extra.len() + index] = (owner, extent);
    }
    let used = 4 + extra.len() + sources.len() + consumers.len();
    if !snapshots::regions_valid(&regions[..used]) {
        return ARGUMENT;
    }
    if let Err(error) = unsafe { guard.prepare(&regions[..used], (arena, length), request) } {
        return error;
    }
    let mut lease_storage: [MaybeUninit<CallerMmsEngineeringLease<'_, 'static, 'static>>; 64] =
        [const { MaybeUninit::uninit() }; 64];
    let mut leases = Slots::new(&mut lease_storage);
    for source in sources {
        match unsafe { engineering::lease(source.arena, source.length, now) } {
            Ok(lease) => leases.push(lease),
            Err(error) => return error,
        }
    }
    let mut consumer_storage: [MaybeUninit<CallerMmsModelConsumer<'_, 'static, 'static, 'static>>;
        64] = [const { MaybeUninit::uninit() }; 64];
    let mut original = Slots::new(&mut consumer_storage);
    for consumer in consumers {
        let value = match consumer.kind {
            1 => match unsafe { rcb::read_runtime(consumer.arena, consumer.length) } {
                Ok(runtime) => CallerMmsModelConsumer::Report(runtime),
                Err(error) => return error,
            },
            2 => match unsafe { log_control::read_control(consumer.arena, consumer.length) } {
                Ok(control) => CallerMmsModelConsumer::Log(control),
                Err(error) => return error,
            },
            3 => match unsafe { read_queue(consumer.arena, consumer.length) } {
                Some(queue) => CallerMmsModelConsumer::Outbox(queue),
                None => return STATE,
            },
            4 | 5 => {
                let Some(history) = (unsafe {
                    brcb_history::read_runtime(crate::OpenIec61850ArenaBrcbHistoryRef {
                        arena: consumer.arena,
                        length: consumer.length,
                    })
                }) else {
                    return STATE;
                };
                if consumer.kind == 4 {
                    CallerMmsModelConsumer::Buffered(history)
                } else {
                    CallerMmsModelConsumer::RetainedBuffered(history)
                }
            }
            _ => return ARGUMENT,
        };
        original.push(value);
    }
    let Some(s) = (unsafe { model_state(arena, length) }) else {
        return STATE;
    };
    let Some(version) = s.model.version() else {
        return STATE;
    };
    if version.namespace != request.expected_namespace
        || version.generation != request.expected_generation
    {
        return STATE;
    }
    let limits = s
        .data_service_limits(
            OpenIec61850ArenaModelPolicy {
                selection_policy: request.allow_branch_structure,
                ..OpenIec61850ArenaModelPolicy::default()
            },
            s.config.maximum_pdu,
            openiec61850_mms::journal::JournalLimits::default(),
        )
        .read;
    let Some(publication) = &mut s.publication else {
        return STATE;
    };
    if !publication.ready {
        return STATE;
    }
    let Some(candidate) = &mut publication.candidate else {
        return STATE;
    };
    for slot in 0..s.config.maximum_lists {
        let Ok(definition) = s.lists.definition_at(slot) else {
            return STATE;
        };
        if let Some(definition) = definition
            && candidate
                .measure_read_response(0, definition.definition.variables, limits)
                .is_err()
        {
            return STATE;
        }
    }
    if let Err(error) = guard.candidate(candidate, &s.lists, limits) {
        return error;
    }
    let Ok(published) = s
        .model
        .publish_drained(candidate, leases.as_mut(), original.as_mut(), 64)
    else {
        return STATE;
    };
    publication.active_tail = !publication.active_tail;
    publication.ready = false;
    s.directory.fill(0);
    drop(original);
    guard.committed(published);
    unsafe {
        out.write(OpenIec61850ArenaModelVersion {
            namespace: published.namespace,
            generation: published.generation,
            staged: 0,
            staged_variables: 0,
        });
    }
    0
}
