//! Move-only cross-client handoffs in one explicit application clock domain.
use super::{
    LogQueryCheckpoint, LogQueryOutcome, LogQueryRecoveryState, LogQueryResumeError,
    MonotonicClock, OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_OPERATION_FAILED, OpenIec61850Bytes, OpenIec61850IedClient,
    OpenIec61850LogCursor, OpenIec61850LogEntryQuery, OpenIec61850LogHistoryInput,
    OpenIec61850LogQueryInput, OpenIec61850LogQuerySelectors, OperationContext, PendingLog,
    Traversal, boundary, check_out, handle, mem, output, ranges_overlap, source,
};
use crate::application::runtime::ApplicationClock;
use openiec61850_mms::journal::{JournalName, JournalStart, JournalStop};
use std::ffi::c_void;

pub(super) struct ClockKey {
    callback: unsafe extern "C" fn(*mut c_void) -> u64,
    context: *mut c_void,
}
pub(super) fn clock_key(clock: &ApplicationClock) -> Result<ClockKey, i32> {
    match clock {
        ApplicationClock::External {
            callback, context, ..
        } => Ok(ClockKey {
            callback: *callback,
            context: *context,
        }),
        ApplicationClock::System(_) => Err(OPENIEC61850_STATUS_INVALID_STATE),
    }
}
impl ClockKey {
    fn matches(&self, other: &Self) -> bool {
        self.context == other.context && std::ptr::fn_addr_eq(self.callback, other.callback)
    }
}
/// Owns private journal prefix/cycle context and original accounting across client destruction.
/// No payload getter/Clone; successful resume consumes it once. Destroy with log_resume_destroy.
/// The external clock domain must remain the same across clients: callback and context identity
/// are checked, with an observed-time floor. These guards do not authenticate a supplied clock.
pub struct OpenIec61850LogResumeState {
    state: LogQueryRecoveryState,
    maximum: usize,
    clock: ClockKey,
    last_now_ms: u64,
    assessment: Option<openiec61850_mms::ied::logs::LogHistoryAssessment>,
}
/// Move retained data to a detached state after supported transport failure or explicit suspension.
/// No additional transport send occurs. Unqualified resumed events cannot transfer; refused
/// native handoffs restore their unique owner. Validate out before any mutation.
/// Explicit suspension ends pending execution synchronously, without another completion event.
/// # Safety
/// Exclusive live client; writable aligned out disjoint from its allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_log_resume(
    client: *mut OpenIec61850IedClient,
    maximum_context_bytes: usize,
    out: *mut *mut OpenIec61850LogResumeState,
) -> i32 {
    boundary(|| {
        check_out(client, out)?;
        source::context_bound(maximum_context_bytes)?;
        let client = unsafe { handle(client)? };
        let clock = clock_key(&client.clock)?;
        let query = client
            .log_query
            .as_mut()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        if !query.recoverable {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let end = query.recovery()?.deadline_ms;
        let now = client.clock.now_ms();
        let context = OperationContext::new(end, &client.clock, client.cancellation.as_ref());
        let traversal = query
            .traversal
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let result = match traversal {
            Traversal::Initial(mut q) => {
                let result = q.take_recovery(&mut client.client, context, now);
                query.traversal = Some(Traversal::Initial(q));
                result
            }
            Traversal::Resumed(q) => {
                match q.into_recovery(&mut client.client, context, now, maximum_context_bytes) {
                    Ok(state) => Ok(state),
                    Err((q, error)) => {
                        query.traversal = Some(Traversal::Resumed(Box::new(q)));
                        Err(error)
                    }
                }
            }
        };
        let state = match result {
            Ok(state) => state,
            Err(error) => {
                client.log_recovery = Some(query.recovery()?);
                if query.recovery()?.outcome == LogQueryOutcome::Failed {
                    client.pending = None;
                }
                return Err(query.failure(error, &mut client.failure));
            }
        };
        let maximum = query.maximum;
        client.log_recovery = Some(state.recovery());
        client.log_query = None;
        client.pending = None;
        unsafe {
            output(
                out,
                OpenIec61850LogResumeState {
                    state,
                    maximum,
                    clock,
                    last_now_ms: client.clock.now_ms(),
                    assessment: None,
                },
            )
        }
    })
}
/// Borrow detached metadata: kind=0 source-history anchor,1 latest resume wire cursor.
/// No partial payloads are accessible. Consumed state refuses without modifying out.
/// # Safety
/// Live exclusive state; aligned writable out disjoint from its allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_resume_cursor(
    state: *mut OpenIec61850LogResumeState,
    kind: u32,
    out: *mut OpenIec61850LogCursor,
) -> i32 {
    boundary(|| {
        check_out(state, out)?;
        let state = unsafe { handle(state)? };
        let value = match kind {
            0 => state.state.checkpoint().map(LogQueryCheckpoint::cursor),
            1 => state.state.resume_cursor(),
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        }
        .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe {
            out.write(source::cursor(value));
        }
        Ok(())
    })
}
/// Inspect exact original logical query while the detached state is unconsumed. Count is the
/// original whole-query count, not a new allowance or remaining count. Initial cursor is the
/// original lower bound, not the advancing resume/history cursor. No payloads or I/O.
/// Borrowed spans expire on successful resume, retirement or state destruction.
/// Returns invalid state for time-bound, filtered or reverse queries outside this API profile.
/// # Safety
/// Exclusive live state; aligned writable out disjoint from its allocation and borrowed views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_resume_query(
    state: *mut OpenIec61850LogResumeState,
    out: *mut super::OpenIec61850LogQueryInput,
) -> i32 {
    boundary(|| {
        check_out(state, out)?;
        let state = unsafe { handle(state)? };
        let checkpoint = state
            .state
            .checkpoint()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        if checkpoint.start().is_some()
            || !checkpoint.filters().is_empty()
            || matches!(checkpoint.stop(), Some(JournalStop::Entries(n)) if n < 0)
        {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        unsafe { out.write(query_input(checkpoint)?) };
        Ok(())
    })
}

fn span(v: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: v.as_ptr(),
        length: v.len(),
    }
}

fn query_input(checkpoint: &LogQueryCheckpoint) -> Result<OpenIec61850LogQueryInput, i32> {
    let (scope, domain, item) = match checkpoint.journal() {
        JournalName::Vmd(v) => (1, span(&[]), span(v)),
        JournalName::Domain(d, v) => (2, span(d), span(v)),
        JournalName::Association(_) => {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
    };
    let entry_count = match checkpoint.stop() {
        None | Some(JournalStop::Time(_)) => 0,
        Some(JournalStop::Entries(n)) if n != 0 => n,
        _ => return Err(OPENIEC61850_STATUS_INVALID_STATE),
    };
    let (after_time, after_entry_id) = checkpoint.initial_after().map_or_else(
        || (span(&[]), span(&[])),
        |c| (span(&c.time), span(&c.entry_id)),
    );
    Ok(OpenIec61850LogQueryInput {
        scope,
        reserved: 0,
        domain,
        item,
        after_time,
        after_entry_id,
        entry_count,
        reserved_tail: 0,
    })
}

/// Inspect the original EntryID and count on an unconsumed detached state.
/// Spans are borrowed until successful resume, retirement or state destruction.
/// A different start selector or consumed state refuses without modifying out.
/// # Safety
/// Exclusive live state. The aligned writable output must be disjoint from the
/// state allocation and its borrowed views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_resume_query_entry(
    state: *mut OpenIec61850LogResumeState,
    out: *mut OpenIec61850LogEntryQuery,
) -> i32 {
    boundary(|| {
        check_out(state, out)?;
        let state = unsafe { handle(state)? };
        let checkpoint = state
            .state
            .checkpoint()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let Some(JournalStart::Entry(start)) = checkpoint.start() else {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        };
        let view = OpenIec61850LogEntryQuery {
            base: query_input(checkpoint)?,
            start_entry_id: span(start),
        };
        unsafe { out.write(view) };
        Ok(())
    })
}

/// Inspect ordered variable tags of any detached query, including EntryID starts.
/// A null table with zero capacity queries the count. An undersized table leaves
/// the table and count unchanged. Tag views expire when the detached state is consumed.
/// # Safety
/// Exclusive live state. The aligned writable table and count are disjoint from
/// each other, the state allocation and all borrowed views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_resume_query_filters(
    state: *mut OpenIec61850LogResumeState,
    filters: *mut OpenIec61850Bytes,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    boundary(|| {
        check_out(state, count)?;
        let metadata_only = check_filter_table(state, filters, capacity, count)?;
        let state = unsafe { handle(state)? };
        let checkpoint = state
            .state
            .checkpoint()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let tags = checkpoint.filters();
        if !metadata_only && capacity < tags.len() {
            return Err(crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        }
        if !metadata_only {
            for (index, tag) in tags.iter().enumerate() {
                unsafe { filters.add(index).write(span(tag)) };
            }
        }
        unsafe { count.write(tags.len()) };
        Ok(())
    })
}

fn check_filter_table<T>(
    state: *mut OpenIec61850LogResumeState,
    filters: *mut OpenIec61850Bytes,
    capacity: usize,
    out: *mut T,
) -> Result<bool, i32> {
    if filters.is_null() && capacity == 0 {
        return Ok(true);
    }
    let table_size = capacity
        .checked_mul(mem::size_of::<OpenIec61850Bytes>())
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    if !filters.is_aligned()
        || filters.is_null()
        || !crate::valid_byte_range(filters.cast(), table_size)
        || ranges_overlap(
            filters.cast(),
            table_size,
            state.cast(),
            mem::size_of::<OpenIec61850LogResumeState>(),
        )
        || ranges_overlap(filters.cast(), table_size, out.cast(), mem::size_of::<T>())
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(false)
}

/// Inspect the exact detached query, including time bounds and ordered variable tags.
/// Pass a null filter table with zero capacity to obtain the required count. An undersized
/// table returns BUFFER_TOO_SMALL without changing either output. Returned bytes are borrowed
/// until successful resume, retirement or destruction. The table itself is caller-owned.
/// # Safety
/// Exclusive live state. The aligned writable output and optional filter table must be
/// disjoint from each other, the state allocation and all borrowed views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_resume_query_selectors(
    state: *mut OpenIec61850LogResumeState,
    filters: *mut OpenIec61850Bytes,
    capacity: usize,
    out: *mut OpenIec61850LogQuerySelectors,
) -> i32 {
    boundary(|| {
        check_out(state, out)?;
        let metadata_only = check_filter_table(state, filters, capacity, out)?;
        let state = unsafe { handle(state)? };
        let checkpoint = state
            .state
            .checkpoint()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let tags = checkpoint.filters();
        if !metadata_only && capacity < tags.len() {
            return Err(crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        }
        let view = OpenIec61850LogQuerySelectors {
            base: query_input(checkpoint)?,
            start_time: match checkpoint.start() {
                None => span(&[]),
                Some(JournalStart::Time(bytes)) => span(bytes),
                _ => return Err(OPENIEC61850_STATUS_INVALID_STATE),
            },
            stop_time: match checkpoint.stop() {
                Some(JournalStop::Time(bytes)) => span(bytes),
                _ => span(&[]),
            },
            filters,
            filter_count: tags.len(),
        };
        if !metadata_only {
            for (index, tag) in tags.iter().enumerate() {
                unsafe { filters.add(index).write(span(tag)) };
            }
        }
        unsafe { out.write(view) };
        Ok(())
    })
}
/// Resume once on an idle, associated new client using fresh authenticated external metadata.
/// Requires identical external clock callback/context; observed clock regression irrevocably
/// abandons the retained state without I/O. The source adapter
/// must preserve that clock domain/lifetime. No new timeout, retry or allowance is granted.
/// Source/stop refusals follow native retirement rules; local preflight leaves state intact.
/// Use log_history mode=1 and poll_event for fresh pre/post-I/O evidence on every phase.
/// # Safety
/// Exclusive live disjoint client/state allocations; readable source input spans disjoint from
/// both allocations. Detached cursor views may be input and expire on successful resume.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_resume_log(
    client: *mut OpenIec61850IedClient,
    state: *mut OpenIec61850LogResumeState,
    input: OpenIec61850LogHistoryInput,
) -> i32 {
    boundary(|| {
        source::check_input(client, input)?;
        source::check_input(state, input)?;
        if ranges_overlap(
            client.cast(),
            mem::size_of::<OpenIec61850IedClient>(),
            state.cast(),
            mem::size_of::<OpenIec61850LogResumeState>(),
        ) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        let state = unsafe { handle(state)? };
        crate::application::polling::require_idle(client)?;
        if !state.clock.matches(&clock_key(&client.clock)?) {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let now = client.clock.now_ms();
        if now < state.last_now_ms {
            state.state.abandon();
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        state.last_now_ms = now;
        let checkpoint = state
            .state
            .checkpoint()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let observation =
            unsafe { source::observation(&client.client, checkpoint.journal(), input)? };
        let end = state.state.recovery().deadline_ms;
        let operation = state
            .state
            .begin_resume(
                &mut client.client,
                Some(&observation),
                OperationContext::new(end, &client.clock, client.cancellation.as_ref()),
                now,
                input.maximum_age_ms,
            )
            .map_err(|error| match error {
                LogQueryResumeError::Operation(error) => client.failure.record(error),
                LogQueryResumeError::History(value) => {
                    state.assessment = Some(value);
                    OPENIEC61850_STATUS_OPERATION_FAILED
                }
                LogQueryResumeError::Invalid(_) => OPENIEC61850_STATUS_INVALID_STATE,
            })?;
        state.assessment = None;
        let accounting = operation.recovery();
        crate::application::polling::register(
            client,
            10,
            accounting.initial_invoke_id,
            accounting.deadline_ms,
        );
        client.log_recovery = Some(accounting);
        client.log_query = Some(PendingLog {
            traversal: Some(Traversal::Resumed(Box::new(operation))),
            maximum: state.maximum,
            recoverable: true,
            evidence: None,
            assessment: None,
            cursor_view: None,
        });
        Ok(())
    })
}
/// Copy original detached-state accounting, including after consumption/stop. No payload access.
/// # Safety
/// Exclusive live state; aligned writable out disjoint from its allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_resume_recovery(
    state: *mut OpenIec61850LogResumeState,
    out: *mut crate::application::OpenIec61850LogRecovery,
) -> i32 {
    boundary(|| {
        check_out(state, out)?;
        let state = unsafe { handle(state)? };
        unsafe {
            out.write(crate::application::log_polling::recovery_info(
                state.state.recovery(),
            ));
        }
        Ok(())
    })
}
/// Copy the most recent native source-history refusal during detached-state admission.
/// # Safety
/// Exclusive live state; aligned writable out disjoint from its allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_resume_history_status(
    state: *mut OpenIec61850LogResumeState,
    out: *mut super::OpenIec61850LogHistoryAssessment,
) -> i32 {
    boundary(|| {
        check_out(state, out)?;
        let state = unsafe { handle(state)? };
        unsafe {
            out.write(source::assessment_info(state.assessment));
        }
        Ok(())
    })
}
/// Release a detached retained prefix or an already consumed state. No I/O or remote mutation.
/// # Safety
/// Null or a unique live state from take_log_resume, not previously destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_resume_destroy(
    state: *mut OpenIec61850LogResumeState,
) -> i32 {
    boundary(|| {
        if state.is_null() {
            return Ok(());
        }
        if !state.is_aligned() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        unsafe {
            drop(Box::from_raw(state));
        }
        Ok(())
    })
}
