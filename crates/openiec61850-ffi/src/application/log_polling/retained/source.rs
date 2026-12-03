//! Explicit external source assertions; no device epoch or continuity is derived from MMS.
use super::{
    IedClient, JournalCursor, LogHistoryObservation, LogHistoryProfile, LogHistoryReason,
    LogHistoryStatus, LogQueryOutcome, MonotonicClock, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes, OpenIec61850IedClient, OperationContext,
    OwnedTransport, Traversal, boundary, check_out, handle,
};
use crate::OPENIEC61850_STATUS_RESOURCE_LIMIT;
use LogHistoryReason as R;
use openiec61850_mms::{
    ied::logs::LogHistoryCaptureError,
    journal::{BorrowedJournalCursor, BorrowedLogHistorySnapshot, JournalName},
    variable_access::ObjectName,
};

/// Copied external journal metadata. Selecting a profile/filling fields authenticates nothing.
/// Adapter must independently verify coherent source/history identity and source contract on
/// this association. All spans are copied before use; no source callback is retained.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850LogHistoryInput {
    /// 0=unsupported,1=append-only retained anchor,2=dense positions,3=reverse retained anchor.
    /// Profile 3 requires a fixed retention boundary since the original query began.
    pub profile: u32,
    /// 0=anchor absent,1=anchor_position present; other values invalid.
    pub has_position: u32,
    /// Authenticated stable source identity, maximum 8192 bytes.
    pub source: OpenIec61850Bytes,
    /// Source-issued immutable history namespace, maximum 8192 bytes.
    pub history: OpenIec61850Bytes,
    /// Exact observed opaque cursor time (four/six octets).
    pub time: OpenIec61850Bytes,
    /// Exact observed opaque cursor entry ID (1..4096 octets).
    pub entry_id: OpenIec61850Bytes,
    /// Original immutable source append position when has_position=1; zero otherwise.
    pub anchor_position: u64,
    /// First retained source append position, inclusive.
    pub retained_from: u64,
    /// Next unallocated source position, exclusive.
    pub next_position: u64,
    /// Fresh source observation in the shared application monotonic clock domain.
    pub observed_at_ms: u64,
    /// Maximum accepted observation age in milliseconds.
    pub maximum_age_ms: u64,
    /// Bound copied source/history/journal/cursor octets, 1..65536; excludes allocator overhead.
    pub maximum_observation_bytes: usize,
    /// Bound copied checkpoint context octets, 1..65536; excludes allocator overhead.
    pub maximum_context_bytes: usize,
}
/// Borrowed exact opaque cursor. No numeric ID order or continuity claim. On a client these
/// views expire at its next journal cursor/history/poll/transfer/abandon call or destruction.
/// On a detached state they expire on successful resume, retirement or destruction.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850LogCursor {
    /// Exact MMS cursor time.
    pub time: OpenIec61850Bytes,
    /// Exact opaque entry ID.
    pub entry_id: OpenIec61850Bytes,
}
fn span(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
pub(super) fn cursor(value: &JournalCursor) -> OpenIec61850LogCursor {
    OpenIec61850LogCursor {
        time: span(&value.time),
        entry_id: span(&value.entry_id),
    }
}
pub(super) fn context_bound(maximum: usize) -> Result<(), i32> {
    if (1..=65536).contains(&maximum) {
        Ok(())
    } else {
        Err(OPENIEC61850_STATUS_INVALID_ARGUMENT)
    }
}
pub(super) fn check_input<T>(owner: *mut T, input: OpenIec61850LogHistoryInput) -> Result<(), i32> {
    for span in [input.source, input.history, input.time, input.entry_id] {
        if super::ranges_overlap(
            owner.cast(),
            std::mem::size_of::<T>(),
            span.data,
            span.length,
        ) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
    }
    Ok(())
}
unsafe fn input_bytes(value: &OpenIec61850Bytes, maximum: usize) -> Result<&[u8], i32> {
    if value.length > maximum || !crate::valid_byte_range(value.data, value.length) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if value.length == 0 {
        return Ok(&[]);
    }
    // The exported caller contract guarantees the checked span remains readable.
    Ok(unsafe { core::slice::from_raw_parts(value.data, value.length) })
}

pub(super) unsafe fn observation(
    client: &IedClient<OwnedTransport>,
    name: &JournalName,
    input: OpenIec61850LogHistoryInput,
) -> Result<LogHistoryObservation, i32> {
    context_bound(input.maximum_context_bytes)?;
    context_bound(input.maximum_observation_bytes)?;
    let name_bytes = match name {
        JournalName::Vmd(v) | JournalName::Association(v) => v.len(),
        JournalName::Domain(a, b) => a
            .len()
            .checked_add(b.len())
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
    };
    let total = [
        input.source.length,
        input.history.length,
        input.time.length,
        input.entry_id.length,
    ]
    .into_iter()
    .try_fold(name_bytes, usize::checked_add)
    .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    if total > input.maximum_observation_bytes {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if input.has_position > 1 || (input.has_position == 0 && input.anchor_position != 0) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let profile = match input.profile {
        0 => LogHistoryProfile::Unsupported,
        1 => LogHistoryProfile::AppendOnlyRetainedAnchor,
        2 => LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
        3 => LogHistoryProfile::AppendOnlyReverseRetainedAnchor,
        _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    };
    let source = unsafe { input_bytes(&input.source, 8192)? };
    let history = unsafe { input_bytes(&input.history, 8192)? };
    let time = unsafe { input_bytes(&input.time, 6)? };
    let entry_id = unsafe { input_bytes(&input.entry_id, 4096)? };
    let journal = match name {
        JournalName::Vmd(v) => ObjectName::VmdSpecific(v),
        JournalName::Domain(domain_id, item_id) => {
            ObjectName::DomainSpecific { domain_id, item_id }
        }
        JournalName::Association(v) => ObjectName::AssociationSpecific(v),
    };
    client
        .capture_borrowed_log_history_observation(
            BorrowedLogHistorySnapshot {
                profile,
                source,
                history,
                journal,
                cursor: BorrowedJournalCursor { time, entry_id },
                anchor_position: (input.has_position == 1).then_some(input.anchor_position),
                retained_from: input.retained_from,
                next_position: input.next_position,
                observed_at_ms: input.observed_at_ms,
            },
            input.maximum_observation_bytes,
        )
        .map_err(|error| match error {
            LogHistoryCaptureError::Allocation => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            LogHistoryCaptureError::InvalidMetadata | LogHistoryCaptureError::ByteLimit => {
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            }
        })
}
/// Copy a cursor view: kind=0 latest initial accepted cursor/current resumed source anchor,
/// kind=1 pending resumed dense-advancement candidate. No I/O or partial entry data is exposed.
/// # Safety
/// Exclusive live client; aligned writable out disjoint from its handle. Respect view lifetime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_log_cursor(
    client: *mut OpenIec61850IedClient,
    kind: u32,
    maximum_context_bytes: usize,
    out: *mut OpenIec61850LogCursor,
) -> i32 {
    boundary(|| {
        check_out(client, out)?;
        context_bound(maximum_context_bytes)?;
        let client = unsafe { handle(client)? };
        let query = client
            .log_query
            .as_mut()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let value = match (query.traversal.as_ref(), kind) {
            (Some(Traversal::Initial(q)), 0) => copy_cursor(
                q.checkpoint_identity(maximum_context_bytes)
                    .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?
                    .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?
                    .1,
                maximum_context_bytes,
            )?,
            (Some(Traversal::Resumed(q)), 0) => {
                copy_cursor(q.checkpoint().cursor(), maximum_context_bytes)?
            }
            (Some(Traversal::Resumed(q)), 1) => copy_cursor(
                q.pending_history_cursor()
                    .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?,
                maximum_context_bytes,
            )?,
            _ => return Err(OPENIEC61850_STATUS_INVALID_STATE),
        };
        query.cursor_view = Some(value);
        unsafe {
            out.write(cursor(
                query
                    .cursor_view
                    .as_ref()
                    .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?,
            ));
        }
        Ok(())
    })
}
fn copy_cursor(value: &JournalCursor, maximum: usize) -> Result<JournalCursor, i32> {
    if value
        .time
        .len()
        .checked_add(value.entry_id.len())
        .is_none_or(|n| n > maximum)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let copy = |bytes: &[u8]| -> Result<Vec<u8>, i32> {
        let mut copied = Vec::new();
        copied
            .try_reserve_exact(bytes.len())
            .map_err(|_| OPENIEC61850_STATUS_RESOURCE_LIMIT)?;
        copied.extend_from_slice(bytes);
        Ok(copied)
    };
    Ok(JournalCursor {
        time: copy(&value.time)?,
        entry_id: copy(&value.entry_id)?,
    })
}
/// Admit source metadata: mode=0 qualify initial retained cursor,1 stage current resumed phase,
/// 2 explicitly advance a dense resumed anchor. Uses original native Rust guards and accounting.
/// Mode 1 does no I/O: poll_event consumes the receipt once; no evidence waits without I/O.
/// Mode 2 leaves held data private and requires a fresh receipt for its newly issued phase.
/// Final source/stop failure retires pending execution synchronously; inspect recovery/history.
/// Unsupported/local refusal preserves the phase. No source authentication is performed here.
/// # Safety
/// Exclusive live client; readable input spans disjoint from the client allocation. Cursor views
/// obtained above may be passed as input: they are copied before their invalidation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_log_history(
    client: *mut OpenIec61850IedClient,
    mode: u32,
    input: OpenIec61850LogHistoryInput,
) -> i32 {
    boundary(|| {
        check_input(client, input)?;
        let client = unsafe { handle(client)? };
        let query = client
            .log_query
            .as_mut()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        if !query.recoverable {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let name = query.journal(input.maximum_context_bytes)?;
        let observation = unsafe { observation(&client.client, name, input)? };
        query.cursor_view = None;
        let now = client.clock.now_ms();
        let result = match (query.traversal.as_mut(), mode) {
            (Some(Traversal::Initial(q)), 0) => q.admit_recovery_history(
                &client.client,
                observation,
                input.maximum_context_bytes,
                now,
                input.maximum_age_ms,
            ),
            (Some(Traversal::Resumed(q)), 1 | 2) => {
                // Reuse the copied immutable observation without exposing native token internals.
                let stage = q.history_stage().ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
                let evidence = client
                    .client
                    .bind_log_recovery_observation(stage, observation)
                    .map_err(|_| OPENIEC61850_STATUS_INVALID_STATE)?;
                if mode == 1 {
                    if query.evidence.is_some() {
                        return Err(OPENIEC61850_STATUS_INVALID_STATE);
                    }
                    query.evidence = Some(evidence);
                    Ok(())
                } else {
                    query.evidence = None;
                    q.advance_history(
                        &mut client.client,
                        OperationContext::new(
                            q.recovery().deadline_ms,
                            &client.clock,
                            client.cancellation.as_ref(),
                        ),
                        now,
                        evidence,
                        input.maximum_context_bytes,
                    )
                }
            }
            _ => return Err(OPENIEC61850_STATUS_INVALID_STATE),
        };
        let result = result.map_err(|error| query.failure(error, &mut client.failure));
        if result.is_ok() {
            query.assessment = None;
        }
        let accounting = query.recovery()?;
        if accounting.outcome == LogQueryOutcome::Failed {
            client.pending = None;
        }
        client.log_recovery = Some(accounting);
        result
    })
}
/// Most recent native source-history refusal for the current retained traversal.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850LogHistoryAssessment {
    /// 0=no stored refusal,1=continuity proven,2=loss detected,3=unverifiable,4=unsupported.
    pub status: u32,
    /// Native reason: 0=none,1=retained anchor,2=no evidence,3=profile unsupported,4=query
    /// unsupported,5=context changed,6=association mismatch,7=source changed,8=history changed,
    /// 9=metadata regression,10=stale,11=clock regression,12=anchor reused,13=anchor absent,
    /// 14=inconsistent metadata,15=unread evicted,16=records skipped,17=position mismatch,
    /// 18=reverse retention boundary advanced.
    pub reason: u32,
}
/// Copy source refusal codes without I/O or changing error/history state.
/// # Safety
/// Exclusive live client; aligned writable out disjoint from its allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_log_history_status(
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850LogHistoryAssessment,
) -> i32 {
    boundary(|| {
        check_out(client, out)?;
        let client = unsafe { handle(client)? };
        let value = client
            .log_query
            .as_ref()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?
            .assessment;
        unsafe {
            out.write(assessment_info(value));
        }
        Ok(())
    })
}
pub(super) fn assessment_info(
    value: Option<openiec61850_mms::ied::logs::LogHistoryAssessment>,
) -> OpenIec61850LogHistoryAssessment {
    let status = value.map_or(0, |v| match v.status {
        LogHistoryStatus::ContinuityProven => 1,
        LogHistoryStatus::LossDetected => 2,
        LogHistoryStatus::Unverifiable => 3,
        LogHistoryStatus::Unsupported => 4,
    });
    let reason = value.map_or(0, |v| match v.reason {
        R::RetainedAnchor => 1,
        R::NoEvidence => 2,
        R::ProfileUnsupported => 3,
        R::QueryUnsupported => 4,
        R::ContextChanged => 5,
        R::AssociationMismatch => 6,
        R::SourceChanged => 7,
        R::HistoryChanged => 8,
        R::MetadataRegression => 9,
        R::StaleEvidence => 10,
        R::ClockRegression => 11,
        R::AnchorReused => 12,
        R::AnchorAbsent => 13,
        R::InconsistentMetadata => 14,
        R::UnreadRecordsEvicted => 15,
        R::RecordsSkipped => 16,
        R::PositionMismatch => 17,
        R::ReverseRetentionAdvanced => 18,
    });
    OpenIec61850LogHistoryAssessment { status, reason }
}
