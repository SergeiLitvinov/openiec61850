//! Original-client ObtainFile and authorized reverse source, sharing the Rust source engine.
use super::{
    BorrowedFileName, BorrowedFileRequest, BorrowedFileResponse, BorrowedMmsRequest,
    BorrowedMmsResponseValue, COMPONENTS, FAILED, Infallible, MmsOperation, MmsResponseLimits,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850ArenaIdentifier, c_void, checkpoint, components, decode_file_response_borrowed,
    file_admission_status, file_limits, input, limits, mem, output, ptr, slice, state,
};
use crate::arena_client::{
    ArenaState, MmsPhase, OpenIec61850ArenaClientConfig, OpenIec61850ArenaClientLayout, layout,
};
use openiec61850_mms::{
    caller_ied::files::{CallerUploadLimits, CallerUploadPhase, CallerUploadSource},
    file_service::{FileLimits, FileOperation, decode_file_request_borrowed},
};
/// Copied immutable source and reverse-response budgets.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaUploadConfig {
    /// Reserved source bytes, 0..=67108864, actual input may be shorter.
    pub maximum_bytes: usize,
    /// Admitted reverse Read replies, 1..=1048576, including empty-file EOF.
    pub maximum_chunks: usize,
    /// Per-turn maximum Read payload, 1..=1048576 and at most client maximum_pdu.
    pub maximum_chunk_bytes: usize,
    /// Application-chosen signed reverse handle, including zero.
    pub source_handle: i32,
}
/// Inputs copied during begin; filenames preserve exact MMS component boundaries.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaUploadQuery {
    /// Source name records, each 1..=256 bytes; no local path interpretation.
    pub source: *const OpenIec61850ArenaIdentifier,
    /// 1..=16 records.
    pub source_count: usize,
    /// Destination name records, each 1..=256 bytes.
    pub destination: *const OpenIec61850ArenaIdentifier,
    /// 1..=16 records.
    pub destination_count: usize,
    /// Immutable source bytes during begin; NULL only with zero length.
    pub bytes: *const u8,
    /// Actual source length, at most configured capacity.
    pub length: usize,
}
/// Local source history and original destination uncertainty; not remote durability proof.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaUploadProgress {
    /// 1 AwaitOpen, 2 Reading, 3 EOF, 4 Closed, 5 Complete, 6 Failed.
    pub phase: u32,
    /// Original ObtainFile pending, 0/1.
    pub has_pending: u32,
    /// Original ObtainFile ID retained after retirement; zero before start.
    pub invoke_id: u32,
    /// ObtainFile admitted, 0/1; failed destination effects are not rolled back.
    pub destination_possible: u32,
    /// Admission without validated final success, 0/1.
    pub destination_uncertain: u32,
    /// Source Open response admitted locally, 0/1.
    pub source_opened: u32,
    /// Source Close response admitted locally, 0/1, not proof of delivery.
    pub source_close_queued: u32,
    /// A fully authorized incoming request is saved under output pressure, 0/1.
    pub has_saved_reverse: u32,
    /// Incoming saved ID; separate namespace even if equal to ObtainFile.
    pub saved_reverse_id: u32,
    /// Source bytes admitted in reverse replies; not destination commit.
    pub supplied_bytes: usize,
    /// Immutable copied source length.
    pub total_bytes: usize,
    /// Admitted reverse Read responses.
    pub chunks: usize,
    /// Original absolute group deadline, never renewed.
    pub deadline_ms: u64,
}
#[derive(Clone, Copy)]
enum ReverseKind {
    Open,
    Read,
    Close,
}
#[derive(Clone, Copy)]
struct SavedReverse {
    id: u32,
    kind: ReverseKind,
}
pub(crate) struct Upload {
    pub(crate) pending: Option<u32>,
    pub(crate) source: CallerUploadSource<'static, 'static>,
    destination: BorrowedFileName<'static>,
    invoke_id: Option<u32>,
    deadline: u64,
    wire: FileLimits,
    reverse: Option<SavedReverse>,
}
impl Upload {
    pub(crate) const fn has_saved_reverse(&self) -> bool {
        self.reverse.is_some()
    }
    pub(crate) fn negative(&mut self) {
        self.source.discard();
        self.reverse = None;
    }
}
struct Storage {
    references: usize,
    names: usize,
    bytes: usize,
    end: usize,
}
fn storage(base: usize, c: OpenIec61850ArenaUploadConfig) -> Option<Storage> {
    if c.maximum_bytes > 67_108_864
        || !(1..=1_048_576).contains(&c.maximum_chunks)
        || !(1..=1_048_576).contains(&c.maximum_chunk_bytes)
    {
        return None;
    }
    let align = mem::align_of::<&[u8]>();
    let references = base.checked_add(align - 1)? / align * align;
    let names = references.checked_add(2 * COMPONENTS * mem::size_of::<&[u8]>())?;
    let bytes = names.checked_add(2 * COMPONENTS * 256)?;
    let end = bytes.checked_add(c.maximum_bytes)?;
    Some(Storage {
        references,
        names,
        bytes,
        end,
    })
}
fn progress(u: &Upload) -> OpenIec61850ArenaUploadProgress {
    let (supplied_bytes, chunks) = u.source.progress();
    let (opened, closed) = u.source.history();
    OpenIec61850ArenaUploadProgress {
        phase: match u.source.phase() {
            CallerUploadPhase::AwaitOpen => 1,
            CallerUploadPhase::Reading => 2,
            CallerUploadPhase::Eof => 3,
            CallerUploadPhase::Closed => 4,
            CallerUploadPhase::Complete => 5,
            CallerUploadPhase::Failed => 6,
        },
        has_pending: u32::from(u.pending.is_some()),
        invoke_id: u.invoke_id.unwrap_or(0),
        destination_possible: u32::from(u.source.is_admitted()),
        destination_uncertain: u32::from(
            u.source.is_admitted() && u.source.phase() != CallerUploadPhase::Complete,
        ),
        source_opened: u32::from(opened),
        source_close_queued: u32::from(closed),
        has_saved_reverse: u32::from(u.reverse.is_some()),
        saved_reverse_id: u.reverse.map_or(0, |r| r.id),
        supplied_bytes,
        total_bytes: u.source.len(),
        chunks,
        deadline_ms: u.deadline,
    }
}
fn tick(s: &mut ArenaState, now: u64) -> i32 {
    if checkpoint(s, now, 0) != 0 {
        return s.terminal;
    }
    let Some(u) = &mut s.upload else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if now >= u.deadline
        && !matches!(
            u.source.phase(),
            CallerUploadPhase::Complete | CallerUploadPhase::Failed
        )
    {
        u.source.discard();
        return FAILED;
    }
    0
}
/// Query enlarged client storage for copied source/destination names and immutable source bytes.
/// # Safety
/// Aligned writable layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_upload_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaUploadConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(mut l) = layout(client) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(required) = storage(l.bytes, config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if config.maximum_chunk_bytes > client.maximum_pdu || !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    l.bytes = required.end;
    l.alignment = l.alignment.max(mem::align_of::<&[u8]>());
    unsafe {
        out.write(l);
    }
    0
}
/// Copy exact source/destination names and immutable source into idle original-client storage.
/// # Safety
/// Exclusive initialized enlarged stable region; readable aligned input records/bytes disjoint
/// from the entire region. Inputs are no longer borrowed after return. No I/O/allocation.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep input/storage preflight and atomic publication in one native boundary."
)]
pub unsafe extern "C" fn openiec61850_arena_client_upload_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaUploadConfig,
    query: OpenIec61850ArenaUploadQuery,
) -> i32 {
    let mut source = [&[][..]; COMPONENTS];
    let mut dest = [&[][..]; COMPONENTS];
    if query.length > config.maximum_bytes
        || !unsafe { components(arena, length, query.source, query.source_count, &mut source) }
        || !unsafe {
            components(
                arena,
                length,
                query.destination,
                query.destination_count,
                &mut dest,
            )
        }
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(data) = (unsafe { input(arena, length, query.bytes, query.length) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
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
    if s.upload.is_some()
        || s.download.is_some()
        || s.directory.is_some()
        || s.names.is_some()
        || s.models.is_some()
        || s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(required) = storage(s.storage_end, config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < required.end
        || config.maximum_chunk_bytes > s.maximum_pdu
        || !arena.addr().is_multiple_of(mem::align_of::<&[u8]>())
        || deadline_ms > s.deadline
        || now_ms >= deadline_ms
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let mut wire = file_limits(s.maximum_pdu);
    wire.max_read_size = config.maximum_chunk_bytes;
    if BorrowedFileName::from_slice(&source[..query.source_count])
        .validate(wire)
        .is_err()
        || BorrowedFileName::from_slice(&dest[..query.destination_count])
            .validate(wire)
            .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let records = unsafe { arena.byte_add(required.references).cast::<&'static [u8]>() };
    let mut offset = 0;
    for (index, part) in source[..query.source_count]
        .iter()
        .chain(&dest[..query.destination_count])
        .enumerate()
    {
        let target = unsafe { arena.cast::<u8>().add(required.names + offset) };
        unsafe {
            ptr::copy_nonoverlapping(part.as_ptr(), target, part.len());
            records
                .add(index)
                .write(slice::from_raw_parts(target, part.len()));
        }
        offset += part.len();
    }
    let source_name =
        BorrowedFileName::from_slice(unsafe { slice::from_raw_parts(records, query.source_count) });
    let destination = BorrowedFileName::from_slice(unsafe {
        slice::from_raw_parts(records.add(query.source_count), query.destination_count)
    });
    let target = unsafe { arena.cast::<u8>().add(required.bytes) };
    if !data.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), target, data.len());
        }
    }
    let copied = unsafe { slice::from_raw_parts(target, data.len()) };
    let Ok(source) = CallerUploadSource::new(
        source_name,
        copied,
        config.source_handle,
        CallerUploadLimits {
            max_bytes: config.maximum_bytes,
            max_chunks: config.maximum_chunks,
            max_chunk_bytes: config.maximum_chunk_bytes,
            wire,
        },
    ) else {
        return FAILED;
    };
    s.upload = Some(Upload {
        pending: None,
        source,
        destination,
        invoke_id: None,
        deadline: deadline_ms,
        wire,
        reverse: None,
    });
    0
}
/// Admit ObtainFile exactly once with supplied outgoing ID and original deadline.
/// RESOURCE_LIMIT reports a request exceeding the negotiated or empty framed queue budget.
/// # Safety
/// Exclusive original upload lease; aligned writable progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_upload_start(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaUploadProgress,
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
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    let bounds = limits(s);
    let Some(u) = &mut s.upload else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if u.source.is_admitted() || u.source.phase() != CallerUploadPhase::AwaitOpen {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if let Err(error) = s.runner.queue::<Infallible>(
        id,
        u.deadline,
        BorrowedMmsRequest::File {
            request: BorrowedFileRequest::Obtain {
                source: u.source.name(),
                destination: u.destination,
            },
            limits: u.wire,
        },
        bounds,
    ) {
        return file_admission_status(&error);
    }
    u.pending = Some(id);
    u.invoke_id = Some(id);
    if u.source.admitted().is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    unsafe {
        out.write(progress(u));
    }
    0
}
/// Authorize/queue one reverse reply. Payload budget must be positive and within configured
/// maximum. Read replies may be shortened to fit the negotiated MMS PDU and framed queue.
/// Busy TX returns INVALID_STATE. A reply that cannot fit an empty queue returns RESOURCE_LIMIT.
/// Both preserve the authorized incoming ID/kind and source progress.
/// Incoming IDs never register/retire outgoing IDs, including same-number IDs.
/// # Safety
/// Exclusive original upload lease; aligned writable progress disjoint from entire region.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep reverse reply admission and commit in one audited boundary"
)]
pub unsafe extern "C" fn openiec61850_arena_client_upload_serve(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    read_budget: usize,
    out: *mut OpenIec61850ArenaUploadProgress,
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
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    let Some(u) = &mut s.upload else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if read_budget == 0 || read_budget > u.wire.max_read_size {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if !u.source.is_admitted()
        || matches!(
            u.source.phase(),
            CallerUploadPhase::Failed | CallerUploadPhase::Complete
        )
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let (saved, mut turn) = if let Some(saved) = u.reverse {
        let request = match saved.kind {
            ReverseKind::Open => BorrowedFileRequest::Open {
                name: u.source.name(),
                position: 0,
            },
            ReverseKind::Read => BorrowedFileRequest::Read(u.source.handle()),
            ReverseKind::Close => BorrowedFileRequest::Close(u.source.handle()),
        };
        let Ok(turn) = u.source.prepare_reverse::<Infallible>(request, read_budget) else {
            return FAILED;
        };
        (saved, turn)
    } else {
        if !s.awaiting_data {
            return OPENIEC61850_STATUS_INVALID_STATE;
        }
        let Some(payload) = s.runner.runner().received_payload() else {
            return OPENIEC61850_STATUS_INVALID_STATE;
        };
        if payload.first() != Some(&0xa0) {
            return OPENIEC61850_STATUS_INVALID_STATE;
        }
        let Ok((id, request)) = decode_file_request_borrowed(payload, u.wire) else {
            u.source.discard();
            return FAILED;
        };
        let Ok(turn) = u.source.prepare_reverse::<Infallible>(request, read_budget) else {
            return FAILED;
        };
        let kind = match turn.response() {
            BorrowedFileResponse::Open(_) => ReverseKind::Open,
            BorrowedFileResponse::Read(_) => ReverseKind::Read,
            BorrowedFileResponse::Closed => ReverseKind::Close,
            _ => return FAILED,
        };
        (SavedReverse { id, kind }, turn)
    };
    // Serialize reverse replies behind admitted TX. This explicit backpressure boundary
    // avoids appending a source reply to unrelated queued requests or partially sent data.
    let transmit_busy = s
        .runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut()
        .pending_transmit_len()
        != 0;
    let maximum = s.runner.runner().file_response_pdu_limit();
    let status = if !turn.fit_response_pdu(saved.id, maximum) {
        crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
    } else if transmit_busy
        || s.runner
            .queue_file_response::<Infallible>(saved.id, turn.response(), u.wire)
            .is_err()
    {
        OPENIEC61850_STATUS_INVALID_STATE
    } else {
        0
    };
    if status != 0 {
        turn.abandon();
        u.reverse = Some(saved);
        s.awaiting_data = false;
        unsafe {
            out.write(progress(u));
        }
        return status;
    }
    turn.commit();
    u.reverse = None;
    s.awaiting_data = false;
    unsafe {
        out.write(progress(u));
    }
    0
}
/// Accept original final ObtainFile success only after exact reverse EOF/Close. Early/wrong
/// ACK preserves outgoing ID and held packet for explicit discard/repair. Negative uses
/// take_negative and preserves destination uncertainty; no rollback is inferred.
/// # Safety
/// Exclusive original upload lease; aligned writable progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_upload_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaUploadProgress,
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
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(u) = &mut s.upload else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if matches!(payload.first(), Some(0xa2 | 0xa4)) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok((id, response)) = decode_file_response_borrowed(payload, u.wire) else {
        return FAILED;
    };
    if response != BorrowedFileResponse::Obtained
        || u.pending != Some(id)
        || u.source.phase() != CallerUploadPhase::Closed
        || u.source.progress().0 != u.source.len()
        || u.reverse.is_some()
        || s.runner.pending_operation(id) != Some(MmsOperation::File(FileOperation::Obtain))
    {
        return FAILED;
    }
    let Ok(response) = s.runner.accept_response::<Infallible>(
        now_ms,
        MmsResponseLimits {
            files: u.wire,
            ..MmsResponseLimits::default()
        },
    ) else {
        return FAILED;
    };
    if !matches!(
        response.value,
        BorrowedMmsResponseValue::File(BorrowedFileResponse::Obtained)
    ) || u.source.finish().is_err()
    {
        s.terminal = FAILED;
        return FAILED;
    }
    u.pending = None;
    s.awaiting_data = false;
    unsafe {
        out.write(progress(u));
    }
    0
}
/// Inspect local progress/history and destination uncertainty without I/O.
/// # Safety
/// Exclusive original lease; aligned output disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_upload_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaUploadProgress,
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
    let Some(u) = &s.upload else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(u));
    }
    0
}
/// Cancel only owned ObtainFile and discard saved reverse service; admitted destination
/// effects remain uncertain. Already queued wire responses are not rewound or replayed.
/// # Safety
/// Exclusive original lease; aligned output disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_upload_cancel(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaUploadProgress,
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
    let Some(u) = &mut s.upload else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    u.source.discard();
    u.reverse = None;
    if let Some(id) = u.pending {
        if s.runner.pending_operation(id).is_some() && s.runner.cancel::<Infallible>(id).is_err() {
            return FAILED;
        }
        u.pending = None;
    }
    unsafe {
        out.write(progress(u));
    }
    0
}
/// Release completed/unadmitted source storage. abandon=1 explicitly acknowledges unresolved
/// destination state and cancels only its local outgoing ID; caller owns reconciliation/
/// external transport closure. Last progress is copied; no scrub or destructor I/O occurs.
/// # Safety
/// Exclusive original lease; abandon 0/1; aligned output disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_upload_end(
    arena: *mut c_void,
    length: usize,
    abandon: u32,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    if abandon > 1 || !output(arena, length, out) {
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
    let Some(u) = &mut s.upload else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if abandon == 0
        && (u.pending.is_some()
            || (u.source.is_admitted() && u.source.phase() != CallerUploadPhase::Complete))
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if let Some(id) = u.pending {
        if s.runner.pending_operation(id).is_some() && s.runner.cancel::<Infallible>(id).is_err() {
            return FAILED;
        }
        u.pending = None;
        u.source.discard();
    }
    u.reverse = None;
    unsafe {
        out.write(progress(u));
    }
    s.upload = None;
    0
}
