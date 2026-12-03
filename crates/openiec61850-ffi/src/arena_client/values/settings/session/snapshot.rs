//! Fixed roster and separately retained schemas on one original C edit session.
use super::{
    BorrowedMmsRequest, CallerDataReference, FAILED, FunctionalConstraint, Infallible,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850ArenaClientConfig, OpenIec61850ArenaClientLayout, OpenIec61850ArenaMember,
    OpenIec61850ArenaSettingSessionConfig, OpenIec61850ArenaSettingSessionProgress, P,
    SettingSession, Step, c_void, engineering, input, limits, mem,
    openiec61850_arena_client_setting_session_layout, output, progress, ptr, ranges_overlap, slice,
    state, text, tick, valid_byte_range,
};

struct Slot {
    name: [u8; 259],
    length: usize,
    fc: [u8; 2],
    schema_length: usize,
}
pub(super) struct Snapshot {
    slots: &'static mut [Slot],
    bytes: &'static mut [u8],
    stride: usize,
    cursor: usize,
    pub(super) published: bool,
    generation: u64,
    active: usize,
}
/// Copied snapshot accounting; no remote atomicity or reservation-ownership proof.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaSettingSnapshotProgress {
    /// Application local immutable label, separate from engineering model evidence.
    pub generation: u64,
    /// Fixed roster count, including unqueried roots.
    pub roots: usize,
    /// Number of complete schemas accepted on the original session.
    pub captured: usize,
    /// All roots captured and not invalidated, 0/1.
    pub published: u32,
    /// Root selected for subsequent value operations, valid only when published=1.
    pub active: usize,
    /// Complete encoded metadata PDU bytes retained across all roots.
    pub retained_bytes: usize,
    /// Continuous external engineering binding attached, 0/1; not remote ownership proof.
    pub guarded: u32,
}
fn geometry(start: usize, roots: usize, stride: usize) -> Option<(usize, usize, usize)> {
    if !(1..=1024).contains(&roots) {
        return None;
    }
    let align = mem::align_of::<Slot>();
    let slots = start.checked_add(align - 1)? & !(align - 1);
    let bank = slots.checked_add(roots.checked_mul(mem::size_of::<Slot>())?)?;
    let end = bank.checked_add(roots.checked_mul(stride)?)?;
    Some((slots, bank, end))
}
fn copied(
    session: &SettingSession,
    snapshot: &Snapshot,
) -> OpenIec61850ArenaSettingSnapshotProgress {
    OpenIec61850ArenaSettingSnapshotProgress {
        generation: snapshot.generation,
        roots: snapshot.slots.len(),
        captured: snapshot.cursor,
        published: u32::from(snapshot.published),
        active: snapshot.active,
        retained_bytes: snapshot.slots.iter().map(|s| s.schema_length).sum(),
        guarded: u32::from(session.engineering.is_some()),
    }
}
pub(super) fn retain(session: &mut SettingSession) {
    let Some(snapshot) = &mut session.snapshot else {
        return;
    };
    if snapshot.cursor == snapshot.slots.len() || snapshot.published {
        return;
    }
    let offset = snapshot.cursor * snapshot.stride;
    snapshot.bytes[offset..offset + session.schema_length]
        .copy_from_slice(&session.schema[..session.schema_length]);
    snapshot.slots[snapshot.cursor].schema_length = session.schema_length;
    snapshot.active = snapshot.cursor;
    snapshot.cursor += 1;
    snapshot.published = snapshot.cursor == snapshot.slots.len();
}
/// Query complete edit-session storage plus copied root roster and one bounded schema bank
/// per root. Each root uses config.maximum_schema_bytes; all arithmetic is checked.
/// # Safety
/// Aligned writable layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_snapshot_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaSettingSessionConfig,
    roots: usize,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    if !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let mut layout = OpenIec61850ArenaClientLayout::default();
    let status = unsafe {
        openiec61850_arena_client_setting_session_layout(client, config, &raw mut layout)
    };
    if status != 0 {
        return status;
    }
    let Some((_, _, end)) = geometry(layout.bytes, roots, config.maximum_schema_bytes) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    layout.bytes = end;
    layout.alignment = layout.alignment.max(mem::align_of::<Slot>());
    unsafe {
        out.write(layout);
    }
    0
}
/// Copy and validate an immutable SG/SE root roster before any metadata request. One
/// snapshot per session; names/FCs are copied, pointers are not retained. Duplicate
/// reference/class pairs, selected roots, foreign domains and undersized storage refuse
/// without replacing the current binding or consuming an ID. Publication requires every root.
/// To refresh a published snapshot, pass the same ordered roster and a strictly newer
/// generation. Old schemas become unavailable until all fresh responses are accepted.
/// # Safety
/// Exclusive initialized enlarged stable region. Aligned readable root array and all
/// member byte extents disjoint from the complete region; progress aligned and disjoint.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Validate the complete roster before publishing any caller-storage state."
)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_snapshot_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    roots: *const OpenIec61850ArenaMember,
    count: usize,
    generation: u64,
    out: *mut OpenIec61850ArenaSettingSnapshotProgress,
) -> i32 {
    let Some(bytes) = count.checked_mul(mem::size_of::<OpenIec61850ArenaMember>()) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !(1..=1024).contains(&count)
        || roots.is_null()
        || !roots
            .addr()
            .is_multiple_of(mem::align_of::<OpenIec61850ArenaMember>())
        || !valid_byte_range(roots.cast(), bytes)
        || ranges_overlap(arena.cast(), length, roots.cast(), bytes)
        || !output(arena, length, out)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let roster = unsafe { slice::from_raw_parts(roots, count) };
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(state, now_ms);
    if status != 0 {
        return status;
    }
    let bounds = limits(state);
    let Some(session) = &mut state.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if session.snapshot.as_ref().is_some_and(|snapshot| {
        !snapshot.published || generation <= snapshot.generation || count != snapshot.slots.len()
    }) || session.lifecycle.recovery().phase != P::Editing
        || session.lifecycle.recovery().pending.is_some()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(start) = state
        .storage_end
        .checked_add(session.schema.len())
        .and_then(|n| n.checked_add(session.selection.len()))
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some((slot_offset, bank_offset, end)) = geometry(start, count, session.schema.len()) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if end > length {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let domain = text(&session.name[..session.name_length])
        .ok()
        .and_then(|n| n.split_once('/').map(|p| p.0));
    for (index, member) in roster.iter().copied().enumerate() {
        if member.selection != 0
            || member.reference_length > 259
            || !matches!(&member.fc, b"SE" | b"SG")
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        let Some(name) =
            (unsafe { input(arena, length, member.reference, member.reference_length) })
        else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        let Ok(reference) = text(name) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        let constraint = if member.fc == *b"SE" {
            FunctionalConstraint::SETTING_EDIT
        } else {
            FunctionalConstraint::SETTING_GROUP
        };
        let mut item = [0; 129];
        if reference.split_once('/').map(|p| p.0) != domain
            || CallerDataReference::parse_into(
                reference,
                constraint,
                bounds.max_identifier_length,
                &mut item,
            )
            .is_err()
            || unsafe { super::super::super::batch::selection(arena, length, member, bounds) }
                .is_err()
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        if let Some(snapshot) = &session.snapshot {
            let slot = &snapshot.slots[index];
            if slot.fc != member.fc || &slot.name[..slot.length] != name {
                return OPENIEC61850_STATUS_INVALID_ARGUMENT;
            }
            continue;
        }
        for other in &roster[..index] {
            let Some(previous) =
                (unsafe { input(arena, length, other.reference, other.reference_length) })
            else {
                return OPENIEC61850_STATUS_INVALID_ARGUMENT;
            };
            if other.fc == member.fc && previous == name {
                return OPENIEC61850_STATUS_INVALID_ARGUMENT;
            }
        }
    }
    // All refusals precede replacement. Release previous region borrows before reusing storage.
    session.snapshot = None;
    let slot_pointer = unsafe { arena.byte_add(slot_offset).cast::<Slot>() };
    for (index, member) in roster.iter().enumerate() {
        let name = unsafe { slice::from_raw_parts(member.reference, member.reference_length) };
        let mut slot = Slot {
            name: [0; 259],
            length: name.len(),
            fc: member.fc,
            schema_length: 0,
        };
        slot.name[..name.len()].copy_from_slice(name);
        unsafe {
            slot_pointer.add(index).write(slot);
        }
    }
    let snapshot = Snapshot {
        slots: unsafe { slice::from_raw_parts_mut(slot_pointer, count) },
        bytes: unsafe {
            slice::from_raw_parts_mut(arena.cast::<u8>().add(bank_offset), end - bank_offset)
        },
        stride: session.schema.len(),
        cursor: 0,
        published: false,
        generation,
        active: 0,
    };
    unsafe {
        out.write(copied(session, &snapshot));
    }
    session.schema_length = 0;
    session.bound_length = 0;
    session.snapshot = Some(snapshot);
    0
}
/// Queue the next unselected root metadata request, using the same original ID/lifecycle.
/// Accept via setting_session_accept; it retains this schema and advances only on success.
/// # Safety
/// Exclusive snapshot; aligned progress disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_snapshot_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(state, now_ms);
    if status != 0 {
        return status;
    }
    let bounds = limits(state);
    let Some(session) = &mut state.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if session
        .lifecycle
        .preflight::<Infallible>(Step::Describe)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(snapshot) = &session.snapshot else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if snapshot.published || snapshot.cursor == snapshot.slots.len() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let slot = &snapshot.slots[snapshot.cursor];
    let Ok(name) = text(&slot.name[..slot.length]) else {
        return FAILED;
    };
    let constraint = if slot.fc == *b"SE" {
        FunctionalConstraint::SETTING_EDIT
    } else {
        FunctionalConstraint::SETTING_GROUP
    };
    let Ok(mapped) =
        CallerDataReference::parse_into(name, constraint, bounds.max_identifier_length, state.item)
    else {
        return FAILED;
    };
    if state
        .runner
        .queue::<Infallible>(
            id,
            session.deadline,
            BorrowedMmsRequest::GetVariableAccessAttributes {
                name: mapped.object_name(),
                limits: session.types,
            },
            bounds,
        )
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    session.bound[..slot.length].copy_from_slice(&slot.name[..slot.length]);
    session.bound_length = slot.length;
    session.fc = slot.fc;
    session.schema_length = 0;
    if session
        .lifecycle
        .admitted::<Infallible>(Step::Describe, id)
        .is_err()
    {
        state.terminal = FAILED;
        return FAILED;
    }
    let current = engineering::check(session);
    unsafe {
        out.write(progress(session));
    }
    if current { 0 } else { FAILED }
}
/// Select a complete cached root for schema-checked value operations without wire I/O.
/// Refuses partial/invalidated snapshots and pending operations; generation is immutable.
/// # Safety
/// Exclusive snapshot; aligned output disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_snapshot_select(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    index: usize,
    out: *mut OpenIec61850ArenaSettingSnapshotProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(state, now_ms);
    if status != 0 {
        return status;
    }
    let Some(session) = &mut state.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let recovery = session.lifecycle.recovery();
    if recovery.phase != P::Editing || recovery.pending.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(snapshot) = &mut session.snapshot else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !snapshot.published {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(slot) = snapshot.slots.get(index) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    session.bound[..slot.length].copy_from_slice(&slot.name[..slot.length]);
    session.bound_length = slot.length;
    session.fc = slot.fc;
    session.schema_length = slot.schema_length;
    let offset = index * snapshot.stride;
    session.schema[..slot.schema_length]
        .copy_from_slice(&snapshot.bytes[offset..offset + slot.schema_length]);
    snapshot.active = index;
    let Some(snapshot) = &session.snapshot else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(copied(session, snapshot));
    }
    0
}
/// Copy current snapshot accounting and check retained lease; failure never republishes roots.
/// # Safety
/// Exclusive session; aligned output disjoint from complete region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_snapshot_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaSettingSnapshotProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(session) = &mut state.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let current = engineering::check(session);
    let Some(snapshot) = &session.snapshot else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(copied(session, snapshot));
    }
    if current { 0 } else { FAILED }
}
