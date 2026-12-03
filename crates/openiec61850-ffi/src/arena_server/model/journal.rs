//! Caller-region journal storage and explicit per-dispatch record/clock inputs.
mod scl;
use super::super::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OPENIEC61850_STATUS_MALFORMED_INPUT, OpenIec61850Bytes,
    c_void, input, mem, output, ptr, ranges_overlap, slice, valid_byte_range,
};
use super::{Regions, bytes, storage};
use crate::{OpenIec61850ArenaJournalConfig, OpenIec61850ArenaListName};
use openiec61850_mms::{
    data::DataLimits,
    journal::{
        BorrowedJournalCursor, CallerJournalAccessPolicy, CallerJournalEntryAccess,
        CallerJournalReadAccess, CallerJournalRecordSlot, CallerJournalStore,
        CallerJournalStoreLimits, JournalLimits, JournalVariableEncoding,
    },
    server::CallerMmsJournalRecord,
    variable_access::ObjectName,
};
#[cfg(feature = "hosted")]
pub(in crate::arena_server::model) use scl::validate_original as validate_scl_source;
pub(in crate::arena_server::model) use scl::validate_seed;
pub use scl::*;

const MAGIC: u64 = 0x6185_0a00_1060_0001;
/// Fixed retained-entry and page profile for a caller-owned server journal.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalStoreConfig {
    /// Maximum retained records, 1..=1024; full stores refuse without automatic eviction.
    pub maximum_records: usize,
    /// Complete encoded entry capacity per record, 1..=1048576.
    pub maximum_record_bytes: usize,
    /// Aggregate retained-byte quota, nonzero and no larger than all record storage.
    pub maximum_total_bytes: usize,
    /// Complete page/request PDU quota, 256..=1048576; model/connection may further cap output.
    pub maximum_pdu: usize,
    /// Explicit tagging and count/text/identity quotas. Text is bounded to 256 bytes here.
    pub page: OpenIec61850ArenaJournalConfig,
    /// Per-value Data byte capacity, 3..=1048576.
    pub maximum_value_bytes: usize,
    /// Data nesting, 1..=32.
    pub maximum_depth: usize,
    /// Data nodes per value, 1..=65536.
    pub maximum_nodes: usize,
}
/// Build-specific journal region requirements.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaJournalStoreLayout {
    /// Minimum writable byte extent.
    pub bytes: usize,
    /// Required stable base alignment until deinit.
    pub alignment: usize,
}
/// Explicit original Write metadata; copied into private workspace for this dispatch only.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalRecordInput {
    /// 1 provide a Write record; 0 requires every other field zero/empty.
    pub present: u32,
    /// Nondecreasing application time-order key; no time conversion is inferred.
    pub time_key: u64,
    /// Unique retained opaque identity.
    pub entry_id: OpenIec61850Bytes,
    /// Four/six-octet MMS TimeOfDay.
    pub time: OpenIec61850Bytes,
    /// One unique label per original Write member, in member order.
    pub tags: *const OpenIec61850Bytes,
    /// Tag count, bounded by the journal profile.
    pub count: usize,
}
/// Optional explicit TimeOfDay-to-order-key converter, called once per time selector.
/// Return zero after writing the key, otherwise refuse conversion. No pointer may be retained
/// and none of the participating arenas may be reentered; application effects are not rolled back.
pub type OpenIec61850ArenaJournalTimeKey =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u64) -> i32>;
/// Explicit page authorization and application clock mapping for one synchronous dispatch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalReadPolicy {
    /// 0 deny ReadJournal, 1 permit the whole page and every emitted entry.
    pub allow_read: u32,
    /// Promptly returning converter; absent conversion refuses time-based selectors.
    pub time_key: OpenIec61850ArenaJournalTimeKey,
    /// Borrowed exclusive callback context outside all participating regions.
    pub context: *mut c_void,
}
/// Borrow one journal and per-request application inputs for logged model dispatch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalBinding {
    /// Initialized stable journal region, disjoint from model/connection.
    pub arena: *mut c_void,
    /// Original initialized extent.
    pub length: usize,
    /// Explicit Write metadata, or an entirely empty absent descriptor.
    pub record: OpenIec61850ArenaJournalRecordInput,
    /// Independent ReadJournal permission and explicit clock mapping.
    pub read: OpenIec61850ArenaJournalReadPolicy,
}
pub(super) fn same_read_policy(
    a: OpenIec61850ArenaJournalReadPolicy,
    b: OpenIec61850ArenaJournalReadPolicy,
) -> bool {
    a.allow_read == b.allow_read
        && a.context == b.context
        && match (a.time_key, b.time_key) {
            (None, None) => true,
            (Some(a), Some(b)) => core::ptr::fn_addr_eq(a, b),
            _ => false,
        }
}
/// Borrow validated external record spans while copying tag views into distinct producer scratch.
/// No journal-private metadata buffer is overwritten when several producers share one store.
pub(super) unsafe fn borrow_record<'a>(
    regions: &[(*mut c_void, usize)],
    config: OpenIec61850ArenaJournalStoreConfig,
    input: OpenIec61850ArenaJournalRecordInput,
    tags: &'a mut [&'a [u8]],
) -> Result<Option<CallerMmsJournalRecord<'a>>, i32> {
    if !valid_record(regions, config, input) || input.count > tags.len() {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if input.present == 0 {
        return Ok(None);
    }
    let source = if input.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input.tags, input.count) }
    };
    for (slot, span) in tags.iter_mut().zip(source) {
        *slot = if span.length == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(span.data, span.length) }
        };
    }
    Ok(Some(CallerMmsJournalRecord {
        entry_id: if input.entry_id.length == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(input.entry_id.data, input.entry_id.length) }
        },
        time: unsafe { slice::from_raw_parts(input.time.data, input.time.length) },
        time_key: input.time_key,
        tags: &tags[..input.count],
    }))
}
#[repr(C)]
pub(super) struct JournalState {
    magic: u64,
    length: usize,
    pub(super) config: OpenIec61850ArenaJournalStoreConfig,
    pub(super) owner: Option<u64>,
    pub(super) source_namespace: u64,
    pub(super) restored: bool,
    pub(super) store: CallerJournalStore<'static, 'static, 'static>,
    metadata: Metadata,
}
struct Metadata {
    bytes: *mut u8,
    tags: *mut &'static [u8],
}
impl OpenIec61850ArenaJournalStoreConfig {
    pub(super) fn limits(self) -> JournalLimits {
        JournalLimits {
            max_pdu_size: self.maximum_pdu,
            max_entries: self.page.maximum_entries,
            max_variables: self.page.maximum_variables,
            max_entry_id: self.page.maximum_entry_id,
            max_text: self.page.maximum_text,
            data: DataLimits {
                max_encoded_size: self.maximum_value_bytes,
                max_depth: self.maximum_depth,
                max_values: self.maximum_nodes,
                max_value_octets: self.maximum_value_bytes,
            },
            encoding: if self.page.encoding == 0 {
                JournalVariableEncoding::Untagged
            } else {
                JournalVariableEncoding::ContextTagged
            },
        }
    }
}
fn metadata_bytes(c: OpenIec61850ArenaJournalStoreConfig) -> Option<usize> {
    c.page
        .maximum_text
        .checked_mul(c.page.maximum_variables)?
        .checked_add(c.page.maximum_entry_id)?
        .checked_add(6)
}
fn layout(c: OpenIec61850ArenaJournalStoreConfig) -> Option<OpenIec61850ArenaJournalStoreLayout> {
    if !(1..=1024).contains(&c.maximum_records)
        || !(1..=1_048_576).contains(&c.maximum_record_bytes)
        || c.maximum_total_bytes == 0
        || c.maximum_total_bytes > c.maximum_records.checked_mul(c.maximum_record_bytes)?
        || !(256..=1_048_576).contains(&c.maximum_pdu)
        || c.page.encoding > 1
        || !(1..=1024).contains(&c.page.maximum_entries)
        || !(1..=1024).contains(&c.page.maximum_variables)
        || !(1..=1024).contains(&c.page.maximum_entry_id)
        || !(1..=256).contains(&c.page.maximum_text)
        || !(3..=1_048_576).contains(&c.maximum_value_bytes)
        || !(1..=32).contains(&c.maximum_depth)
        || !(1..=65536).contains(&c.maximum_nodes)
    {
        return None;
    }
    let mut r = Regions {
        offset: mem::size_of::<JournalState>(),
    };
    r.reserve::<CallerJournalRecordSlot<'static>>(c.maximum_records)?;
    r.reserve::<&[u8]>(c.page.maximum_variables)?;
    r.reserve::<u8>(c.page.maximum_text.checked_mul(2)?)?;
    r.reserve::<u8>(metadata_bytes(c)?)?;
    r.reserve::<u8>(c.maximum_records.checked_mul(c.maximum_record_bytes)?)?;
    isize::try_from(r.offset).ok()?;
    Some(OpenIec61850ArenaJournalStoreLayout {
        bytes: r.offset,
        alignment: mem::align_of::<JournalState>()
            .max(mem::align_of::<CallerJournalRecordSlot<'static>>())
            .max(mem::align_of::<&[u8]>()),
    })
}
pub(super) unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut JournalState> {
    unsafe { read_state(arena, length) }?;
    Some(unsafe { &mut *arena.cast::<JournalState>() })
}
/// Shared scoped inspection never creates a mutable alias of an already borrowed history.
pub(super) unsafe fn read_state<'a>(arena: *mut c_void, length: usize) -> Option<&'a JournalState> {
    if length < mem::size_of::<JournalState>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<JournalState>())
    {
        return None;
    }
    if unsafe { arena.cast::<u64>().read() } != MAGIC {
        return None;
    }
    let s = unsafe { &*arena.cast::<JournalState>() };
    (s.length == length).then_some(s)
}
/// Query journal memory without allocation/I/O; failure preserves the output.
/// # Safety
/// Aligned writable output layout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_store_layout(
    c: OpenIec61850ArenaJournalStoreConfig,
    out: *mut OpenIec61850ArenaJournalStoreLayout,
) -> i32 {
    if !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(value) = layout(c) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        out.write(value);
    }
    0
}
/// Initialize empty retained storage and copy the exact journal name. No input is retained.
/// Scope uses the existing ListName profile: 1 VMD, 2 domain, 3 association-specific.
/// Owner must be zero outside association scope. Failed construction may change workspace;
/// no live state is published. No eviction, recovered-history import or clock guessing occurs.
/// # Safety
/// Queried aligned zeroed region, stable/exclusive until deinit; readable name spans outside it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_store_init(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaJournalStoreConfig,
    name: OpenIec61850ArenaListName,
    owner: u64,
) -> i32 {
    unsafe { init_store(arena, length, c, name, owner, None) }
}

/// One complete retained JournalEntry TLV and its application time-order key.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalCheckpointRecord {
    /// Encoded JournalEntry TLV.
    pub encoded: OpenIec61850Bytes,
    /// Application time-order key.
    pub time_key: u64,
}

/// Initialize an unbound VMD or domain journal from a coherent application checkpoint.
/// Copies retained records without allocating. A refusal publishes no live state.
/// The application supplies the original history identity independently.
/// # Safety
/// Same arena and name requirements as journal init. The aligned record array and
/// each readable encoded span must remain outside the arena and immutable during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_store_restore(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaJournalStoreConfig,
    name: OpenIec61850ArenaListName,
    records: *const OpenIec61850ArenaJournalCheckpointRecord,
    count: usize,
    retained_from: u64,
    next_position: u64,
) -> i32 {
    // Validate the configuration before using its record limit to borrow a C array.
    if layout(c).is_none()
        || count > c.maximum_records
        || name.scope == 3
        || next_position.checked_sub(retained_from) != u64::try_from(count).ok()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let records = if count == 0 {
        &[]
    } else {
        let Some(size) =
            count.checked_mul(mem::size_of::<OpenIec61850ArenaJournalCheckpointRecord>())
        else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        if !valid_byte_range(records.cast(), size)
            || !records.is_aligned()
            || ranges_overlap(arena.cast(), length, records.cast(), size)
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        unsafe { slice::from_raw_parts(records, count) }
    };
    unsafe {
        init_store(
            arena,
            length,
            c,
            name,
            0,
            Some((records, retained_from, next_position)),
        )
    }
}

type Checkpoint<'a> = (&'a [OpenIec61850ArenaJournalCheckpointRecord], u64, u64);

/// Append-position interval of the retained journal, including an empty interval.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaJournalCheckpointBounds {
    /// First retained append position, inclusive.
    pub retained_from: u64,
    /// Next append position, exclusive.
    pub next_position: u64,
}

/// Read checkpoint bounds without a cursor or a scan. Refusal leaves out unchanged.
/// # Safety
/// Live exclusive arena and aligned writable output outside the arena.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_store_checkpoint_bounds(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaJournalCheckpointBounds,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let (_, retained_from, next_position) = s.store.checkpoint();
    unsafe {
        out.write(OpenIec61850ArenaJournalCheckpointBounds {
            retained_from,
            next_position,
        });
    };
    0
}

/// Copy one retained record at an absolute append position into application storage.
/// On success the output descriptor references the copied bytes and carries the time key.
/// Hold exclusive access across checkpoint bounds and record calls for a coherent checkpoint.
/// Refusal leaves both outputs unchanged.
/// # Safety
/// Live exclusive arena and writable byte buffer and aligned descriptor, all disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_store_copy_record(
    arena: *mut c_void,
    length: usize,
    position: u64,
    bytes_out: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaJournalCheckpointRecord,
) -> i32 {
    if !output(arena, length, out)
        || !valid_byte_range(bytes_out, capacity)
        || ranges_overlap(arena.cast(), length, bytes_out, capacity)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaJournalCheckpointRecord>(),
            bytes_out,
            capacity,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let (slots, start, _) = s.store.checkpoint();
    let Some(slot) = position
        .checked_sub(start)
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| slots.get(offset))
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(time_key) = slot.time_key() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let encoded = slot.encoded();
    if encoded.len() > capacity {
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    unsafe {
        ptr::copy_nonoverlapping(encoded.as_ptr(), bytes_out, encoded.len());
        out.write(OpenIec61850ArenaJournalCheckpointRecord {
            encoded: OpenIec61850Bytes {
                data: bytes_out,
                length: encoded.len(),
            },
            time_key,
        });
    }
    0
}

unsafe fn init_store(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaJournalStoreConfig,
    name: OpenIec61850ArenaListName,
    owner: u64,
    checkpoint: Option<Checkpoint<'_>>,
) -> i32 {
    let Some(required) = layout(c) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < required.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(required.alignment)
        || !(1..=3).contains(&name.scope)
        || (name.scope != 3 && owner != 0)
        || (name.scope != 2 && (name.domain_length != 0 || !name.domain.is_null()))
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let (Some(domain), Some(item)) = (
        input(
            arena,
            length,
            OpenIec61850Bytes {
                data: name.domain,
                length: name.domain_length,
            },
            c.page.maximum_text,
        ),
        input(
            arena,
            length,
            OpenIec61850Bytes {
                data: name.item,
                length: name.item_length,
            },
            c.page.maximum_text,
        ),
    ) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(value) = (unsafe {
        build(
            arena,
            length,
            c,
            name.scope,
            owner,
            [domain, item],
            checkpoint,
        )
    }) else {
        return OPENIEC61850_STATUS_MALFORMED_INPUT;
    };
    unsafe {
        arena.cast::<JournalState>().write(value);
    }
    0
}
unsafe fn build(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaJournalStoreConfig,
    scope: u32,
    owner: u64,
    [domain, item]: [&[u8]; 2],
    checkpoint: Option<Checkpoint<'_>>,
) -> Option<JournalState> {
    let mut r = Regions {
        offset: mem::size_of::<JournalState>(),
    };
    let slots =
        unsafe { storage::<CallerJournalRecordSlot<'static>>(arena, &mut r, c.maximum_records)? };
    let tags = unsafe { storage::<&'static [u8]>(arena, &mut r, c.page.maximum_variables)? };
    let names = unsafe { bytes(arena, &mut r, c.page.maximum_text * 2)? };
    let (domain_copy, item_copy) = names.split_at_mut(c.page.maximum_text);
    domain_copy[..domain.len()].copy_from_slice(domain);
    item_copy[..item.len()].copy_from_slice(item);
    let name = match scope {
        1 => ObjectName::VmdSpecific(&item_copy[..item.len()]),
        2 => ObjectName::DomainSpecific {
            domain_id: &domain_copy[..domain.len()],
            item_id: &item_copy[..item.len()],
        },
        _ => ObjectName::AssociationSpecific(&item_copy[..item.len()]),
    };
    let metadata = Metadata {
        bytes: unsafe { bytes(arena, &mut r, metadata_bytes(c)?)? }.as_mut_ptr(),
        tags,
    };
    let records = unsafe { bytes(arena, &mut r, c.maximum_records * c.maximum_record_bytes)? };
    for (index, record) in records.chunks_exact_mut(c.maximum_record_bytes).enumerate() {
        let slot = if let Some(saved) = checkpoint.and_then(|(saved, _, _)| saved.get(index)) {
            let encoded = input(arena, length, saved.encoded, c.maximum_record_bytes)?;
            record[..encoded.len()].copy_from_slice(encoded);
            CallerJournalRecordSlot::from_retained(record, encoded.len(), saved.time_key).ok()?
        } else {
            CallerJournalRecordSlot::new(record)
        };
        unsafe {
            slots.add(index).write(slot);
        }
    }
    let slots = unsafe { slice::from_raw_parts_mut(slots, c.maximum_records) };
    let limits = CallerJournalStoreLimits {
        max_records: c.maximum_records,
        max_total_bytes: c.maximum_total_bytes,
        max_record_bytes: c.maximum_record_bytes,
        entries: c.limits(),
    };
    let store = match checkpoint {
        Some((_, start, end)) => CallerJournalStore::restore(name, slots, limits, start, end),
        None => CallerJournalStore::attach(name, slots, limits),
    }
    .ok()?;
    Some(JournalState {
        magic: MAGIC,
        length,
        config: c,
        owner: (scope == 3).then_some(owner),
        source_namespace: 0,
        restored: checkpoint.is_some(),
        store,
        metadata,
    })
}
/// Observe retained record and byte counts; outputs remain unchanged on failure.
/// # Safety
/// Live exclusive region; disjoint writable aligned outputs outside the whole region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_store_usage(
    arena: *mut c_void,
    length: usize,
    records: *mut usize,
    bytes: *mut usize,
) -> i32 {
    if !output(arena, length, records)
        || !output(arena, length, bytes)
        || ranges_overlap(
            records.cast(),
            mem::size_of::<usize>(),
            bytes.cast(),
            mem::size_of::<usize>(),
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        records.write(s.store.len());
        bytes.write(s.store.retained_bytes());
    }
    0
}
/// Copied coordinates for an exact journal time/EntryID pair.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaJournalCoordinates {
    /// 1 when the exact anchor is retained, otherwise 0.
    pub has_anchor: u32,
    /// Append position when has_anchor is 1, otherwise zero.
    pub anchor_position: u64,
    /// First retained append position, inclusive.
    pub retained_from: u64,
    /// Next append position, exclusive.
    pub next_position: u64,
}

/// Read coherent local coordinates without allocation or I/O. The application
/// must authorize access to the whole retained window and bind source, history
/// identity and observation time independently before using them for recovery.
/// Refusal preserves out.
/// # Safety
/// Exclusive live arena. Input spans and aligned writable output must be
/// readable/writable as appropriate and disjoint from the arena and each other.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_store_coordinates(
    arena: *mut c_void,
    length: usize,
    time: OpenIec61850Bytes,
    entry_id: OpenIec61850Bytes,
    out: *mut OpenIec61850ArenaJournalCoordinates,
) -> i32 {
    if !output(arena, length, out)
        || [time, entry_id].iter().any(|span| {
            ranges_overlap(
                out.cast(),
                mem::size_of::<OpenIec61850ArenaJournalCoordinates>(),
                span.data,
                span.length,
            )
        })
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let (Some(time), Some(entry_id)) = (
        input(arena, length, time, 6),
        input(arena, length, entry_id, 4096),
    ) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok((anchor, retained_from, next_position)) = s
        .store
        .history_coordinates(BorrowedJournalCursor { time, entry_id })
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        out.write(OpenIec61850ArenaJournalCoordinates {
            has_anchor: u32::from(anchor.is_some()),
            anchor_position: anchor.unwrap_or(0),
            retained_from,
            next_position,
        });
    }
    0
}

/// Deinitialize without I/O/freeing/scrubbing. No active dispatch may borrow this region.
/// # Safety
/// Live exclusive original region; call once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_store_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    s.magic = 0;
    unsafe {
        ptr::drop_in_place(s);
    }
    0
}
pub(super) struct Dispatch<'a> {
    pub(super) store: &'a mut CallerJournalStore<'static, 'static, 'static>,
    pub(super) record: Option<CallerMmsJournalRecord<'a>>,
    pub(super) read: OpenIec61850ArenaJournalReadPolicy,
    pub(super) limits: JournalLimits,
}
impl CallerJournalAccessPolicy for OpenIec61850ArenaJournalReadPolicy {
    fn authorize_read(&mut self, _: CallerJournalReadAccess<'_>) -> bool {
        self.allow_read == 1
    }
    fn authorize_entry(&mut self, _: CallerJournalEntryAccess<'_>) -> bool {
        self.allow_read == 1
    }
}
impl JournalState {
    /// All record input extents were checked outside the participating regions before this call.
    pub(super) unsafe fn prepare<'a>(
        &'a mut self,
        record: OpenIec61850ArenaJournalRecordInput,
        read: OpenIec61850ArenaJournalReadPolicy,
    ) -> Option<Dispatch<'a>> {
        let c = self.config;
        let copied = if record.present == 0 {
            None
        } else {
            let metadata =
                unsafe { slice::from_raw_parts_mut(self.metadata.bytes, metadata_bytes(c)?) };
            let (id, metadata) = metadata.split_at_mut(c.page.maximum_entry_id);
            let (time, tag_bytes) = metadata.split_at_mut(6);
            let source_id = if record.entry_id.length == 0 {
                &[]
            } else {
                unsafe { slice::from_raw_parts(record.entry_id.data, record.entry_id.length) }
            };
            let source_time =
                unsafe { slice::from_raw_parts(record.time.data, record.time.length) };
            id[..source_id.len()].copy_from_slice(source_id);
            time[..source_time.len()].copy_from_slice(source_time);
            let inputs = if record.count == 0 {
                &[]
            } else {
                unsafe { slice::from_raw_parts(record.tags, record.count) }
            };
            // Only copied private bytes are referenced. The returned view is tied to this exclusive
            // borrow; subsequent preparation overwrites raw scratch slots without reading old refs.
            let tags = self.metadata.tags.cast::<&'a [u8]>();
            for (index, (source, target)) in inputs
                .iter()
                .zip(tag_bytes.chunks_exact_mut(c.page.maximum_text))
                .enumerate()
            {
                let input = if source.length == 0 {
                    &[]
                } else {
                    unsafe { slice::from_raw_parts(source.data, source.length) }
                };
                target[..input.len()].copy_from_slice(input);
                unsafe {
                    tags.add(index).write(&target[..input.len()]);
                }
            }
            Some(CallerMmsJournalRecord {
                entry_id: &id[..source_id.len()],
                time: &time[..source_time.len()],
                time_key: record.time_key,
                tags: unsafe { slice::from_raw_parts(tags, record.count) },
            })
        };
        Some(Dispatch {
            store: &mut self.store,
            record: copied,
            read,
            limits: c.limits(),
        })
    }
}
/// Explicit administrative retention; remove at most the oldest retained count.
/// This may invalidate original cursors; it does not resize storage or perform peer authorization.
/// # Safety
/// Live exclusive journal and disjoint writable aligned output outside the region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_store_remove_oldest(
    arena: *mut c_void,
    length: usize,
    count: usize,
    removed: *mut usize,
) -> i32 {
    if !output(arena, length, removed) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let count = s.store.remove_oldest(count);
    unsafe {
        removed.write(count);
    }
    0
}
pub(super) enum Publication<'a> {
    Encoded(openiec61850_mms::server::CallerMmsReportPublication<'a, 'static, 'static, 'static>),
    Candidate(
        openiec61850_mms::server::CallerMmsCandidatePublication<
            'a,
            'static,
            'static,
            'static,
            'static,
            'static,
        >,
    ),
}
#[derive(Clone, Copy)]
enum NativePublication {
    Encoded(OpenIec61850ArenaReportPublication),
    Candidate(crate::OpenIec61850ArenaCandidateReportPublication),
}
impl NativePublication {
    fn outbox(self) -> crate::OpenIec61850ArenaReportOutboxRef {
        match self {
            Self::Encoded(p) => p.outbox,
            Self::Candidate(p) => p.outbox,
        }
    }
}
struct Context<'a> {
    model: &'a mut super::ModelState,
    journal: Option<Dispatch<'a>>,
    policy: super::OpenIec61850ArenaModelPolicy,
    reports: Option<Publication<'a>>,
}
unsafe extern "C" fn dispatch(
    context: *mut c_void,
    request: *const u8,
    length: usize,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    let context = unsafe { &mut *context.cast::<Context<'_>>() };
    let Some(binding) = context.journal.take() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let request = unsafe { slice::from_raw_parts(request, length) };
    let response = unsafe { slice::from_raw_parts_mut(response, capacity) };
    let Ok(size) = context.model.dispatch(
        context.policy,
        request,
        response,
        Some(binding),
        context.reports.take(),
    ) else {
        return crate::OPENIEC61850_STATUS_RESOURCE_LIMIT;
    };
    unsafe {
        used.write(size);
    }
    0
}
fn outside(regions: &[(*mut c_void, usize)], pointer: *const u8, length: usize) -> bool {
    valid_byte_range(pointer, length)
        && regions
            .iter()
            .all(|&(arena, size)| !ranges_overlap(arena.cast(), size, pointer, length))
}
pub(super) fn valid_record(
    regions: &[(*mut c_void, usize)],
    c: OpenIec61850ArenaJournalStoreConfig,
    record: OpenIec61850ArenaJournalRecordInput,
) -> bool {
    if record.present == 0 {
        return record.time_key == 0
            && record.entry_id.length == 0
            && record.entry_id.data.is_null()
            && record.time.length == 0
            && record.time.data.is_null()
            && record.count == 0
            && record.tags.is_null();
    }
    let Some(extent) = record
        .count
        .checked_mul(mem::size_of::<OpenIec61850Bytes>())
    else {
        return false;
    };
    if record.present != 1
        || record.entry_id.length > c.page.maximum_entry_id
        || !matches!(record.time.length, 4 | 6)
        || record.count > c.page.maximum_variables
        || !outside(regions, record.entry_id.data, record.entry_id.length)
        || !outside(regions, record.time.data, record.time.length)
        || (record.count != 0
            && (!record.tags.is_aligned() || !outside(regions, record.tags.cast(), extent)))
    {
        return false;
    }
    let tags = if record.count == 0 {
        &[]
    } else {
        // SAFETY: the exported caller supplies this readable array; extent/alignment/disjointness checked.
        unsafe { slice::from_raw_parts(record.tags, record.count) }
    };
    tags.iter()
        .all(|tag| tag.length <= c.page.maximum_text && outside(regions, tag.data, tag.length))
}
/// Dispatch discovery/data/list services, atomically logged Write and protected ReadJournal
/// through the same Rust runtime. All three region owners remain independent; prepared replies
/// are copied into the connection and must drain without redispatch. No automatic LCB trigger,
/// eviction or clock/identity inference occurs. Scope-3 journals require the initialized owner.
/// # Safety
/// Three live, stable, exclusive, pairwise-disjoint regions. Every readable record span/array and
/// callback context stays outside all regions for the call; no callback reentry or retained pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_logged_model(
    server: *mut c_void,
    server_length: usize,
    now_ms: u64,
    model: *mut c_void,
    model_length: usize,
    policy: super::OpenIec61850ArenaModelPolicy,
    binding: OpenIec61850ArenaJournalBinding,
) -> i32 {
    unsafe {
        dispatch_logged(
            server,
            server_length,
            now_ms,
            model,
            model_length,
            policy,
            binding,
            None,
        )
    }
}
/// Complete encoded report packets to publish with one logged Write, all or none.
/// Packet/source/data-set metadata are explicit trusted application input, not inferred RCB events.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportPublication {
    /// Original exclusive outbox region, separate from connection, model and journal.
    pub outbox: crate::OpenIec61850ArenaReportOutboxRef,
    /// Readable aligned packet array, outside all four complete regions; null for zero count.
    pub packets: *const crate::OpenIec61850ArenaReportOutboxInput,
    /// Number of complete reports; zero means no report trigger for this Write.
    pub count: usize,
}
/// Dispatch protected discovery/model/list/journal services with atomic local report publication.
/// A successful Write publishes its model values, journal record and entire encoded report batch
/// together. Every mapped refusal preserves retained values/history/reports; private spare bytes
/// and accepted report clock observations can change. Complete positive/declared negative replies
/// are preflighted before mutation. Saved reply admission must retry without redispatch, preserving
/// exactly one model/journal/report commit. Non-Write services do not enqueue the supplied reports.
/// No I/O, report re-encoding, inferred RCB/LCB triggers/counters or remote acknowledgement occurs.
/// The trusted application supplies report packets matching its intended post-Write data-set event.
/// # Safety
/// Four live stable exclusive pairwise-disjoint regions; all record/packet arrays/spans and
/// callback context remain outside every region. Serialized calls, no reentry/retained pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_published_model(
    server: *mut c_void,
    server_length: usize,
    now_ms: u64,
    model: *mut c_void,
    model_length: usize,
    policy: super::OpenIec61850ArenaModelPolicy,
    journal: OpenIec61850ArenaJournalBinding,
    reports: OpenIec61850ArenaReportPublication,
) -> i32 {
    unsafe {
        dispatch_logged(
            server,
            server_length,
            now_ms,
            model,
            model_length,
            policy,
            journal,
            Some(NativePublication::Encoded(reports)),
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "The existing native connection/model/journal contract gains one optional independent participant"
)]
/// Dispatch ordinary/named Write with reports derived from final prepared candidates.
/// Projection, common producer, atomic journal/outbox admission and saved-reply recovery use the
/// same Rust engines. No report value/payload is supplied by the application. Plan metadata,
/// data-set membership, trigger/reason policy and RCB counters remain explicit. Non-Write
/// services enqueue no reports. A saved reply must drain without replaying committed mutation.
/// # Safety
/// Five live exclusive fixed pairwise-disjoint regions: server/model/journal/outbox/workspace.
/// All immutable plan/member/record arrays/spans and callback context stay outside every region.
/// Serialized calls, no callback reentry, retained pointers or mutation of inputs during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_candidate_model(
    server: *mut c_void,
    server_length: usize,
    now_ms: u64,
    model: *mut c_void,
    model_length: usize,
    policy: super::OpenIec61850ArenaModelPolicy,
    journal: OpenIec61850ArenaJournalBinding,
    reports: crate::OpenIec61850ArenaCandidateReportPublication,
) -> i32 {
    unsafe {
        dispatch_logged(
            server,
            server_length,
            now_ms,
            model,
            model_length,
            policy,
            journal,
            Some(NativePublication::Candidate(reports)),
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Native original owner regions and optional publication are independently supplied"
)]
unsafe fn dispatch_logged(
    server: *mut c_void,
    server_length: usize,
    now_ms: u64,
    model: *mut c_void,
    model_length: usize,
    policy: super::OpenIec61850ArenaModelPolicy,
    binding: OpenIec61850ArenaJournalBinding,
    reports: Option<NativePublication>,
) -> i32 {
    let participants = [
        (server, server_length),
        (model, model_length),
        (binding.arena, binding.length),
        reports.map_or((ptr::null_mut(), 0), |r| {
            (r.outbox().arena, r.outbox().length)
        }),
        match reports {
            Some(NativePublication::Candidate(p)) => (p.arena, p.length),
            _ => (ptr::null_mut(), 0),
        },
    ];
    let regions = &participants[..match reports {
        Some(NativePublication::Candidate(_)) => 5,
        Some(_) => 4,
        None => 3,
    }];
    if !valid_dispatch_regions(regions, policy, binding.read) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let packets = if let Some(NativePublication::Encoded(reports)) = reports {
        let Some(packets) = (unsafe { publication_inputs(regions, reports) }) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        Some(packets)
    } else {
        None
    };
    if let Some(NativePublication::Candidate(p)) = reports
        && !unsafe { super::super::reports::outbox::candidates::validate(regions, p) }
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(journal) = (unsafe { state(binding.arena, binding.length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if journal
        .owner
        .is_some_and(|owner| owner != policy.association)
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if !valid_record(regions, journal.config, binding.record) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(model) = (unsafe { super::model_state(model, model_length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(journal) = (unsafe { journal.prepare(binding.record, binding.read) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if let Some(NativePublication::Candidate(p)) = reports {
        return unsafe {
            super::super::reports::outbox::candidates::with_plans(
                regions,
                p,
                now_ms,
                |publication| {
                    run_dispatch(
                        server,
                        server_length,
                        now_ms,
                        model,
                        journal,
                        policy,
                        Some(Publication::Candidate(publication)),
                    )
                },
            )
        }
        .unwrap_or_else(|status| status);
    }
    if let Some(NativePublication::Encoded(reports)) = reports {
        return unsafe {
            super::super::reports::outbox::with_publication(
                reports.outbox,
                packets.unwrap_or(&[]),
                now_ms,
                |publication| {
                    run_dispatch(
                        server,
                        server_length,
                        now_ms,
                        model,
                        journal,
                        policy,
                        Some(Publication::Encoded(publication)),
                    )
                },
            )
        }
        .unwrap_or_else(|status| status);
    }
    unsafe { run_dispatch(server, server_length, now_ms, model, journal, policy, None) }
}
pub(super) fn valid_dispatch_regions(
    regions: &[(*mut c_void, usize)],
    policy: super::OpenIec61850ArenaModelPolicy,
    read: OpenIec61850ArenaJournalReadPolicy,
) -> bool {
    regions.iter().all(|&(p, n)| valid_byte_range(p.cast(), n))
        && regions.iter().enumerate().all(|(i, &(p, n))| {
            regions[..i]
                .iter()
                .all(|&(q, m)| !ranges_overlap(p.cast(), n, q.cast(), m))
        })
        && super::policy::valid_policy(policy)
        && read.allow_read <= 1
        && (read.time_key.is_some() || read.context.is_null())
        && outside(
            regions,
            read.context.cast(),
            usize::from(!read.context.is_null()),
        )
}
unsafe fn publication_inputs<'a>(
    regions: &[(*mut c_void, usize)],
    reports: OpenIec61850ArenaReportPublication,
) -> Option<&'a [crate::OpenIec61850ArenaReportOutboxInput]> {
    let extent = reports
        .count
        .checked_mul(mem::size_of::<crate::OpenIec61850ArenaReportOutboxInput>())?;
    if reports.count > 1024
        || (reports.count != 0
            && (!reports.packets.is_aligned() || !outside(regions, reports.packets.cast(), extent)))
    {
        return None;
    }
    let packets = if reports.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(reports.packets, reports.count) }
    };
    for packet in packets {
        if !matches!(packet.class_, 1 | 2)
            || packet.encoded.length > 1_048_576
            || !outside(regions, packet.encoded.data, packet.encoded.length)
        {
            return None;
        }
    }
    Some(packets)
}
unsafe fn run_dispatch<'a>(
    server: *mut c_void,
    length: usize,
    now: u64,
    model: &'a mut super::ModelState,
    journal: Dispatch<'a>,
    policy: super::OpenIec61850ArenaModelPolicy,
    reports: Option<Publication<'a>>,
) -> i32 {
    let mut context = Context {
        model,
        journal: Some(journal),
        policy,
        reports,
    };
    unsafe {
        super::super::openiec61850_arena_server_dispatch(
            server,
            length,
            now,
            Some(dispatch),
            ptr::from_mut(&mut context).cast(),
        )
    }
}
