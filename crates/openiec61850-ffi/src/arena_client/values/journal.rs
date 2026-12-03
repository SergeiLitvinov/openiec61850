//! Native caller-memory journal pages through the original typed MMS association.
use super::batch::{array, object_name};
use super::{
    ArenaState, BorrowedMmsRequest, BorrowedMmsResponseValue, FAILED, Infallible, MmsOperation,
    MmsResponseLimits, OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaIdentifier, OpenIec61850ArenaListName,
    OpenIec61850ArenaValue, c_void, checkpoint, copy_value, describe, input, limits, mem, output,
    ptr, ranges_overlap, slice, state, valid_byte_range,
};
use openiec61850_mms::{
    journal::{
        BorrowedJournalCursor, BorrowedJournalFilters, BorrowedJournalPage, BorrowedJournalQuery,
        JournalLimits, JournalStart, JournalStop, JournalVariableEncoding,
        decode_read_journal_borrowed, encode_read_journal_into,
    },
    variable_access::ObjectName,
};

const FILTERS: usize = 16;
mod scan;
pub use scan::*;
/// Explicit page quotas and variable tagging. No profile guessing is performed.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalConfig {
    /// 0 untagged variable fields, 1 context-tagged fields.
    pub encoding: u32,
    /// Maximum entries in one page; nonzero.
    pub maximum_entries: usize,
    /// Maximum variables per entry; nonzero. Request filters additionally have a 16-tag bound.
    pub maximum_variables: usize,
    /// Maximum opaque entry-identifier size; nonzero.
    pub maximum_entry_id: usize,
    /// Maximum tag/name/annotation/application-reference size; nonzero.
    pub maximum_text: usize,
}
impl OpenIec61850ArenaJournalConfig {
    fn limits(self, s: &ArenaState) -> Option<JournalLimits> {
        let encoding = match self.encoding {
            0 => JournalVariableEncoding::Untagged,
            1 => JournalVariableEncoding::ContextTagged,
            _ => return None,
        };
        if [
            self.maximum_entries,
            self.maximum_variables,
            self.maximum_entry_id,
            self.maximum_text,
        ]
        .contains(&0)
        {
            return None;
        }
        Some(JournalLimits {
            max_pdu_size: s.maximum_pdu,
            max_entries: self.maximum_entries,
            max_variables: self.maximum_variables,
            max_entry_id: self.maximum_entry_id,
            max_text: self.maximum_text,
            data: limits(s).data,
            encoding,
        })
    }
}
/// One page request. All unused byte extents and counts must be NULL/zero.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalQuery {
    /// Explicit journal object scope and identity.
    pub name: OpenIec61850ArenaListName,
    /// 0 absent, 1 inclusive TimeOfDay, 2 opaque entry identifier.
    pub start_kind: u32,
    /// Start bytes (time is 4/6 octets).
    pub start: *const u8,
    /// Start byte extent.
    pub start_length: usize,
    /// 0 absent, 1 end TimeOfDay, 2 signed entry count.
    pub stop_kind: u32,
    /// End time; NULL for other stop kinds.
    pub stop: *const u8,
    /// End time extent; zero for other stop kinds.
    pub stop_length: usize,
    /// Nonzero signed count only for stop kind 2; zero otherwise.
    pub stop_entries: i32,
    /// Optional 1..16 ordered variable-tag descriptors.
    pub filters: *const OpenIec61850ArenaIdentifier,
    /// Zero means no filter, with NULL pointer.
    pub filter_count: usize,
    /// Optional exclusive continuation TimeOfDay, paired with opaque entry ID.
    pub after_time: *const u8,
    /// Zero for no continuation, otherwise 4/6.
    pub after_time_length: usize,
    /// Continuation ID; may have zero length when continuation time is present.
    pub after_id: *const u8,
    /// Continuation ID extent.
    pub after_id_length: usize,
}
/// Required extents for atomic publication, returned also on capacity refusal.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaJournalPage {
    /// Exact original correlated invocation.
    pub invoke_id: u32,
    /// 0/1; caller owns whole-query quotas, cycle detection and continuation policy.
    pub more_follows: u32,
    /// Number of entry descriptors.
    pub entries: usize,
    /// Number of flat variable descriptors.
    pub variables: usize,
    /// Required contiguous output bytes; no terminators.
    pub bytes: usize,
    /// Complete received PDU size for whole-query accounting.
    pub encoded_size: usize,
}
/// Copied journal entry. Every pointer refers to the application output byte bank.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalEntry {
    /// TimeOfDay contents; retains original four/six-octet representation.
    pub time: OpenIec61850ArenaIdentifier,
    /// Opaque identity; never interpreted as a numeric sequence.
    pub entry_id: OpenIec61850ArenaIdentifier,
    /// Complete opaque ApplicationReference SEQUENCE, without inferred semantics.
    pub originating_application: OpenIec61850ArenaIdentifier,
    /// 0/1 event presence; event name is empty when absent.
    pub has_event: u32,
    /// Event state 0..2 when present; zero otherwise.
    pub event_state: i64,
    /// Copied event condition identity with explicit scope.
    pub event_name: OpenIec61850ArenaListName,
    /// First variable index in the flat output array.
    pub first_variable: usize,
    /// Number of ordered variables in this entry.
    pub variable_count: usize,
    /// 0 data form, 1 annotation form (including empty annotation).
    pub has_annotation: u32,
    /// Copied annotation contents; empty for data form.
    pub annotation: OpenIec61850ArenaIdentifier,
}
/// Copied tagged Data value, using the same descriptor contract as Read results.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalVariable {
    /// Copied variable tag.
    pub tag: OpenIec61850ArenaIdentifier,
    /// Scalar value or copied byte contents/complete compound Data TLV.
    pub value: OpenIec61850ArenaValue,
}
unsafe fn query<'a>(
    arena: *mut c_void,
    length: usize,
    q: OpenIec61850ArenaJournalQuery,
    limits: JournalLimits,
    tags: &'a mut [&'a [u8]; FILTERS],
) -> Option<BorrowedJournalQuery<'a>> {
    let name = unsafe { object_name(arena, length, q.name, limits.max_text) }?;
    let start_bytes = unsafe { input(arena, length, q.start, q.start_length) }?;
    let start = match q.start_kind {
        0 if q.start.is_null() && q.start_length == 0 => None,
        1 => Some(JournalStart::Time(start_bytes)),
        2 => Some(JournalStart::Entry(start_bytes)),
        _ => return None,
    };
    let stop_bytes = unsafe { input(arena, length, q.stop, q.stop_length) }?;
    let stop = match q.stop_kind {
        0 if q.stop.is_null() && q.stop_length == 0 && q.stop_entries == 0 => None,
        1 if q.stop_entries == 0 => Some(JournalStop::Time(stop_bytes)),
        2 if q.stop.is_null() && q.stop_length == 0 && q.stop_entries != 0 => {
            Some(JournalStop::Entries(q.stop_entries))
        }
        _ => return None,
    };
    if q.filter_count > FILTERS || q.filter_count > limits.max_variables {
        return None;
    }
    if q.filter_count == 0 {
        if !q.filters.is_null() {
            return None;
        }
    } else {
        for (dest, source) in tags
            .iter_mut()
            .zip(unsafe { array(arena, length, q.filters, q.filter_count) }?)
        {
            if source.length > limits.max_text {
                return None;
            }
            *dest = unsafe { input(arena, length, source.bytes, source.length) }?;
        }
    }
    let after = if q.after_time_length == 0 {
        if !q.after_time.is_null() || !q.after_id.is_null() || q.after_id_length != 0 {
            return None;
        }
        None
    } else {
        Some(BorrowedJournalCursor {
            time: unsafe { input(arena, length, q.after_time, q.after_time_length) }?,
            entry_id: unsafe { input(arena, length, q.after_id, q.after_id_length) }?,
        })
    };
    Some(BorrowedJournalQuery {
        name,
        start,
        stop,
        variables: BorrowedJournalFilters::from_slice(&tags[..q.filter_count]),
        after,
    })
}
/// Queue one bounded ReadJournal page on the original association. No implicit pagination,
/// reconnect, sorting or replay. Input pointers are not retained. Shared Rust codecs validate
/// the complete request before admission. Confirmed errors/Reject use take_negative.
/// # Safety
/// Exclusive initialized region; readable aligned query descriptors/byte extents are disjoint
/// from the whole region and valid for this call. No I/O or heap allocation occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_journal_request(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline_ms: u64,
    config: OpenIec61850ArenaJournalConfig,
    request: OpenIec61850ArenaJournalQuery,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
        || s.download.is_some()
        || s.upload.is_some()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.terminal != 0 {
        return s.terminal;
    }
    if deadline_ms > s.deadline || (s.have_clock && deadline_ms <= s.last_now) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(journal) = config.limits(s) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let mut tags = [&[][..]; FILTERS];
    let Some(query) = (unsafe { query(arena, length, request, journal, &mut tags) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if encode_read_journal_into(id, query, journal, s.item).is_err() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if s.runner
        .queue::<Infallible>(
            id,
            deadline_ms,
            BorrowedMmsRequest::ReadJournal {
                query,
                limits: journal,
            },
            limits(s),
        )
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}
fn requirements(
    id: u32,
    page: BorrowedJournalPage<'_>,
    limits: JournalLimits,
) -> Option<OpenIec61850ArenaJournalPage> {
    let mut result = OpenIec61850ArenaJournalPage {
        invoke_id: id,
        more_follows: u32::from(page.more_follows),
        entries: page.entries.len(),
        encoded_size: page.encoded_size,
        ..Default::default()
    };
    for e in page.entries.iter() {
        for n in [
            e.cursor.time.len(),
            e.cursor.entry_id.len(),
            e.originating_application.len(),
            e.annotation.map_or(0, <[u8]>::len),
        ] {
            result.bytes = result.bytes.checked_add(n)?;
        }
        if let Some((name, _)) = e.event {
            let (domain, item) = match name {
                ObjectName::VmdSpecific(v) | ObjectName::AssociationSpecific(v) => (&[][..], v),
                ObjectName::DomainSpecific { domain_id, item_id } => (domain_id, item_id),
            };
            result.bytes = result
                .bytes
                .checked_add(domain.len())?
                .checked_add(item.len())?;
        }
        result.variables = result.variables.checked_add(e.variables.len())?;
        for v in e.variables.iter() {
            result.bytes = result
                .bytes
                .checked_add(v.tag.len())?
                .checked_add(describe(v.value, limits.data)?.length)?;
        }
    }
    Some(result)
}
fn extent<T>(
    arena: *mut c_void,
    length: usize,
    pointer: *mut T,
    count: usize,
) -> Option<(*const u8, usize)> {
    let n = mem::size_of::<T>().checked_mul(count)?;
    if !valid_byte_range(pointer.cast(), n)
        || (count != 0 && !pointer.addr().is_multiple_of(mem::align_of::<T>()))
        || ranges_overlap(arena.cast(), length, pointer.cast(), n)
    {
        return None;
    }
    Some((pointer.cast(), n))
}
/// Atomically copy a whole correlated page into flat entry/variable arrays and a byte bank,
/// then retire its original ID. Wrong ID/service/profile, malformed values and quota refusal
/// preserve DATA and the pending request. Capacity refusal writes only page extents, leaving
/// all output arrays/bytes unchanged. Explicit config controls decoding; use the selected peer
/// profile and application quotas. Last copied entry supplies the exclusive continuation tuple.
/// # Safety
/// Exclusive live region; aligned writable outputs are mutually disjoint and disjoint from
/// the whole region. NULL arrays/bank are allowed only with zero capacity. Pointers in copied
/// descriptors remain valid only while their application byte bank remains unchanged.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "C ABI uses explicit independent output banks"
)]
pub unsafe extern "C" fn openiec61850_arena_client_take_journal(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    config: OpenIec61850ArenaJournalConfig,
    entries: *mut OpenIec61850ArenaJournalEntry,
    entry_capacity: usize,
    variables: *mut OpenIec61850ArenaJournalVariable,
    variable_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaJournalPage,
) -> i32 {
    let Some(e) = extent(arena, length, entries, entry_capacity) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(v) = extent(arena, length, variables, variable_capacity) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(b) = extent(arena, length, bytes, byte_capacity) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let extents = [
        e,
        v,
        b,
        (out.cast(), mem::size_of::<OpenIec61850ArenaJournalPage>()),
    ];
    for (i, a) in extents.iter().enumerate() {
        for z in &extents[i + 1..] {
            if ranges_overlap(a.0, a.1, z.0, z.1) {
                return OPENIEC61850_STATUS_INVALID_ARGUMENT;
            }
        }
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
        || s.download.is_some()
        || s.upload.is_some()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(journal) = config.limits(s) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok((id, page)) = decode_read_journal_borrowed(payload, journal) else {
        return FAILED;
    };
    if s.runner.pending_operation(id) != Some(MmsOperation::ReadJournal) {
        return FAILED;
    }
    let Some(meta) = requirements(id, page, journal) else {
        return FAILED;
    };
    if meta.entries > entry_capacity
        || meta.variables > variable_capacity
        || meta.bytes > byte_capacity
    {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let Ok(response) = s.runner.accept_response::<Infallible>(
        now_ms,
        MmsResponseLimits {
            journal,
            ..MmsResponseLimits::default()
        },
    ) else {
        return FAILED;
    };
    let BorrowedMmsResponseValue::ReadJournal(page) = response.value else {
        s.terminal = FAILED;
        return FAILED;
    };
    // Complete preflight guarantees all copy bounds and representable value descriptors.
    unsafe {
        publish(page, journal, entries, variables, bytes);
        out.write(meta);
    }
    s.awaiting_data = false;
    0
}
unsafe fn copy(bytes: *mut u8, offset: &mut usize, source: &[u8]) -> OpenIec61850ArenaIdentifier {
    let pointer = if source.is_empty() {
        ptr::null_mut()
    } else {
        let p = unsafe { bytes.add(*offset) };
        unsafe {
            ptr::copy_nonoverlapping(source.as_ptr(), p, source.len());
        }
        p
    };
    *offset += source.len();
    OpenIec61850ArenaIdentifier {
        bytes: pointer,
        length: source.len(),
    }
}
unsafe fn publish(
    page: BorrowedJournalPage<'_>,
    limits: JournalLimits,
    entries: *mut OpenIec61850ArenaJournalEntry,
    variables: *mut OpenIec61850ArenaJournalVariable,
    bytes: *mut u8,
) {
    unsafe {
        publish_at(page, limits, entries, variables, bytes, &mut (0, 0));
    }
}
unsafe fn publish_at(
    page: BorrowedJournalPage<'_>,
    limits: JournalLimits,
    entries: *mut OpenIec61850ArenaJournalEntry,
    variables: *mut OpenIec61850ArenaJournalVariable,
    bytes: *mut u8,
    cursor: &mut (usize, usize),
) {
    let (mut offset, mut variable_index) = *cursor;
    for (index, e) in page.entries.iter().enumerate() {
        let time = unsafe { copy(bytes, &mut offset, e.cursor.time) };
        let entry_id = unsafe { copy(bytes, &mut offset, e.cursor.entry_id) };
        let originating_application =
            unsafe { copy(bytes, &mut offset, e.originating_application) };
        let mut event_name = OpenIec61850ArenaListName {
            scope: 0,
            domain: ptr::null(),
            domain_length: 0,
            item: ptr::null(),
            item_length: 0,
        };
        let mut event_state = 0;
        if let Some((name, state)) = e.event {
            event_state = state;
            let (scope, domain, item) = match name {
                ObjectName::VmdSpecific(v) => (1, &[][..], v),
                ObjectName::AssociationSpecific(v) => (3, &[][..], v),
                ObjectName::DomainSpecific { domain_id, item_id } => (2, domain_id, item_id),
            };
            let domain = unsafe { copy(bytes, &mut offset, domain) };
            let item = unsafe { copy(bytes, &mut offset, item) };
            event_name = OpenIec61850ArenaListName {
                scope,
                domain: domain.bytes,
                domain_length: domain.length,
                item: item.bytes,
                item_length: item.length,
            };
        }
        let annotation = unsafe { copy(bytes, &mut offset, e.annotation.unwrap_or(&[])) };
        unsafe {
            entries.add(index).write(OpenIec61850ArenaJournalEntry {
                time,
                entry_id,
                originating_application,
                has_event: u32::from(e.event.is_some()),
                event_state,
                event_name,
                first_variable: variable_index,
                variable_count: e.variables.len(),
                has_annotation: u32::from(e.annotation.is_some()),
                annotation,
            });
        }
        for v in e.variables.iter() {
            let tag = unsafe { copy(bytes, &mut offset, v.tag) };
            let mut value = describe(v.value, limits.data).expect("preflight Data descriptor");
            if value.length != 0 {
                let p = unsafe { bytes.add(offset) };
                copy_value(v.value, limits.data, unsafe {
                    slice::from_raw_parts_mut(p, value.length)
                })
                .expect("preflight Data capacity");
                value.bytes = p;
                offset += value.length;
            }
            unsafe {
                variables
                    .add(variable_index)
                    .write(OpenIec61850ArenaJournalVariable { tag, value });
            }
            variable_index += 1;
        }
    }
    *cursor = (offset, variable_index);
}
