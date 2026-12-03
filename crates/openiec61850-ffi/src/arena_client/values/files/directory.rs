//! Copied directory pages using the bounded shared file service contracts.
mod scan;
use super::{
    BorrowedFileName, BorrowedFileRequest, BorrowedFileResponse, BorrowedMmsRequest,
    BorrowedMmsResponseValue, COMPONENTS, FAILED, Infallible, MmsOperation, MmsResponseLimits,
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaIdentifier, c_void, checkpoint, components,
    decode_file_response_borrowed, file_admission_status, file_limits, limits, mem, output, ptr,
    ranges_overlap, state, valid_byte_range,
};
use openiec61850_mms::file_service::{BorrowedFileDirectoryResponse, FileOperation};
pub use scan::*;
/// Optional specification and exclusive continuation, with no implicit path parsing.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaDirectoryQuery {
    /// NULL for absent specification; otherwise readable component array.
    pub specification: *const OpenIec61850ArenaIdentifier,
    /// Zero when absent, otherwise 1..=16 components of 1..=256 bytes each.
    pub specification_count: usize,
    /// NULL for no marker; otherwise exact FileName component array.
    pub after: *const OpenIec61850ArenaIdentifier,
    /// Zero when absent, otherwise 1..=16; copied components can be reused here.
    pub after_count: usize,
}
/// One copied entry; its name is a range in the application component array.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaDirectoryEntry {
    /// First name component index.
    pub component_start: usize,
    /// Exact component count.
    pub component_count: usize,
    /// Size in octets.
    pub size: u32,
    /// lastModified is present, 0/1.
    pub has_modified: u32,
    /// Raw optional GeneralizedTime copied into application bytes, otherwise NULL.
    pub modified: *const u8,
    /// Timestamp octet count, no terminator.
    pub modified_length: usize,
}
/// Complete page metadata; capacity refusal changes only this record.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaDirectoryPage {
    /// Original response ID.
    pub invoke_id: u32,
    /// moreFollows, 0/1; shared default is false.
    pub more_follows: u32,
    /// Required/copied entries.
    pub entries: usize,
    /// Required/copied name components.
    pub components: usize,
    /// Name and timestamp octets.
    pub bytes: usize,
}
/// Queue one page with explicit ID/deadline; absent names require zero count and NULL.
/// Exact marker components are application-owned. No automatic scan, sorting or retry.
/// RESOURCE_LIMIT reports a request exceeding the negotiated or empty framed queue budget.
/// # Safety
/// Exclusive live client; readable aligned arrays/components disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_file_directory(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline_ms: u64,
    query: OpenIec61850ArenaDirectoryQuery,
) -> i32 {
    let mut specification = [&[][..]; COMPONENTS];
    let mut after = [&[][..]; COMPONENTS];
    for (array, count, storage) in [
        (
            query.specification,
            query.specification_count,
            &mut specification,
        ),
        (query.after, query.after_count, &mut after),
    ] {
        if (count == 0 && !array.is_null())
            || (count != 0 && !unsafe { components(arena, length, array, count, storage) })
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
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
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.directory.is_some() || s.download.is_some() || s.upload.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.terminal != 0 {
        return s.terminal;
    }
    if deadline_ms > s.deadline || (s.have_clock && deadline_ms <= s.last_now) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let request = BorrowedFileRequest::Directory {
        specification: (query.specification_count != 0)
            .then(|| BorrowedFileName::from_slice(&specification[..query.specification_count])),
        after: (query.after_count != 0)
            .then(|| BorrowedFileName::from_slice(&after[..query.after_count])),
    };
    let files = file_limits(s.maximum_pdu);
    if openiec61850_mms::file_service::encode_file_request_into(id, request, files, s.item).is_err()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    s.runner
        .queue::<Infallible>(
            id,
            deadline_ms,
            BorrowedMmsRequest::File {
                request,
                limits: files,
            },
            limits(s),
        )
        .map_or_else(|error| file_admission_status(&error), |()| 0)
}
fn plan(
    id: u32,
    page: BorrowedFileDirectoryResponse<'_>,
) -> Option<OpenIec61850ArenaDirectoryPage> {
    let mut r = OpenIec61850ArenaDirectoryPage {
        invoke_id: id,
        more_follows: u32::from(page.more_follows),
        entries: page.entries.len(),
        ..Default::default()
    };
    for entry in page.entries.iter() {
        r.components = r.components.checked_add(entry.name.len())?;
        for name in entry.name.iter() {
            r.bytes = r.bytes.checked_add(name.len())?;
        }
        r.bytes = r
            .bytes
            .checked_add(entry.attributes.last_modified.map_or(0, <[u8]>::len))?;
    }
    Some(r)
}
fn array_extent<T>(array: *mut T, count: usize) -> Option<usize> {
    let bytes = count.checked_mul(mem::size_of::<T>())?;
    (valid_byte_range(array.cast(), bytes)
        && (count == 0 || array.addr().is_multiple_of(mem::align_of::<T>())))
    .then_some(bytes)
}
/// Copy a complete page into disjoint entry/component/blob arrays. maximum_entries is an
/// explicit response policy, 1..=1024. Policy refusal retains DATA/ID; capacity refusal
/// writes only required page metadata and preserves every array for retry.
/// This is a page observation, not a whole catalog snapshot or cycle/duplicate validator.
/// # Safety
/// Exclusive live client; aligned writable arrays/page and blob are mutually disjoint and
/// disjoint from the entire region. NULL arrays only with zero capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_file_directory(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    maximum_entries: usize,
    entries: *mut OpenIec61850ArenaDirectoryEntry,
    entry_capacity: usize,
    names: *mut OpenIec61850ArenaIdentifier,
    name_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaDirectoryPage,
) -> i32 {
    if !(1..=1024).contains(&maximum_entries)
        || !valid_outputs(
            arena,
            length,
            entries,
            entry_capacity,
            names,
            name_capacity,
            bytes,
            byte_capacity,
            out,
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
    if s.directory.is_some() || s.download.is_some() || s.upload.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut files = file_limits(s.maximum_pdu);
    files.max_directory_entries = maximum_entries;
    let Ok((id, BorrowedFileResponse::Directory(page))) =
        decode_file_response_borrowed(payload, files)
    else {
        return FAILED;
    };
    if s.runner.pending_operation(id) != Some(MmsOperation::File(FileOperation::Directory)) {
        return FAILED;
    }
    let Some(meta) = plan(id, page) else {
        return FAILED;
    };
    if meta.entries > entry_capacity
        || meta.components > name_capacity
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
            files,
            ..MmsResponseLimits::default()
        },
    ) else {
        return FAILED;
    };
    let BorrowedMmsResponseValue::File(BorrowedFileResponse::Directory(page)) = response.value
    else {
        s.terminal = FAILED;
        return FAILED;
    };
    unsafe {
        copy_page(page, entries, names, bytes, (0, 0));
    }
    s.awaiting_data = false;
    unsafe {
        out.write(meta);
    }
    0
}

// SAFETY: shared decoder prevalidated the complete page; the caller preflighted all
// required extents and mutual disjointness before accepting the response. No fallible I/O.
unsafe fn copy_page(
    page: BorrowedFileDirectoryResponse<'_>,
    entries: *mut OpenIec61850ArenaDirectoryEntry,
    names: *mut OpenIec61850ArenaIdentifier,
    bytes: *mut u8,
    cursor: (usize, usize),
) -> (usize, usize) {
    let (mut component, mut offset) = cursor;
    for (index, entry) in page.entries.iter().enumerate() {
        let mut record = OpenIec61850ArenaDirectoryEntry {
            component_start: component,
            component_count: entry.name.len(),
            size: entry.attributes.size,
            has_modified: u32::from(entry.attributes.last_modified.is_some()),
            ..Default::default()
        };
        for name in entry.name.iter() {
            let dest = unsafe { bytes.add(offset) };
            unsafe {
                ptr::copy_nonoverlapping(name.as_ptr(), dest, name.len());
                names.add(component).write(OpenIec61850ArenaIdentifier {
                    bytes: dest,
                    length: name.len(),
                });
            }
            component += 1;
            offset += name.len();
        }
        if let Some(time) = entry.attributes.last_modified {
            record.modified_length = time.len();
            if !time.is_empty() {
                let dest = unsafe { bytes.add(offset) };
                unsafe {
                    ptr::copy_nonoverlapping(time.as_ptr(), dest, time.len());
                }
                record.modified = dest;
                offset += time.len();
            }
        }
        unsafe {
            entries.add(index).write(record);
        }
    }
    (component, offset)
}

#[allow(
    clippy::too_many_arguments,
    reason = "Validate the independent C output extents without retaining pointers"
)]
fn valid_outputs(
    arena: *mut c_void,
    length: usize,
    entries: *mut OpenIec61850ArenaDirectoryEntry,
    entry_capacity: usize,
    names: *mut OpenIec61850ArenaIdentifier,
    name_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaDirectoryPage,
) -> bool {
    let Some(entry_bytes) = array_extent(entries, entry_capacity) else {
        return false;
    };
    let Some(name_bytes) = array_extent(names, name_capacity) else {
        return false;
    };
    if !output(arena, length, out) || !valid_byte_range(bytes, byte_capacity) {
        return false;
    }
    let regions = [
        (entries.cast::<u8>(), entry_bytes),
        (names.cast::<u8>(), name_bytes),
        (bytes, byte_capacity),
        (
            out.cast::<u8>(),
            mem::size_of::<OpenIec61850ArenaDirectoryPage>(),
        ),
    ];
    for (i, &(pointer, count)) in regions.iter().enumerate() {
        if ranges_overlap(arena.cast(), length, pointer, count)
            || regions[..i]
                .iter()
                .any(|&(other, n)| ranges_overlap(pointer, count, other, n))
        {
            return false;
        }
    }
    true
}
