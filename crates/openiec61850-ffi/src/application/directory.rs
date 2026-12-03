//! Owned directory traversal and indexed caller-buffer access; no implicit I/O.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes,
    OpenIec61850IedClient, boundary, copy_result, deadline, handle, ranges_overlap, text,
};
use openiec61850_mms::{
    client::FileEntry,
    ied::files::{DirectoryLimits, RemoteFilePath},
};
use std::mem;

/// Whole-query C directory limits, independent of wire/PDU limits.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850FileDirectoryLimits {
    /// 1..65536 requested pages.
    pub maximum_pages: usize,
    /// 1..65536 retained entries.
    pub maximum_entries: usize,
    /// 1..16 MiB aggregate name bytes; duplicate tracking uses additional bounded memory.
    pub maximum_name_bytes: usize,
}
/// Metadata for one retained row; name components remain opaque wire identifiers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850FileDirectoryEntry {
    /// Ordered components, copied independently by directory_component.
    pub components: usize,
    /// Advertised byte size, not a local filesystem size.
    pub size: u32,
    /// 0=absent,1=present GeneralizedTime wire value.
    pub has_last_modified: u8,
    /// Optional GeneralizedTime byte count, copied by directory_last_modified.
    pub last_modified_length: usize,
}
/// Queue directory traversal without I/O. Empty path selects the peer root; other
/// paths must be valid bounded relative remote names, without added wildcards.
/// Operation=9 retains the first invoke ID across pages. No partial rows are exposed.
/// Successful rows are copied by directory_count/entry/component/last_modified;
/// ordinary client_result is empty. Accepted polling begins invalidate prior rows.
/// Negative/quota/progress failures after a response preserve the association;
/// cancellation, malformed wire or transport loss is terminal. No requests are replayed.
/// # Safety
/// Exclusive live client; readable path span. Content is copied before returning.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_file_directory(
    client: *mut OpenIec61850IedClient,
    path: OpenIec61850Bytes,
    limits: OpenIec61850FileDirectoryLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if !(1..=65536).contains(&limits.maximum_pages)
            || !(1..=65536).contains(&limits.maximum_entries)
            || !(1..=16 * 1024 * 1024).contains(&limits.maximum_name_bytes)
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let path = unsafe { text(path, 1024)? };
        let path = if path.is_empty() {
            None
        } else {
            Some(RemoteFilePath::parse(&path).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?)
        };
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let directory = client
            .client
            .begin_file_directory(
                path.as_ref(),
                DirectoryLimits {
                    max_pages: limits.maximum_pages,
                    max_entries: limits.maximum_entries,
                    max_name_bytes: limits.maximum_name_bytes,
                    ..DirectoryLimits::default()
                },
                end,
            )
            .map_err(|error| client.failure.record(error))?;
        super::polling::register(client, 9, directory.initial_invoke_id(), end);
        client.directory = Some(directory);
        Ok(())
    })
}
fn rows(client: &OpenIec61850IedClient) -> Result<&[FileEntry], i32> {
    if client.pending.is_some() {
        return Err(OPENIEC61850_STATUS_INVALID_STATE);
    }
    client
        .directory_result
        .as_deref()
        .ok_or(OPENIEC61850_STATUS_INVALID_STATE)
}
fn validate_out<T>(client: *mut OpenIec61850IedClient, out: *mut T) -> Result<(), i32> {
    if out.is_null()
        || !out.is_aligned()
        || ranges_overlap(
            client.cast(),
            mem::size_of::<OpenIec61850IedClient>(),
            out.cast(),
            mem::size_of::<T>(),
        )
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(())
}
/// Copy the complete retained directory's entry count, including zero. No I/O.
/// Unfinished/failed traversal or a subsequent accepted polling operation is invalid state.
/// # Safety
/// Exclusive live client; aligned writable out disjoint from the handle. Failure preserves out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_directory_count(
    client: *mut OpenIec61850IedClient,
    out: *mut usize,
) -> i32 {
    boundary(|| {
        validate_out(client, out)?;
        let client = unsafe { handle(client)? };
        let count = rows(client)?.len();
        unsafe {
            out.write(count);
        }
        Ok(())
    })
}
/// Copy one zero-based retained row's metadata without I/O; failure preserves out.
/// # Safety
/// Exclusive live client; aligned writable out disjoint from the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_directory_entry(
    client: *mut OpenIec61850IedClient,
    index: usize,
    out: *mut OpenIec61850FileDirectoryEntry,
) -> i32 {
    boundary(|| {
        validate_out(client, out)?;
        let client = unsafe { handle(client)? };
        let row = rows(client)?
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let value = OpenIec61850FileDirectoryEntry {
            components: row.components.len(),
            size: row.size,
            has_last_modified: u8::from(row.last_modified.is_some()),
            last_modified_length: row.last_modified.as_ref().map_or(0, Vec::len),
        };
        unsafe {
            out.write(value);
        }
        Ok(())
    })
}
/// Copy one opaque name component, indexed from zero, without a trailing NUL or I/O.
/// Buffer-too-small reports required bytes and leaves the buffer untouched; retry is pure.
/// # Safety
/// Exclusive live client; writable buffer/required with valid disjoint extents, disjoint from handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_directory_component(
    client: *mut OpenIec61850IedClient,
    index: usize,
    component: usize,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let owner = client;
        let client = unsafe { handle(client)? };
        let data = rows(client)?
            .get(index)
            .and_then(|row| row.components.get(component))
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe { copy_result(owner, data, buffer, capacity, required) }
    })
}
/// Copy optional GeneralizedTime wire bytes without trailing NUL or I/O. Absence
/// copies zero bytes; distinguish absence from presence through directory_entry.
/// Buffer-too-small reports required bytes and leaves the buffer untouched.
/// # Safety
/// Exclusive live client; writable buffer/required with valid disjoint extents, disjoint from handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_directory_last_modified(
    client: *mut OpenIec61850IedClient,
    index: usize,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let owner = client;
        let client = unsafe { handle(client)? };
        let row = rows(client)?
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            copy_result(
                owner,
                row.last_modified.as_deref().unwrap_or_default(),
                buffer,
                capacity,
                required,
            )
        }
    })
}
