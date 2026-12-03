//! Bounded owned C file transfer and memory storage; no remote name is a local OS path.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_OPERATION_FAILED, OpenIec61850Bytes, OpenIec61850IedClient,
    OperationContext, blocking, boundary, bytes, deadline, handle, output, text,
};
use openiec61850_mms::{
    file_service::FileLimits,
    ied::files::{FileTransferLimits, RemoteFilePath},
};
use openiec61850_server::files::{FilePath, FileStore, MemoryFileStore};
use std::sync::Arc;
const MAXIMUM_FILE: usize = 16 * 1024 * 1024;
fn file_path(name: &str) -> Result<RemoteFilePath, i32> {
    RemoteFilePath::validate(name).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    RemoteFilePath::parse(name).map_err(|_| crate::OPENIEC61850_STATUS_RESOURCE_LIMIT)
}

fn upload_limits(max_chunks: usize) -> FileTransferLimits {
    FileTransferLimits {
        max_bytes: MAXIMUM_FILE as u64,
        max_chunks,
        wire: FileLimits {
            max_read_size: 512,
            ..FileLimits::default()
        },
    }
}
mod recovery;
pub use recovery::*;
pub(super) struct SavedUploadRecovery {
    pub(super) state: openiec61850_mms::ied::files::UploadRecovery,
    pub(super) destination: Vec<u8>,
}
/// Queue a copied-source upload through ObtainFile without I/O. poll_event completes
/// operation=6 only after reverse source Close and the peer's final ObtainFile ACK.
/// name is the destination; only source alias "upload.bin" is exposed, once at offset 0.
/// Content is copied (0..16 MiB), maximum_chunks is 1..65536, source blocks are at most
/// 512 bytes. One deadline covers all reverse requests. A correlated peer refusal
/// preserves the association. Other runtime failures disconnect. The remote outcome
/// may be uncertain. Nothing is replayed or opened locally.
/// # Safety
/// Exclusive live client; readable name/content spans disjoint from its handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_upload(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    content: OpenIec61850Bytes,
    maximum_chunks: usize,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if !(1..=65536).contains(&maximum_chunks) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let name = unsafe { text(name, 1024)? };
        let data = unsafe { bytes(content, MAXIMUM_FILE)? };
        let path = file_path(&name)?;
        let alias = file_path("upload.bin")?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let upload = client
            .client
            .begin_upload(&alias, &path, data, upload_limits(maximum_chunks), end)
            .map_err(|error| client.failure.record(error))?;
        super::polling::register(client, 6, upload.invoke_id(), end);
        client.upload_recovery = Some(SavedUploadRecovery {
            state: upload.recovery(),
            destination: name.into_bytes(),
        });
        client.upload = Some(upload);
        Ok(())
    })
}
/// Queue one remote FileDelete without transport I/O. Completion uses operation=7
/// and the request invoke ID; successful completion has an empty result.
/// Ordinary peer rejection preserves the association. Cancellation/transport loss
/// may leave the remote outcome unknown; there is no automatic replay.
/// # Safety
/// Exclusive live client and readable name span. Inputs are copied before return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_delete_file(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 1024)? };
        let path = file_path(&name)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .begin_delete_file(&path, end)
            .map_err(|error| client.failure.record(error.into()))?;
        super::polling::register(client, 7, id, end);
        Ok(())
    })
}

/// Queue one remote FileRename without transport I/O. Completion uses operation=8
/// and the request invoke ID, with an empty result on success. The peer determines
/// destination overwrite policy. Ordinary rejection preserves the association;
/// cancellation/transport loss may leave an uncertain result and never causes replay.
/// # Safety
/// Exclusive live client and readable source/destination spans, copied before return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_rename_file(
    client: *mut OpenIec61850IedClient,
    from: OpenIec61850Bytes,
    to: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let from = unsafe { text(from, 1024)? };
        let to = unsafe { text(to, 1024)? };
        let from = file_path(&from)?;
        let to = file_path(&to)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let id = client
            .client
            .begin_rename_file(&from, &to, end)
            .map_err(|error| client.failure.record(error.into()))?;
        super::polling::register(client, 8, id, end);
        Ok(())
    })
}

/// Caller-owned in-memory storage builder. Attaching consumes its contents, not the handle itself.
pub struct OpenIec61850MemoryFiles {
    pub(super) store: Option<MemoryFileStore>,
}
/// Create a bounded in-memory store (1..4096 names, 1..64 MiB aggregate).
/// # Safety
/// Aligned writable out pointer; on failure it is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_memory_files_create(
    maximum_files: usize,
    maximum_bytes: usize,
    out: *mut *mut OpenIec61850MemoryFiles,
) -> i32 {
    boundary(|| {
        if !(1..=4096).contains(&maximum_files) || !(1..=64 * 1024 * 1024).contains(&maximum_bytes)
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let store = MemoryFileStore::new(maximum_files, maximum_bytes)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe { output(out, OpenIec61850MemoryFiles { store: Some(store) }) }
    })
}
/// Seed a complete immutable file; existing destinations are rejected. Maximum single file 16 MiB.
/// # Safety
/// Live exclusive unconsumed handle, readable argument spans disjoint from it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_memory_files_put(
    files: *mut OpenIec61850MemoryFiles,
    name: OpenIec61850Bytes,
    content: OpenIec61850Bytes,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 1024)? };
        let content = unsafe { bytes(content, MAXIMUM_FILE)? };
        let path = FilePath::new(&name).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let files = unsafe { handle(files)? };
        let store = files
            .store
            .as_mut()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        store
            .commit(&path, Arc::from(content), false)
            .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)
    })
}
/// Destroy a storage builder. Attached contents remain owned by the server. Null is allowed.
/// # Safety
/// Unique live handle, destroy exactly once with no concurrent calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_memory_files_destroy(files: *mut OpenIec61850MemoryFiles) {
    if !files.is_null() {
        drop(unsafe { Box::from_raw(files) });
    }
}
/// Download a complete bounded file into the client's result slot. Use client_result to copy raw
/// file bytes without network replay. Failure clears the result; partial data is never published.
/// # Safety
/// Live exclusive client and readable name span. Limit must be 1..16 MiB.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_download(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    maximum_bytes: usize,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if !(1..=MAXIMUM_FILE).contains(&maximum_bytes) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let name = unsafe { text(name, 1024)? };
        let path = file_path(&name)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.result.clear();
        client.failure.clear();
        let limits = FileTransferLimits {
            max_bytes: u64::try_from(maximum_bytes)
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            ..FileTransferLimits::default()
        };
        let mut data = Vec::new();
        blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .download_to(
            &path,
            &mut data,
            limits,
            OperationContext::new(end, &client.clock, client.cancellation.as_ref()),
            |_, _| {},
        )
        .map_err(|error| client.failure.record(error))?;
        client.result = data;
        Ok(())
    })
}
/// Queue a bounded whole-file download without I/O; poll_event completes operation=5.
/// maximum_bytes is 1..16 MiB, maximum_chunks is 1..65536. One fixed deadline covers
/// FileOpen/Read/Close. No partial bytes are published; client_result copies only
/// after FileClose succeeds. Quota/stall failures close the peer handle when possible;
/// cancellation/transport failure disconnects. No retry or filesystem path is implied.
/// # Safety
/// Exclusive live client; readable remote name span disjoint from its handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_download(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    maximum_bytes: usize,
    maximum_chunks: usize,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        if !(1..=MAXIMUM_FILE).contains(&maximum_bytes) || !(1..=65536).contains(&maximum_chunks) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let path = file_path(&unsafe { text(name, 1024)? })?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let download = client
            .client
            .begin_download(
                &path,
                FileTransferLimits {
                    max_bytes: u64::try_from(maximum_bytes)
                        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
                    max_chunks: maximum_chunks,
                    ..FileTransferLimits::default()
                },
                end,
            )
            .map_err(|error| client.failure.record(error))?;
        super::polling::register(client, 5, download.initial_invoke_id(), end);
        client.download = Some(download);
        Ok(())
    })
}
/// Upload copied bytes using reverse MMS file services; maximum 16 MiB, no automatic retry.
/// # Safety
/// Live exclusive client; readable name/content spans disjoint from the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_upload(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    content: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 1024)? };
        let data = unsafe { bytes(content, MAXIMUM_FILE)? };
        let path = file_path(&name)?;
        let alias = file_path("upload.bin")?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        let length = u64::try_from(data.len()).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .upload_from(
            &alias,
            &path,
            &mut data.as_slice(),
            length,
            upload_limits(FileTransferLimits::default().max_chunks),
            OperationContext::new(end, &client.clock, client.cancellation.as_ref()),
            |_, _| {},
        )
        .map_err(|error| client.failure.record(error))?;
        Ok(())
    })
}
/// Delete one validated remote name; timeout may leave the remote outcome unknown.
/// # Safety
/// Live exclusive client and readable name span.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_delete_file(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 1024)? };
        let path = file_path(&name)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .delete_file(
            &path,
            OperationContext::new(end, &client.clock, client.cancellation.as_ref()),
        )
        .map_err(|error| client.failure.record(error))
    })
}
