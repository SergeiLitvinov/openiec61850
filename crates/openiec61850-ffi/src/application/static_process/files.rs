//! File-service quotas with explicit successful transfer of a memory-store builder.
use crate::application::{
    OpenIec61850MemoryFiles, OpenIec61850Model, boundary, handle, ranges_overlap, valid_byte_range,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_server::{
    files::FileServiceLimits,
    fixed_model::{FixedMmsModel, FixedModelError, StaticFileService, StaticFileServiceProfile},
};
use std::mem;

/// Initial service quotas. Storage is supplied explicitly; no file contents are inferred.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticFileService {
    /// 1..1024 handles across the service.
    pub handles: usize,
    /// 1..handles for each association.
    pub handles_per_association: usize,
    /// At least file_bytes, at most 64 MiB retained snapshots/uploads.
    pub snapshot_bytes: usize,
    /// 1..16 MiB per file.
    pub file_bytes: usize,
    /// 1..65500 payload bytes in FileRead.
    pub chunk_bytes: usize,
    /// 1..4096 entries per directory page.
    pub directory_entries: usize,
}
impl OpenIec61850StaticFileService {
    pub(in crate::application) fn row(self) -> StaticFileService {
        StaticFileService {
            limits: FileServiceLimits {
                handles: self.handles,
                handles_per_association: self.handles_per_association,
                snapshot_bytes: self.snapshot_bytes,
                file_bytes: self.file_bytes,
                chunk_bytes: self.chunk_bytes,
                directory_entries: self.directory_entries,
            },
        }
    }
}
/// Complete static file-service profile; the original six-field descriptor is unchanged.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticFileServiceProfile {
    /// Initial service quotas.
    pub service: OpenIec61850StaticFileService,
    /// More than directory_entries, at most 1048576 candidates per protected request.
    pub directory_scan_entries: usize,
}
impl OpenIec61850StaticFileServiceProfile {
    pub(in crate::application) fn row(self) -> StaticFileServiceProfile {
        StaticFileServiceProfile {
            service: self.service.row(),
            directory_scan_entries: self.directory_scan_entries,
        }
    }
}

pub(in crate::application) fn apply_profile(
    model: &mut FixedMmsModel,
    files: &mut OpenIec61850MemoryFiles,
    config: OpenIec61850StaticFileServiceProfile,
    budget: usize,
) -> Result<(), i32> {
    let row = config.row();
    model
        .validate_static_file_service_profile(row, budget)
        .map_err(|error| status(&error))?;
    let store = files
        .store
        .take()
        .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
    model
        .apply_static_file_service_profile(row, Box::new(store), budget)
        .expect("preflight validated unchanged model and identical profile");
    Ok(())
}

/// Install all file-service quotas, transferring the builder's storage only on success.
/// Budget 1..8 MiB, including the complete descriptor. No storage I/O or callbacks.
/// Rejected admission preserves both model and builder. Attach before serving.
/// # Safety
/// Distinct exclusive live model and unconsumed store handles; no concurrency/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_file_service_profile(
    model: *mut OpenIec61850Model,
    config: OpenIec61850StaticFileServiceProfile,
    files: *mut OpenIec61850MemoryFiles,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        disjoint(model, files)?;
        let model = unsafe { handle(model)? };
        let files = unsafe { handle(files)? };
        apply_profile(&mut model.model, files, config, max_input_octets)
    })
}

pub(in crate::application) fn status(error: &FixedModelError) -> i32 {
    match error {
        FixedModelError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
        _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
    }
}
pub(in crate::application) fn disjoint<T, U>(dest: *mut T, files: *mut U) -> Result<(), i32> {
    if dest.is_null()
        || !dest.is_aligned()
        || files.is_null()
        || !files.is_aligned()
        || !valid_byte_range(dest.cast(), mem::size_of::<T>())
        || !valid_byte_range(files.cast(), mem::size_of::<U>())
        || ranges_overlap(
            dest.cast(),
            mem::size_of::<T>(),
            files.cast(),
            mem::size_of::<U>(),
        )
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(())
}
pub(in crate::application) fn apply(
    model: &mut FixedMmsModel,
    files: &mut OpenIec61850MemoryFiles,
    config: OpenIec61850StaticFileService,
    budget: usize,
) -> Result<(), i32> {
    let row = config.row();
    model
        .validate_static_file_service(row, budget)
        .map_err(|error| status(&error))?;
    // Exclusive access: every fallible quota/replacement check precedes ownership transfer.
    let store = files
        .store
        .take()
        .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
    model
        .apply_static_file_service(row, Box::new(store), budget)
        .expect("preflight validated the unchanged model and identical quotas");
    Ok(())
}
/// Install initial file quotas with an explicit memory store before serving.
/// Contents transfer only on success; builder handle remains valid but consumed.
/// Rejected replacement preserves old files/handles/uploads and the supplied builder.
/// Budget 1..8 MiB, covering the descriptor. No store operations, callbacks or I/O.
/// # Safety
/// Distinct exclusive live model and unconsumed store handles, no concurrent/reentrant calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_file_service(
    model: *mut OpenIec61850Model,
    config: OpenIec61850StaticFileService,
    files: *mut OpenIec61850MemoryFiles,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        disjoint(model, files)?;
        let model = unsafe { handle(model)? };
        let files = unsafe { handle(files)? };
        apply(&mut model.model, files, config, max_input_octets)
    })
}
/// Configure an attached file service's Directory scan quota before serving.
/// Must exceed its page size and be at most 1048576. Default is 8192.
/// No attached service returns INVALID_STATE; invalid quota returns INVALID_ARGUMENT.
/// Failure preserves the quota and retained file state. No callbacks or storage I/O.
/// # Safety
/// Exclusive live model handle, no concurrent/reentrant calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_set_file_directory_scan_entries(
    model: *mut OpenIec61850Model,
    maximum: usize,
) -> i32 {
    boundary(|| {
        let model = unsafe { handle(model)? };
        configure_directory_scan(&mut model.model, maximum)
    })
}

/// Set the timeout in milliseconds for future server-side ObtainFile transfers.
/// Storage must be attached and timeout_ms must be positive.
/// # Safety
/// Exclusive live model handle, without concurrent calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_set_file_upload_timeout(
    model: *mut OpenIec61850Model,
    timeout_ms: u64,
) -> i32 {
    boundary(|| configure_upload_timeout(&mut unsafe { handle(model)? }.model, timeout_ms))
}

/// Read the timeout for new ObtainFile transfers. Output is unchanged on error.
/// # Safety
/// Exclusive live model handle and a distinct writable uint64_t output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_get_file_upload_timeout(
    model: *mut OpenIec61850Model,
    out: *mut u64,
) -> i32 {
    boundary(|| {
        disjoint(model, out)?;
        let timeout = unsafe { handle(model)? }
            .model
            .file_upload_timeout_ms()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe { out.write(timeout) };
        Ok(())
    })
}

pub(in crate::application) fn configure_upload_timeout(
    model: &mut FixedMmsModel,
    timeout_ms: u64,
) -> Result<(), i32> {
    let timeout_ms =
        core::num::NonZeroU64::new(timeout_ms).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    model
        .set_file_upload_timeout(timeout_ms)
        .map_err(|_| OPENIEC61850_STATUS_INVALID_STATE)
}

pub(in crate::application) fn configure_directory_scan(
    model: &mut FixedMmsModel,
    maximum: usize,
) -> Result<(), i32> {
    if model.file_directory_scan_entries().is_none() {
        return Err(OPENIEC61850_STATUS_INVALID_STATE);
    }
    model
        .set_file_directory_scan_entries(maximum)
        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
}

#[cfg(test)]
mod tests;
