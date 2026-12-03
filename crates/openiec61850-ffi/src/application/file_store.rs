//! Explicit caller storage adapter; no host paths or implicit filesystem access.
use super::static_process::files::{OpenIec61850StaticFileServiceProfile, status};
use super::{OpenIec61850Bytes, OpenIec61850Model, boundary, handle};
use crate::OPENIEC61850_STATUS_INVALID_ARGUMENT;
use openiec61850_server::files::{FileBytes, FileFailure, FileMetadata, FilePath, FileStore};
use openiec61850_server::fixed_model::FixedMmsModel;
use std::ffi::c_void;

/// Copy an immutable complete snapshot into output. Nonnegative byte count must fit
/// capacity; zero is an empty file. Negative storage errors use the driver mapping.
/// No partial success: the bytes must describe one consistent snapshot.
pub type OpenIec61850FileSnapshotCallback =
    Option<unsafe extern "C" fn(*mut c_void, OpenIec61850Bytes, *mut u8, usize) -> isize>;
/// Atomic commit: 0=success; negative storage error. replace is exactly 0 or 1.
/// Failure preserves the destination. Input spans are borrowed only for this call.
pub type OpenIec61850FileCommitCallback =
    Option<unsafe extern "C" fn(*mut c_void, OpenIec61850Bytes, OpenIec61850Bytes, u8) -> i32>;
/// Remove exactly one name: 0=success; negative storage error.
pub type OpenIec61850FileDeleteCallback =
    Option<unsafe extern "C" fn(*mut c_void, OpenIec61850Bytes) -> i32>;
/// Atomic rename without overwriting: 0=success; negative storage error.
/// Failure preserves source and destination.
pub type OpenIec61850FileRenameCallback =
    Option<unsafe extern "C" fn(*mut c_void, OpenIec61850Bytes, OpenIec61850Bytes) -> i32>;
/// One lexical successor: 1=row, 0=end, negative=storage error. A row must match
/// prefix and be strictly after the supplied marker. Absent marker has null data,
/// zero length. Write the UTF-8 relative name into name_output (capacity 1024), its
/// length into name_length, and unsigned32 file size into file_size. No terminator.
/// Each callback must perform bounded work; snapshots of a live directory are not implied.
pub type OpenIec61850FileNextCallback = Option<
    unsafe extern "C" fn(
        *mut c_void,
        OpenIec61850Bytes,
        OpenIec61850Bytes,
        *mut u8,
        usize,
        *mut usize,
        *mut u32,
    ) -> i32,
>;
/// Release the owned storage context exactly once after successful attachment.
pub type OpenIec61850FileStoreDestroyCallback = Option<unsafe extern "C" fn(*mut c_void)>;

/// Application storage callbacks; all six required. Negative storage errors:
/// -1=missing, -2=exists, -3=denied, -4=resource, -5=invalid, -6=name; others=backend I/O.
/// No callbacks execute during admission. Ownership transfers only on successful
/// attachment; failure leaves the context with the caller and does not call destroy.
/// All methods run inline, must not unwind, retain borrowed pointers, or reenter
/// this model/server. Work must be bounded. The context must support being moved
/// between threads with its owner; no concurrent access is permitted. Filesystem
/// implementations must prevent traversal and symlink races using capabilities,
/// and guarantee immutable snapshots and atomic commit/rename themselves.
/// This heap-backed adapter is not the caller-memory/no-alloc runtime profile.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850FileStoreDriver {
    /// Owned application context, released only by destroy after attachment.
    pub context: *mut c_void,
    /// Complete immutable snapshot copy.
    pub snapshot: OpenIec61850FileSnapshotCallback,
    /// Atomic upload commit.
    pub commit: OpenIec61850FileCommitCallback,
    /// Delete one name.
    pub delete: OpenIec61850FileDeleteCallback,
    /// Atomic non-overwriting rename.
    pub rename: OpenIec61850FileRenameCallback,
    /// One lexical directory successor.
    pub next: OpenIec61850FileNextCallback,
    /// Exactly-once release after successful ownership transfer.
    pub destroy: OpenIec61850FileStoreDestroyCallback,
}
struct OwnedFileStore(OpenIec61850FileStoreDriver);
// SAFETY: attachment requires the caller context to be transferable with its owner.
// All callbacks are invoked through exclusively used model/server handles.
unsafe impl Send for OwnedFileStore {}
impl Drop for OwnedFileStore {
    fn drop(&mut self) {
        if let Some(callback) = self.0.destroy {
            unsafe { callback(self.0.context) };
        }
    }
}
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
fn failure(code: isize) -> FileFailure {
    match code {
        -1 => FileFailure::Missing,
        -2 => FileFailure::Exists,
        -3 => FileFailure::Denied,
        -4 => FileFailure::Resource,
        -5 => FileFailure::Invalid,
        -6 => FileFailure::Name,
        _ => FileFailure::Io,
    }
}
fn completed(code: i32) -> Result<(), FileFailure> {
    match code {
        0 => Ok(()),
        n if n < 0 => Err(failure(n as isize)),
        _ => Err(FileFailure::Invalid),
    }
}
impl FileStore for OwnedFileStore {
    fn snapshot(&self, name: &FilePath, maximum: usize) -> Result<FileBytes, FileFailure> {
        if maximum > 16 * 1024 * 1024 {
            return Err(FileFailure::Resource);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(maximum)
            .map_err(|_| FileFailure::Resource)?;
        bytes.resize(maximum, 0);
        let count = unsafe {
            self.0.snapshot.ok_or(FileFailure::Invalid)?(
                self.0.context,
                span(name.as_str().as_bytes()),
                bytes.as_mut_ptr(),
                maximum,
            )
        };
        if count < 0 {
            return Err(failure(count));
        }
        let count = usize::try_from(count).map_err(|_| FileFailure::Resource)?;
        if count > maximum {
            return Err(FileFailure::Resource);
        }
        bytes.truncate(count);
        Ok(FileBytes::from(bytes))
    }
    fn commit(
        &mut self,
        name: &FilePath,
        data: FileBytes,
        replace: bool,
    ) -> Result<(), FileFailure> {
        if data.len() > 16 * 1024 * 1024 {
            return Err(FileFailure::Resource);
        }
        completed(unsafe {
            self.0.commit.ok_or(FileFailure::Invalid)?(
                self.0.context,
                span(name.as_str().as_bytes()),
                span(&data),
                u8::from(replace),
            )
        })
    }
    fn delete(&mut self, name: &FilePath) -> Result<(), FileFailure> {
        completed(unsafe {
            self.0.delete.ok_or(FileFailure::Invalid)?(
                self.0.context,
                span(name.as_str().as_bytes()),
            )
        })
    }
    fn rename(&mut self, old: &FilePath, new: &FilePath) -> Result<(), FileFailure> {
        completed(unsafe {
            self.0.rename.ok_or(FileFailure::Invalid)?(
                self.0.context,
                span(old.as_str().as_bytes()),
                span(new.as_str().as_bytes()),
            )
        })
    }
    fn directory(
        &self,
        prefix: &str,
        after: Option<&str>,
        maximum: usize,
    ) -> Result<Vec<FileMetadata>, FileFailure> {
        if maximum > 4097 {
            return Err(FileFailure::Resource);
        }
        let mut rows = Vec::<FileMetadata>::new();
        rows.try_reserve_exact(maximum)
            .map_err(|_| FileFailure::Resource)?;
        for _ in 0..maximum {
            let mut name = [0u8; 1024];
            let mut length = 0;
            let mut size = 0;
            let marker = rows.last().map(|row| row.name.as_str()).or(after);
            let after = marker.map_or(
                OpenIec61850Bytes {
                    data: std::ptr::null(),
                    length: 0,
                },
                |m| span(m.as_bytes()),
            );
            let result = unsafe {
                self.0.next.ok_or(FileFailure::Invalid)?(
                    self.0.context,
                    span(prefix.as_bytes()),
                    after,
                    name.as_mut_ptr(),
                    name.len(),
                    &raw mut length,
                    &raw mut size,
                )
            };
            match result {
                0 => break,
                1 => {}
                n if n < 0 => return Err(failure(n as isize)),
                _ => return Err(FileFailure::Invalid),
            }
            if !(1..=name.len()).contains(&length) {
                return Err(FileFailure::Resource);
            }
            let name = std::str::from_utf8(&name[..length]).map_err(|_| FileFailure::Name)?;
            let path = FilePath::new(name)?;
            if !name.starts_with(prefix) || marker.is_some_and(|m| name <= m) {
                return Err(FileFailure::Invalid);
            }
            rows.push(FileMetadata { name: path, size });
        }
        Ok(rows)
    }
}

pub(super) fn attach(
    model: &mut FixedMmsModel,
    config: OpenIec61850StaticFileServiceProfile,
    driver: OpenIec61850FileStoreDriver,
    budget: usize,
) -> Result<(), i32> {
    if driver.snapshot.is_none()
        || driver.commit.is_none()
        || driver.delete.is_none()
        || driver.rename.is_none()
        || driver.next.is_none()
        || driver.destroy.is_none()
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let row = config.row();
    model
        .validate_static_file_service_profile(row, budget)
        .map_err(|error| status(&error))?;
    // No fallible admission remains after taking context ownership.
    model
        .apply_static_file_service_profile(row, Box::new(OwnedFileStore(driver)), budget)
        .expect("complete profile preflight validated unchanged model");
    Ok(())
}

/// Attach explicit caller storage and its complete quota profile before serving.
/// Successful attachment transfers driver context ownership; failure never invokes
/// callbacks/destroy and preserves the previous model. Budget 1..8 MiB includes profile.
/// # Safety
/// Exclusive live model; driver satisfies its lifetime, Send and atomic-storage contract.
/// Driver context must not alias the model or reenter it through any callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_attach_file_store(
    model: *mut OpenIec61850Model,
    config: OpenIec61850StaticFileServiceProfile,
    driver: OpenIec61850FileStoreDriver,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let model = unsafe { handle(model)? };
        attach(&mut model.model, config, driver, max_input_octets)
    })
}
#[cfg(test)]
mod tests;
