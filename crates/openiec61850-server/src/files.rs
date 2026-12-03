//! Bounded application storage and association-owned MMS file service.
//! ISO 9506-2 Ed.2; PROVISIONAL. No remote name is used as a local OS path.
use alloc::boxed::Box;
use alloc::string::String;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
mod directory;
#[cfg(all(feature = "sqlite-files", any(windows, unix)))]
mod sqlite;
#[cfg(all(feature = "sqlite-files", any(windows, unix)))]
pub use sqlite::SqliteFileStore;
mod response_budget;
#[cfg(test)]
mod tests;
mod upload;
use crate::{authorization::AuthorizedService, report_control::AssociationId};
use alloc::collections::BTreeMap;
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Arc;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc;
use openiec61850_mms::error_pdu::{
    ConfirmedErrorPdu, ErrorClass, ErrorPduLimits, ServiceError, encode_confirmed_error_into,
};
use openiec61850_mms::{file_service as wire, ied::files::RemoteFilePath};
/// Immutable file snapshot; uses Rc on targets without pointer atomics.
pub type FileBytes = Arc<[u8]>;
/// Automatically implemented storage concurrency requirement.
/// Pointer-atomic targets preserve Send; threadless targets permit local storage.
#[cfg(target_has_atomic = "ptr")]
pub trait FileStoreConcurrency: Send {}
#[cfg(target_has_atomic = "ptr")]
impl<T: Send + ?Sized> FileStoreConcurrency for T {}
/// Automatically implemented local storage requirement on threadless targets.
#[cfg(not(target_has_atomic = "ptr"))]
pub trait FileStoreConcurrency {}
#[cfg(not(target_has_atomic = "ptr"))]
impl<T: ?Sized> FileStoreConcurrency for T {}
pub(crate) use upload::UploadAction;

/// Stable storage failure without local path disclosure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileFailure {
    /// Name, traversal or unsupported naming syntax.
    Name,
    /// Required file is absent.
    Missing,
    /// Destination exists and replacement was not requested.
    Exists,
    /// Caller is not permitted to access this object.
    Denied,
    /// Storage, handle, byte or response quota.
    Resource,
    /// Invalid/stale handle or malformed operation.
    Invalid,
    /// Backend failure.
    Io,
}
impl core::fmt::Display for FileFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "file service {self:?}")
    }
}
impl core::error::Error for FileFailure {}

/// One validated relative file name, preserving separators on the wire.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct FilePath(String);
impl core::borrow::Borrow<str> for FilePath {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}
impl FilePath {
    /// Validate a caller-supplied relative path.
    /// # Errors
    /// Invalid absolute, traversal or unsupported wire path syntax.
    pub fn new(name: &str) -> Result<Self, FileFailure> {
        Self::wire_components(core::iter::once(name.as_bytes()))
    }
    /// Validated name; storage implementations must still enforce their own path boundary.
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub(crate) fn wire_name(name: wire::BorrowedFileName<'_>) -> Result<Self, FileFailure> {
        Self::wire_components(name.iter())
    }
    fn wire_components<'a>(
        parts: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> Result<Self, FileFailure> {
        let length = parts
            .clone()
            .try_fold(0usize, |length, part| {
                length
                    .checked_add(part.len())
                    .filter(|length| *length <= 1024)
            })
            .ok_or(FileFailure::Name)?;
        let mut path = String::new();
        path.try_reserve_exact(length)
            .map_err(|_| FileFailure::Resource)?;
        for part in parts {
            path.push_str(core::str::from_utf8(part).map_err(|_| FileFailure::Name)?);
        }
        RemoteFilePath::validate(&path).map_err(|_| FileFailure::Name)?;
        Ok(Self(path))
    }
}

/// File listing metadata, sorted by validated wire name.
#[derive(Clone, Debug)]
pub struct FileMetadata {
    /// Relative name.
    pub name: FilePath,
    /// Complete byte count, limited to MMS unsigned32.
    pub size: u32,
}

/// Caller-selected bounded storage. No implementation is enabled implicitly.
///
/// Every method must perform bounded work. snapshot must remain immutable after return.
/// commit and rename must be atomic: failure preserves the previous destination.
/// A filesystem adapter must prevent symlink races, not merely concatenate a root path.
pub trait FileStore: FileStoreConcurrency {
    /// Immutable complete snapshot, subject to the supplied maximum byte count.
    /// # Errors
    /// Missing file, denied access, backend failure or snapshot byte limit exceeded.
    fn snapshot(&self, name: &FilePath, maximum: usize) -> Result<FileBytes, FileFailure>;
    /// Atomically commit a fully received upload.
    /// # Errors
    /// Denied access, existing destination without replacement, backend failure or storage quota exceeded.
    fn commit(
        &mut self,
        name: &FilePath,
        data: FileBytes,
        replace: bool,
    ) -> Result<(), FileFailure>;
    /// Remove exactly one name.
    /// # Errors
    /// Missing file, denied access or backend failure.
    fn delete(&mut self, name: &FilePath) -> Result<(), FileFailure>;
    /// Atomically rename; existing destination must not be overwritten.
    /// # Errors
    /// Missing source, existing destination, denied access or backend failure.
    fn rename(&mut self, old: &FilePath, new: &FilePath) -> Result<(), FileFailure>;
    /// Lexicographic page for the supplied prefix, strictly after the marker.
    /// Return up to `maximum` entries. A shorter page indicates exhaustion.
    /// # Errors
    /// Denied access, backend failure or listing resource limit exceeded.
    fn directory(
        &self,
        prefix: &str,
        after: Option<&str>,
        maximum: usize,
    ) -> Result<Vec<FileMetadata>, FileFailure>;
}

/// Bounded in-memory storage, also useful for embedded deployments.
pub struct MemoryFileStore {
    files: BTreeMap<FilePath, FileBytes>,
    maximum_files: usize,
    maximum_bytes: usize,
    bytes: usize,
}
impl MemoryFileStore {
    /// Create an empty store with explicit aggregate quotas.
    /// # Errors
    /// Zero file or byte quota.
    pub fn new(maximum_files: usize, maximum_bytes: usize) -> Result<Self, FileFailure> {
        if maximum_files == 0 || maximum_bytes == 0 {
            return Err(FileFailure::Resource);
        }
        Ok(Self {
            files: BTreeMap::new(),
            maximum_files,
            maximum_bytes,
            bytes: 0,
        })
    }
}
impl FileStore for MemoryFileStore {
    /// # Errors
    /// Missing file, denied access, backend failure or snapshot byte limit exceeded.
    fn snapshot(&self, name: &FilePath, maximum: usize) -> Result<FileBytes, FileFailure> {
        let data = self.files.get(name).ok_or(FileFailure::Missing)?;
        if data.len() > maximum {
            return Err(FileFailure::Resource);
        }
        Ok(data.clone())
    }
    /// # Errors
    /// Denied access, existing destination without replacement, backend failure or storage quota exceeded.
    fn commit(
        &mut self,
        name: &FilePath,
        data: FileBytes,
        replace: bool,
    ) -> Result<(), FileFailure> {
        let old = self.files.get(name);
        if old.is_some() && !replace {
            return Err(FileFailure::Exists);
        }
        let total = self
            .bytes
            .saturating_sub(old.map_or(0, |v| v.len()))
            .checked_add(data.len())
            .ok_or(FileFailure::Resource)?;
        if total > self.maximum_bytes
            || data.len() > u32::MAX as usize
            || (old.is_none() && self.files.len() >= self.maximum_files)
        {
            return Err(FileFailure::Resource);
        }
        self.files.insert(name.clone(), data);
        self.bytes = total;
        Ok(())
    }
    /// # Errors
    /// Missing file, denied access or backend failure.
    fn delete(&mut self, name: &FilePath) -> Result<(), FileFailure> {
        let data = self.files.remove(name).ok_or(FileFailure::Missing)?;
        self.bytes -= data.len();
        Ok(())
    }
    /// # Errors
    /// Missing source, existing destination, denied access or backend failure.
    fn rename(&mut self, old: &FilePath, new: &FilePath) -> Result<(), FileFailure> {
        if old == new {
            return self
                .files
                .contains_key(old)
                .then_some(())
                .ok_or(FileFailure::Missing);
        }
        if self.files.contains_key(new) {
            return Err(FileFailure::Exists);
        }
        let data = self.files.remove(old).ok_or(FileFailure::Missing)?;
        self.files.insert(new.clone(), data);
        Ok(())
    }
    /// # Errors
    /// Denied access, backend failure or listing resource limit exceeded.
    fn directory(
        &self,
        prefix: &str,
        after: Option<&str>,
        maximum: usize,
    ) -> Result<Vec<FileMetadata>, FileFailure> {
        use core::ops::Bound::{Excluded, Included, Unbounded};

        let start = match after {
            Some(marker) if marker >= prefix => Excluded(marker),
            _ => Included(prefix),
        };
        let candidates = self
            .files
            .range::<str, _>((start, Unbounded))
            .take_while(|(name, _)| name.as_str().starts_with(prefix))
            .take(maximum);
        let mut entries = Vec::new();
        for (name, data) in candidates {
            let mut copied = String::new();
            copied
                .try_reserve_exact(name.as_str().len())
                .map_err(|_| FileFailure::Resource)?;
            copied.push_str(name.as_str());
            entries.try_reserve(1).map_err(|_| FileFailure::Resource)?;
            entries.push(FileMetadata {
                name: FilePath(copied),
                size: u32::try_from(data.len()).map_err(|_| FileFailure::Resource)?,
            });
        }
        Ok(entries)
    }
}

/// Aggregate limits for snapshots retained by all connected associations.
#[derive(Clone, Copy, Debug)]
pub struct FileServiceLimits {
    /// Maximum live handles across the service.
    pub handles: usize,
    /// Maximum live handles for one association.
    pub handles_per_association: usize,
    /// Maximum retained snapshot bytes.
    pub snapshot_bytes: usize,
    /// Largest individual file.
    pub file_bytes: usize,
    /// Maximum data bytes in a FileRead response produced by this server.
    /// During ObtainFile, the remote source chooses its chunk size within the
    /// negotiated PDU limit and the server's file-size limit.
    pub chunk_bytes: usize,
    /// Maximum directory page entries.
    pub directory_entries: usize,
}
impl Default for FileServiceLimits {
    fn default() -> Self {
        Self {
            handles: 64,
            handles_per_association: 4,
            snapshot_bytes: 64 * 1024 * 1024,
            file_bytes: 16 * 1024 * 1024,
            chunk_bytes: 512,
            directory_entries: 16,
        }
    }
}
struct Handle {
    owner: AssociationId,
    name: FilePath,
    data: FileBytes,
    position: usize,
}
/// Default maximum backend candidates inspected by one protected directory request.
pub const DEFAULT_DIRECTORY_SCAN_ENTRIES: usize = 8192;
/// Default lifetime of a server-side ObtainFile transfer, in milliseconds.
pub const DEFAULT_UPLOAD_TIMEOUT_MS: u64 = DEFAULT_UPLOAD_TIMEOUT.get();
const DEFAULT_UPLOAD_TIMEOUT: core::num::NonZeroU64 =
    core::num::NonZeroU64::new(30_000).expect("nonzero default upload timeout");
pub(crate) const RESPONSE_BYTES_RESOURCE: &str = "complete file-service response bytes";

/// Owns storage, isolated read handles, byte quotas and monotonic handle IDs.
pub struct FileService {
    store: Box<dyn FileStore>,
    limits: FileServiceLimits,
    handles: BTreeMap<i32, Handle>,
    next_handle: i32,
    retained: usize,
    uploads: BTreeMap<AssociationId, upload::Upload>,
    next_request: u32,
    directory_scan_entries: usize,
    upload_timeout_ms: core::num::NonZeroU64,
}
impl FileService {
    /// Attach explicit storage; invalid or unbounded limits are rejected.
    /// # Errors
    /// Zero or unsupported service quota.
    pub fn new(store: Box<dyn FileStore>, limits: FileServiceLimits) -> Result<Self, FileFailure> {
        if limits.handles == 0
            || limits.handles_per_association == 0
            || limits.file_bytes == 0
            || limits.snapshot_bytes < limits.file_bytes
            || limits.chunk_bytes == 0
            || limits.chunk_bytes > 65500
            || limits.directory_entries == 0
            || limits.directory_entries > 4096
        {
            return Err(FileFailure::Resource);
        }
        Ok(Self {
            store,
            limits,
            handles: BTreeMap::new(),
            next_handle: 1,
            retained: 0,
            uploads: BTreeMap::new(),
            next_request: 1,
            directory_scan_entries: DEFAULT_DIRECTORY_SCAN_ENTRIES,
            upload_timeout_ms: DEFAULT_UPLOAD_TIMEOUT,
        })
    }
    /// Configured quotas only; excludes storage contents, handles and pending uploads.
    #[must_use]
    pub const fn limits(&self) -> FileServiceLimits {
        self.limits
    }

    /// Set the absolute lifetime budget for future ObtainFile transfers.
    /// Existing transfers keep the deadline captured when they started.
    pub fn set_upload_timeout(&mut self, timeout_ms: core::num::NonZeroU64) {
        self.upload_timeout_ms = timeout_ms;
    }

    /// Lifetime budget for new ObtainFile transfers, in milliseconds.
    pub const fn upload_timeout_ms(&self) -> u64 {
        self.upload_timeout_ms.get()
    }

    /// Bound backend candidates inspected by one protected Directory request.
    /// Default 8192, independent of visible page size. At the quota boundary the
    /// backend may return one extra candidate solely to distinguish EOF from
    /// exhaustion. This candidate is neither inspected nor authorized.
    /// Exhaustion fails the request without publishing partial metadata. Configure while
    /// externally synchronized, before admitting remote clients.
    /// # Errors
    /// Less than page size plus one lookahead, or more than 1_048_576 candidates.
    pub fn set_directory_scan_entries(&mut self, maximum: usize) -> Result<(), FileFailure> {
        if maximum <= self.limits.directory_entries || maximum > 1_048_576 {
            return Err(FileFailure::Resource);
        }
        self.directory_scan_entries = maximum;
        Ok(())
    }
    /// Current per-request backend candidate scan quota.
    pub const fn directory_scan_entries(&self) -> usize {
        self.directory_scan_entries
    }

    /// Trusted local storage access; remote dispatch always authorizes first.
    pub fn storage(&mut self) -> &mut dyn FileStore {
        &mut *self.store
    }
    /// Resolve a live handle only within its owning association, before dispatch mutates it.
    pub(crate) fn handle_reference(&self, owner: AssociationId, handle: i32) -> Option<&str> {
        self.handles
            .get(&handle)
            .filter(|h| h.owner == owner)
            .map(|h| h.name.as_str())
    }

    fn file_slot_available(&self, owner: AssociationId) -> bool {
        self.handles.len().saturating_add(self.uploads.len()) < self.limits.handles
            && self
                .handles
                .values()
                .filter(|handle| handle.owner == owner)
                .count()
                .saturating_add(usize::from(self.uploads.contains_key(&owner)))
                < self.limits.handles_per_association
    }

    /// Drop the association's open snapshots and any uncommitted upload.
    pub fn disconnect(&mut self, owner: AssociationId) {
        if let Some(upload) = self.uploads.remove(&owner) {
            self.retained -= upload.snapshot_reservation();
        }
        self.handles.retain(|_, handle| {
            if handle.owner == owner {
                self.retained -= handle.data.len();
                false
            } else {
                true
            }
        });
    }
    /// Dispatch one authorized request; file failures become correlated MMS service errors.
    /// # Errors
    /// Malformed request or response encoding failure; operation failures are encoded as MMS errors.
    pub fn dispatch(
        &mut self,
        request: &[u8],
        owner: AssociationId,
        permit: impl FnMut(AuthorizedService, &str) -> bool,
    ) -> Result<Vec<u8>, wire::FileError> {
        self.dispatch_with_response_limit(request, owner, permit, usize::MAX)
    }
    /// Dispatch within a complete encoded MMS response budget. FileRead and Directory
    /// use fitting positive prefixes with progress; mutation/handle state changes occur
    /// only after their positive reply fits. Authorization precedes storage mutation.
    /// A committed operation is not rolled back if transport queueing later fails.
    /// # Errors
    /// Malformed/encoding failure, or even the correlated negative reply cannot fit.
    /// Application operation failures use the existing provisional file-error profile.
    pub fn dispatch_with_response_limit(
        &mut self,
        request: &[u8],
        owner: AssociationId,
        permit: impl FnMut(AuthorizedService, &str) -> bool,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, wire::FileError> {
        let response = self.dispatch_for_audit(request, owner, permit, maximum_response_bytes)?;
        if response.len() > maximum_response_bytes {
            return Err(wire::FileError::ResourceLimitExceeded {
                resource: RESPONSE_BYTES_RESOURCE,
                limit: maximum_response_bytes,
            });
        }
        Ok(response)
    }

    // The hosted model records the service outcome before bounding the negative reply.
    pub(crate) fn dispatch_for_audit(
        &mut self,
        request: &[u8],
        owner: AssociationId,
        mut permit: impl FnMut(AuthorizedService, &str) -> bool,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, wire::FileError> {
        let (id, request) =
            wire::decode_file_request_borrowed(request, wire::FileLimits::default())?;
        match self.execute(id, request, owner, &mut permit, maximum_response_bytes) {
            Ok(bytes) => Ok(bytes),
            Err(error) => bounded_failure_response(id, error, usize::MAX, RESPONSE_BYTES_RESOURCE),
        }
    }
    #[allow(
        clippy::too_many_lines,
        reason = "one file-service dispatch applies per-operation ownership and quotas"
    )]
    fn execute(
        &mut self,
        id: u32,
        request: wire::BorrowedFileRequest<'_>,
        owner: AssociationId,
        permit: &mut impl FnMut(AuthorizedService, &str) -> bool,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FileFailure> {
        use wire::BorrowedFileRequest as Q;
        let authorize =
            |permit: &mut dyn FnMut(AuthorizedService, &str) -> bool, service, path: &str| {
                if permit(service, path) {
                    Ok(())
                } else {
                    Err(FileFailure::Denied)
                }
            };
        let output;
        match request {
            Q::Open { name, position } => {
                let name = FilePath::wire_name(name)?;
                authorize(permit, AuthorizedService::FileRead, name.as_str())?;
                if !self.file_slot_available(owner) {
                    return Err(FileFailure::Resource);
                }
                let next = self
                    .next_handle
                    .checked_add(1)
                    .ok_or(FileFailure::Resource)?;
                let mut reply = wire::FileOpenResponse {
                    frsm_id: self.next_handle,
                    attributes: wire::FileAttributes {
                        size: 0,
                        last_modified: None,
                    },
                };
                let snapshot_limit = response_budget::open_snapshot_limit(
                    id,
                    reply,
                    (self.limits.snapshot_bytes - self.retained).min(self.limits.file_bytes),
                    maximum_response_bytes,
                )?;
                let data = self.store.snapshot(&name, snapshot_limit)?;
                if data.len() > snapshot_limit {
                    return Err(FileFailure::Resource);
                }
                reply.attributes.size =
                    u32::try_from(data.len()).map_err(|_| FileFailure::Resource)?;
                let position = usize::try_from(position).map_err(|_| FileFailure::Invalid)?;
                if position > data.len() {
                    return Err(FileFailure::Invalid);
                }
                output = response_budget::encode(
                    id,
                    wire::BorrowedFileResponse::Open(reply),
                    maximum_response_bytes,
                )?;
                self.retained += data.len();
                self.handles.insert(
                    self.next_handle,
                    Handle {
                        owner,
                        name,
                        data,
                        position,
                    },
                );
                self.next_handle = next;
            }
            Q::Read(handle) => {
                let h = self
                    .handles
                    .get_mut(&handle)
                    .filter(|h| h.owner == owner)
                    .ok_or(FileFailure::Invalid)?;
                authorize(permit, AuthorizedService::FileRead, h.name.as_str())?;
                let remaining = &h.data[h.position..];
                let maximum = remaining.len().min(self.limits.chunk_bytes);
                let (count, response) = response_budget::fit_prefix(
                    maximum,
                    remaining.is_empty(),
                    maximum_response_bytes,
                    id,
                    |count| {
                        wire::BorrowedFileResponse::Read(wire::FileReadResponse {
                            data: &remaining[..count],
                            more_follows: count < remaining.len(),
                        })
                    },
                )?;
                h.position += count;
                output = response;
            }

            Q::Close(handle) => {
                let h = self
                    .handles
                    .get(&handle)
                    .filter(|h| h.owner == owner)
                    .ok_or(FileFailure::Invalid)?;
                authorize(permit, AuthorizedService::FileRead, h.name.as_str())?;
                output = response_budget::encode(
                    id,
                    wire::BorrowedFileResponse::Closed,
                    maximum_response_bytes,
                )?;
                self.retained -= h.data.len();
                self.handles.remove(&handle);
            }
            Q::Delete(parts) => {
                let path = FilePath::wire_name(parts)?;
                authorize(permit, AuthorizedService::FileWrite, path.as_str())?;
                output = response_budget::encode(
                    id,
                    wire::BorrowedFileResponse::Deleted,
                    maximum_response_bytes,
                )?;
                self.store.delete(&path)?;
            }
            Q::Rename { current, new } => {
                let old = FilePath::wire_name(current)?;
                let new = FilePath::wire_name(new)?;
                authorize(permit, AuthorizedService::FileWrite, old.as_str())?;
                authorize(permit, AuthorizedService::FileWrite, new.as_str())?;
                output = response_budget::encode(
                    id,
                    wire::BorrowedFileResponse::Renamed,
                    maximum_response_bytes,
                )?;
                self.store.rename(&old, &new)?;
            }
            Q::Directory {
                specification,
                after,
            } => {
                let path = specification.map(FilePath::wire_name).transpose()?;
                let after = after.map(FilePath::wire_name).transpose()?;
                let prefix = path.as_ref().map_or("", FilePath::as_str);
                authorize(permit, AuthorizedService::FileRead, prefix)?;
                let page_limit = response_budget::directory_page_limit(
                    id,
                    maximum_response_bytes,
                    self.limits.directory_entries,
                )?;
                let (entries, more_follows) = self.protected_directory(
                    prefix,
                    after.as_ref().map(FilePath::as_str),
                    page_limit,
                    id,
                    maximum_response_bytes,
                    permit,
                )?;
                let mut borrowed = Vec::new();
                borrowed
                    .try_reserve_exact(entries.len())
                    .map_err(|_| FileFailure::Resource)?;
                borrowed.extend(entries.iter().map(directory::directory_entry));
                output = response_budget::encode(
                    id,
                    wire::BorrowedFileResponse::Directory(wire::BorrowedFileDirectoryResponse {
                        entries: wire::BorrowedDirectoryEntries::from_slice(&borrowed),
                        more_follows,
                    }),
                    maximum_response_bytes,
                )?;
            }

            Q::Obtain { .. } => return Err(FileFailure::Invalid),
        }
        Ok(output)
    }
}

pub(crate) fn failure_pdu(id: u32, error: FileFailure) -> ConfirmedErrorPdu<'static> {
    let value = match error {
        FileFailure::Name => 3,
        FileFailure::Missing => 7,
        FileFailure::Exists => 8,
        FileFailure::Denied => 6,
        FileFailure::Resource => 9,
        FileFailure::Invalid => 5,
        FileFailure::Io => 0,
    };
    ConfirmedErrorPdu {
        invoke_id: id,
        modifier_position: None,
        service_error: ServiceError {
            error_class: ErrorClass { class: 11, value },
            additional_code: None,
            additional_description: None,
            service_specific_information: None,
        },
    }
}

fn bounded_failure_response(
    id: u32,
    error: FileFailure,
    maximum: usize,
    resource: &'static str,
) -> Result<Vec<u8>, wire::FileError> {
    // Fixed error class, one-octet error value and a 32-bit invoke ID.
    let mut scratch = [0; 32];
    let length = encode_failure_response(id, error, &mut scratch)?;
    let refusal = || wire::FileError::ResourceLimitExceeded {
        resource,
        limit: maximum,
    };
    if length > maximum {
        return Err(refusal());
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).map_err(|_| refusal())?;
    bytes.extend_from_slice(&scratch[..length]);
    Ok(bytes)
}

fn encode_failure_response(
    id: u32,
    error: FileFailure,
    output: &mut [u8],
) -> Result<usize, wire::FileError> {
    encode_confirmed_error_into(failure_pdu(id, error), ErrorPduLimits::default(), output)
        .map_err(|_| wire::FileError::InvalidStructure("file error response"))
}

#[cfg(test)]
fn failure_response(id: u32, error: FileFailure) -> Result<Vec<u8>, wire::FileError> {
    let mut bytes = Vec::new();
    openiec61850_mms::error_pdu::encode_confirmed_error(failure_pdu(id, error), &mut bytes)
        .map_err(|_| wire::FileError::InvalidStructure("file error response"))?;
    Ok(bytes)
}
