//! Bounded application file operations. Remote paths are never local filesystem paths.
#[cfg(feature = "std")]
use super::blocking::IedError;
#[cfg(feature = "std")]
use crate::client::{FileEntry, MmsClientState, ServiceResult};
#[cfg(feature = "std")]
use crate::ied::blocking::BlockingIedClient;
use crate::{
    client::MmsClientError,
    file_service::{FileError, FileLimits, FileName},
    runner::MmsRunnerError,
};
use alloc::collections::TryReserveError;
use alloc::string::String;
use alloc::vec;
#[cfg(feature = "std")]
use alloc::vec::Vec;
#[cfg(feature = "std")]
use openiec61850_platform::{ByteStream, OperationContext};
#[cfg(feature = "std")]
use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};
mod download;
pub use download::{DownloadContinuation, DownloadEvent};
mod upload;
pub use upload::{UploadContinuation, UploadEvent, UploadOutcome, UploadRecovery};

/// The local destination was published, but the parent-directory barrier failed.
///
/// Inspect the inner `std::io::Error` from a blocking download or a streaming
/// file sink with `get_ref` and downcast to this type to identify the outcome.
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct DownloadDirectorySyncError(std::io::Error);

#[cfg(feature = "std")]
impl core::fmt::Display for DownloadDirectorySyncError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("download published; parent-directory synchronization failed")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DownloadDirectorySyncError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

#[cfg(feature = "std")]
impl DownloadDirectorySyncError {
    pub(crate) fn wrap(error: std::io::Error) -> std::io::Error {
        std::io::Error::new(error.kind(), Self(error))
    }
}
mod directory;
mod management;
pub use directory::{DirectoryContinuation, DirectoryEvent};

/// Validated relative remote path, excluding traversal, separators within components and wildcards.
#[derive(Clone, Eq, PartialEq)]
pub struct RemoteFilePath {
    wire_name: String,
}

impl core::fmt::Debug for RemoteFilePath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RemoteFilePath").finish_non_exhaustive()
    }
}
impl RemoteFilePath {
    /// Parse slash-separated printable ASCII components; at most 32 components/1024 bytes.
    /// # Errors
    /// Empty, absolute, traversal, wildcard, ambiguous or oversized path.
    pub fn parse(path: &str) -> Result<Self, &'static str> {
        Self::validate(path)?;
        Self::copy_validated(path).map_err(|_| "file path allocation failed")
    }
    fn copy_validated(path: &str) -> Result<Self, TryReserveError> {
        let mut wire_name = String::new();
        wire_name.try_reserve_exact(path.len())?;
        wire_name.push_str(path);
        Ok(Self { wire_name })
    }
    fn try_copy(&self) -> Result<Self, TryReserveError> {
        Self::copy_validated(&self.wire_name)
    }
    fn try_file_name(&self) -> Result<FileName<'_>, TryReserveError> {
        let mut components = alloc::vec::Vec::new();
        components.try_reserve_exact(1)?;
        components.push(self.wire_name.as_bytes());
        Ok(FileName { components })
    }
    /// Validate a remote file path without allocating or copying it.
    /// # Errors
    /// The path does not satisfy the same syntax and bounds as `parse`.
    pub fn validate(path: &str) -> Result<(), &'static str> {
        if path.is_empty() || path.len() > 1024 {
            return Err("invalid remote file path length");
        }
        for (index, component) in path.split('/').enumerate() {
            if index == 32
                || component.is_empty()
                || component.len() > 255
                || component == "."
                || component == ".."
                || !component.bytes().all(|c| {
                    (0x21..=0x7e).contains(&c) && ![92, 58, 42, 63, 34, 60, 62, 124].contains(&c)
                })
            {
                return Err("invalid remote file path component");
            }
        }
        Ok(())
    }
    /// Borrow bounded remote wire components, never a local path.
    pub fn as_file_name(&self) -> FileName<'_> {
        FileName {
            // MMS FileName strings are concatenated; separators must remain in the wire name.
            components: vec![self.wire_name.as_bytes()],
        }
    }
}

fn allocation_error<E>(error: TryReserveError) -> MmsClientError<E> {
    MmsClientError::Protocol(MmsRunnerError::File(FileError::from(error)))
}
/// Whole-transfer quotas in addition to negotiated PDU and per-response limits.
#[derive(Clone, Copy, Debug)]
pub struct FileTransferLimits {
    /// Maximum bytes written, regardless of the advertised size.
    pub max_bytes: u64,
    /// Maximum FileRead requests; protects against tiny/non-progressing chunks.
    pub max_chunks: usize,
    /// Per-response bounds.
    pub wire: FileLimits,
}
impl FileTransferLimits {
    fn validate_download_chunk(
        self,
        size: u64,
        received: u64,
        chunk_size: usize,
        more_follows: bool,
        reads: usize,
    ) -> Result<u64, &'static str> {
        use crate::file_service::{DownloadChunkError, download_chunk_total};
        download_chunk_total(
            size,
            received,
            u64::try_from(chunk_size).map_err(|_| "file chunk size overflow")?,
            more_follows,
            self.max_bytes,
            self.download_capacity_after(reads),
        )
        .map_err(|error| match error {
            DownloadChunkError::Stalled => "file read made no progress",
            DownloadChunkError::SizeLimit => "file exceeds declared size or transfer limit",
            DownloadChunkError::SizeMismatch => "file size and EOF disagree",
            DownloadChunkError::ChunkLimit => "file chunk limit exceeded",
        })
    }

    fn maximum_download_bytes(self) -> u64 {
        self.max_bytes.min(self.download_capacity_after(0))
    }

    fn download_capacity_after(self, reads: usize) -> u64 {
        let capacity = (self.max_chunks - reads).saturating_mul(self.wire.max_read_size);
        u64::try_from(capacity).unwrap_or(u64::MAX)
    }
}
impl Default for FileTransferLimits {
    fn default() -> Self {
        Self {
            max_bytes: 64 * 1024 * 1024,
            max_chunks: 65_536,
            wire: FileLimits {
                max_read_size: 65_536,
                ..FileLimits::default()
            },
        }
    }
}
#[cfg(feature = "std")]
impl<S: ByteStream> BlockingIedClient<'_, S> {
    /// Download to a caller-owned sink with one deadline, bounded size and explicit progress.
    /// The sink/progress callbacks must do bounded work. Partial sink output remains on error;
    /// use download_atomic for an unchanged destination until successful commit.
    /// # Errors
    /// Path, service, I/O, size/progress, cancellation or timeout failure. A peer handle is
    /// closed when possible; otherwise the association is dropped. Nothing is replayed.
    pub fn download_to<W: Write>(
        &mut self,
        path: &RemoteFilePath,
        sink: &mut W,
        limits: FileTransferLimits,
        context: OperationContext<'_>,
        mut progress: impl FnMut(u64, u64),
    ) -> Result<u64, IedError<S::Error>> {
        if limits.max_chunks == 0
            || limits.wire.max_read_size == 0
            || self.client.has_suspended_control()
        {
            return Err(IedError::Invalid(
                "invalid transfer limits or suspended control",
            ));
        }
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let name = path.try_file_name().map_err(allocation_error)?;
        let id = self
            .client
            .mms_mut()
            .file_open(&name, 0, limits.wire, context.deadline_ms())?;
        let ServiceResult::FileOpened(file) = self.service(id, context)? else {
            return Err(IedError::Invalid("unexpected FileOpen result"));
        };
        let result = (|| {
            if u64::from(file.size) > limits.maximum_download_bytes() {
                return Err(IedError::Invalid("file size exceeds transfer limit"));
            }
            let mut total = 0u64;
            for reads in 1..=limits.max_chunks {
                let id = self.client.mms_mut().file_read(
                    file.frsm_id,
                    limits.wire,
                    context.deadline_ms(),
                )?;
                let ServiceResult::FileRead { data, more_follows } = self.service(id, context)?
                else {
                    return Err(IedError::Invalid("unexpected FileRead result"));
                };
                total = limits
                    .validate_download_chunk(
                        u64::from(file.size),
                        total,
                        data.len(),
                        more_follows,
                        reads,
                    )
                    .map_err(IedError::Invalid)?;
                let mut remaining = data.as_slice();
                while !remaining.is_empty() {
                    context.checkpoint().map_err(MmsClientError::Stopped)?;
                    match sink.write(remaining) {
                        Ok(0) => return Err(IedError::Io(std::io::ErrorKind::WriteZero.into())),
                        Ok(written) => {
                            remaining = remaining.get(written..).ok_or_else(|| {
                                IedError::Io(std::io::ErrorKind::InvalidData.into())
                            })?;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(IedError::Io(error)),
                    }
                }
                context.checkpoint().map_err(MmsClientError::Stopped)?;
                progress(total, u64::from(file.size));
                context.checkpoint().map_err(MmsClientError::Stopped)?;
                if !more_follows {
                    return Ok(total);
                }
            }
            Err(IedError::Invalid("file chunk limit exceeded"))
        })();
        let cleanup =
            if self.client.state() == MmsClientState::Ready && context.checkpoint().is_ok() {
                (|| {
                    let id = self
                        .client
                        .mms_mut()
                        .file_close(file.frsm_id, context.deadline_ms())?;
                    match self.service(id, context)? {
                        ServiceResult::FileClosed => Ok(()),
                        _ => Err(IedError::Invalid("unexpected FileClose result")),
                    }
                })()
            } else {
                Err(IedError::Invalid("file handle cleanup requires disconnect"))
            };
        if cleanup.is_err() {
            self.client.disconnect();
        }
        match result {
            Err(error) => Err(error),
            Ok(total) => {
                cleanup?;
                Ok(total)
            }
        }
    }
    /// Download beside an explicit destination and atomically rename only after successful
    /// transfer, remote FileClose and local flush. Failed transfers remove their staging file.
    /// Does not claim power-loss durability or permit a remote name to select the destination.
    /// # Errors
    /// Pre-publication failures leave the destination untouched by this operation. A failing
    /// rename can be externally uncertain; parent-directory crash durability is not provided.
    pub fn download_atomic(
        &mut self,
        path: &RemoteFilePath,
        destination: &Path,
        limits: FileTransferLimits,
        context: OperationContext<'_>,
        progress: impl FnMut(u64, u64),
    ) -> Result<u64, IedError<S::Error>> {
        self.download_atomic_with_durability(
            path,
            destination,
            limits,
            context,
            progress,
            crate::caller_ied::files::StdFileDownloadDurability::File,
        )
    }

    /// Download atomically with an explicit local filesystem durability policy.
    /// Directory synchronization is supported on Unix and probed before any transfer.
    ///
    /// # Errors
    /// Same as `download_atomic`. With directory synchronization selected, a
    /// barrier error after rename is reported as an `IedError::Io` containing a
    /// `DownloadDirectorySyncError`. The file has already been published.
    pub fn download_atomic_with_durability(
        &mut self,
        path: &RemoteFilePath,
        destination: &Path,
        limits: FileTransferLimits,
        context: OperationContext<'_>,
        progress: impl FnMut(u64, u64),
        durability: crate::caller_ied::files::StdFileDownloadDurability,
    ) -> Result<u64, IedError<S::Error>> {
        self.download_atomic_with_barrier(path, destination, limits, context, progress, |path| {
            let parent = if durability == crate::caller_ied::files::StdFileDownloadDurability::File
            {
                None
            } else {
                Some(crate::file_staging::prepare_parent_barrier(path)?)
            };
            Ok(move || parent.map_or(Ok(()), |directory| directory.sync_all()))
        })
    }

    pub(crate) fn download_atomic_with_barrier<B: FnOnce() -> std::io::Result<()>>(
        &mut self,
        path: &RemoteFilePath,
        destination: &Path,
        limits: FileTransferLimits,
        context: OperationContext<'_>,
        progress: impl FnMut(u64, u64),
        prepare_barrier: impl FnOnce(&Path) -> std::io::Result<B>,
    ) -> Result<u64, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let destination =
            crate::file_staging::absolute_destination(destination).map_err(IedError::Io)?;
        let barrier = prepare_barrier(&destination).map_err(IedError::Io)?;
        let mut staging = Staging::create(&destination).map_err(IedError::Io)?;
        let total = self.download_to(
            path,
            staging
                .file
                .as_mut()
                .ok_or(IedError::Invalid("staging file already closed"))?,
            limits,
            context,
            progress,
        )?;
        staging
            .file
            .as_mut()
            .ok_or(IedError::Invalid("staging file already closed"))?
            .sync_all()
            .map_err(IedError::Io)?;
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        drop(staging.file.take());
        std::fs::rename(&staging.path, &destination).map_err(IedError::Io)?;
        staging.committed = true;
        barrier()
            .map_err(DownloadDirectorySyncError::wrap)
            .map_err(IedError::Io)?;
        Ok(total)
    }
    /// Rename one remote file without retrying an uncertain mutation.
    /// # Errors
    /// Request, service, cancellation or transport failure.
    pub fn rename_file(
        &mut self,
        from: &RemoteFilePath,
        to: &RemoteFilePath,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let id = self
            .client
            .begin_rename_file(from, to, context.deadline_ms())?;
        match self.service(id, context)? {
            ServiceResult::FileRenamed => Ok(()),
            _ => Err(IedError::Invalid("unexpected FileRename result")),
        }
    }
    /// Delete exactly one validated remote name.
    /// # Errors
    /// Request, service, cancellation or uncertain transport failure.
    pub fn delete_file(
        &mut self,
        path: &RemoteFilePath,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let id = self.client.begin_delete_file(path, context.deadline_ms())?;
        match self.service(id, context)? {
            ServiceResult::FileDeleted => Ok(()),
            _ => Err(IedError::Invalid("unexpected FileDelete result")),
        }
    }
    /// Traverse directory pages with one deadline and aggregate page/entry/name-byte limits.
    /// Returned wire names are data and must not be used as local filesystem paths.
    /// # Errors
    /// Cycles, empty continuation, quota, service, cancellation or transport failure.
    pub fn file_directory(
        &mut self,
        path: Option<&RemoteFilePath>,
        limits: DirectoryLimits,
        context: OperationContext<'_>,
    ) -> Result<Vec<FileEntry>, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let mut directory =
            self.client
                .begin_file_directory(path, limits, context.deadline_ms())?;
        loop {
            match directory.poll(self.client, context, context.now_ms())? {
                DirectoryEvent::Complete(entries) => return Ok(entries),
                DirectoryEvent::Progress => {}
                DirectoryEvent::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                DirectoryEvent::InformationReport(report) => {
                    let Some(handler) = &mut self.reports else {
                        directory.abandon(self.client).map_err(IedError::Invalid)?;
                        return Err(IedError::Invalid("report handler required"));
                    };
                    handler(report);
                }
            }
        }
    }
}
/// Whole-directory limits independent of individual PDU bounds.
#[derive(Clone, Copy, Debug)]
pub struct DirectoryLimits {
    /// Maximum sequential page requests.
    pub max_pages: usize,
    /// Maximum retained entries.
    pub max_entries: usize,
    /// Aggregate name bytes (internal duplicate tracking has the same bound).
    pub max_name_bytes: usize,
    /// Bounds for each wire response.
    pub wire: FileLimits,
}
impl Default for DirectoryLimits {
    fn default() -> Self {
        Self {
            max_pages: 256,
            max_entries: 4096,
            max_name_bytes: 1024 * 1024,
            wire: FileLimits::default(),
        }
    }
}
#[cfg(feature = "std")]
struct Staging {
    path: PathBuf,
    file: Option<File>,
    committed: bool,
}
#[cfg(feature = "std")]
impl Staging {
    fn create(destination: &Path) -> std::io::Result<Self> {
        let (path, file) = crate::file_staging::create(destination)?;
        Ok(Self {
            path,
            file: Some(file),
            committed: false,
        })
    }
}
#[cfg(feature = "std")]
impl Drop for Staging {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.committed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(feature = "std")]
impl<S: ByteStream> BlockingIedClient<'_, S> {
    /// Upload an explicitly supplied source through ObtainFile and reverse FileOpen/Read/Close.
    /// Only the exact source alias is exposed, once, at position zero. Remote names never open
    /// local paths. Read/progress callbacks must bound their execution time; size is exact.
    /// Progress measures source bytes supplied, while success requires peer ObtainFile completion.
    /// # Errors
    /// Invalid limits, changed/short source, unauthorized reverse request, cancellation, peer or
    /// transport error. A correlated peer refusal preserves the association.
    /// Other failures during transfer disconnect. The destination outcome may be uncertain.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "stream source, paths, quotas and callbacks are explicit; one loop owns reverse handle transitions"
    )]
    pub fn upload_from<R: std::io::Read>(
        &mut self,
        source_alias: &RemoteFilePath,
        destination: &RemoteFilePath,
        source: &mut R,
        size: u64,
        limits: FileTransferLimits,
        context: OperationContext<'_>,
        mut progress: impl FnMut(u64, u64),
    ) -> Result<u64, IedError<S::Error>> {
        use crate::{
            client::MmsClientEvent,
            file_service::{
                FileAttributes, FileOpenResponse, FileReadResponse, FileSourceRequest as Q,
                FileSourceResponse as Rsp,
            },
        };
        if size > limits.max_bytes
            || size > u64::from(u32::MAX)
            || limits.max_chunks == 0
            || limits.wire.max_read_size == 0
        {
            return Err(IedError::Invalid("invalid upload size or limits"));
        }
        let wire_size =
            u32::try_from(size).map_err(|_| IedError::Invalid("upload size exceeds MMS width"))?;
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let source_name = source_alias.try_file_name().map_err(allocation_error)?;
        let destination_name = destination.try_file_name().map_err(allocation_error)?;
        let buffer_size = limits
            .wire
            .max_read_size
            .min(
                usize::try_from(size)
                    .map_err(|_| IedError::Invalid("upload size exceeds address space"))?,
            )
            .min(self.client.mms_mut().file_source_transmit_limit()?);
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(buffer_size)
            .map_err(allocation_error)?;
        buffer.resize(buffer_size, 0);
        let id = self.client.mms_mut().obtain_file(
            &source_name,
            &destination_name,
            limits.wire,
            context.deadline_ms(),
        )?;
        let result = (|| {
            let mut opened = false;
            let mut closed = false;
            let mut total = 0u64;
            let mut chunks = 0usize;
            loop {
                match self.client.poll(context, context.now_ms())? {
                    MmsClientEvent::Progress => {}
                    MmsClientEvent::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    MmsClientEvent::InformationReport(report) => {
                        let Some(handler) = &mut self.reports else {
                            return Err(IedError::Invalid("report handler required"));
                        };
                        handler(report);
                    }
                    MmsClientEvent::FileSourceRequest { invoke_id, request } => {
                        use crate::connection::TpktTransmitStatus;
                        loop {
                            context.checkpoint().map_err(MmsClientError::Stopped)?;
                            match self.client.mms_mut().flush_file_source_transmit(context)? {
                                TpktTransmitStatus::Idle => break,
                                TpktTransmitStatus::Progress => {}
                                TpktTransmitStatus::WouldBlock => {
                                    std::thread::sleep(std::time::Duration::from_millis(1));
                                }
                            }
                        }
                        context.checkpoint().map_err(MmsClientError::Stopped)?;
                        match request {
                            Q::Open {
                                components,
                                position,
                            } => {
                                if opened
                                    || position != 0
                                    || components.len() != source_name.components.len()
                                    || !components
                                        .iter()
                                        .map(Vec::as_slice)
                                        .eq(source_name.components.iter().copied())
                                {
                                    return Err(IedError::Invalid(
                                        "unauthorized upload source request",
                                    ));
                                }
                                self.client.mms_mut().respond_file_source(
                                    invoke_id,
                                    Rsp::Open(FileOpenResponse {
                                        frsm_id: 1,
                                        attributes: FileAttributes {
                                            size: wire_size,
                                            last_modified: None,
                                        },
                                    }),
                                )?;
                                opened = true;
                            }
                            Q::Read(1) if opened && !closed && (total < size || chunks == 0) => {
                                if chunks >= limits.max_chunks {
                                    return Err(IedError::Invalid("upload chunk budget exceeded"));
                                }
                                let remaining = usize::try_from(size - total).map_err(|_| {
                                    IedError::Invalid("upload chunk exceeds address space")
                                })?;
                                let count = self.client.mms_mut().file_source_read_budget(
                                    invoke_id,
                                    &buffer,
                                    remaining,
                                    limits.wire,
                                )?;
                                let mut filled = 0;
                                while filled < count {
                                    context.checkpoint().map_err(MmsClientError::Stopped)?;
                                    match source.read(&mut buffer[filled..count]) {
                                        Ok(0) => {
                                            return Err(IedError::Io(
                                                std::io::ErrorKind::UnexpectedEof.into(),
                                            ));
                                        }
                                        Ok(read) if read <= count - filled => filled += read,
                                        Ok(_) => {
                                            return Err(IedError::Io(
                                                std::io::ErrorKind::InvalidData.into(),
                                            ));
                                        }
                                        Err(error)
                                            if error.kind() == std::io::ErrorKind::Interrupted => {}
                                        Err(error) => return Err(IedError::Io(error)),
                                    }
                                }
                                context.checkpoint().map_err(MmsClientError::Stopped)?;
                                let next_total = total + count as u64;
                                self.client.mms_mut().respond_file_source(
                                    invoke_id,
                                    Rsp::Read(FileReadResponse {
                                        data: &buffer[..count],
                                        more_follows: next_total < size,
                                    }),
                                )?;
                                total = next_total;
                                chunks += 1;
                                progress(total, size);
                                context.checkpoint().map_err(MmsClientError::Stopped)?;
                            }
                            Q::Close(1) if opened && !closed => {
                                self.client
                                    .mms_mut()
                                    .respond_file_source(invoke_id, Rsp::Close)?;
                                closed = true;
                            }
                            _ => {
                                return Err(IedError::Invalid(
                                    "invalid upload handle or request order",
                                ));
                            }
                        }
                    }
                    MmsClientEvent::Service {
                        invoke_id,
                        result: ServiceResult::FileObtained,
                    } if invoke_id == id && opened && closed && total == size => return Ok(total),
                    MmsClientEvent::Negative { invoke_id, result } if invoke_id == id => {
                        return Err(IedError::Negative(result));
                    }
                    _ => return Err(IedError::Invalid("unexpected ObtainFile response")),
                }
            }
        })();
        if result.is_err() && !matches!(result, Err(IedError::Negative(_))) {
            self.client.disconnect();
        }
        result
    }
    /// Upload one explicit local file; no path supplied by the peer is opened.
    /// # Errors
    /// Local open/metadata/read failure or upload failure. Caller must prevent concurrent edits.
    pub fn upload_file(
        &mut self,
        source: &Path,
        source_alias: &RemoteFilePath,
        destination: &RemoteFilePath,
        limits: FileTransferLimits,
        context: OperationContext<'_>,
        progress: impl FnMut(u64, u64),
    ) -> Result<u64, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let mut file = File::open(source).map_err(IedError::Io)?;
        let metadata = file.metadata().map_err(IedError::Io)?;
        if !metadata.is_file() {
            return Err(IedError::Invalid("upload source must be a regular file"));
        }
        self.upload_from(
            source_alias,
            destination,
            &mut file,
            metadata.len(),
            limits,
            context,
            progress,
        )
    }
}
