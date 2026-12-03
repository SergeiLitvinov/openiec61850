//! Bounded polling facade over a dedicated standard-library filesystem worker.
use super::{CallerDownloadSink, CallerDownloadSinkStatus};
mod storage;
use storage::{FileStorage, WorkerStorage};
#[cfg(test)]
mod tests;
use std::{
    io,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    thread,
};

/// Observable local destination lifecycle, independent of the remote file handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StdFileDownloadPhase {
    /// Accepts the next contiguous chunk or explicit abort.
    Ready,
    /// A single chunk is owned by the filesystem worker.
    Writing,
    /// Flush/sync/rename is outstanding; publication may already have occurred.
    Publishing,
    /// Complete destination was published.
    Published,
    /// Original filesystem/worker error; explicit abort may remove staging.
    Failed,
    /// Explicit staging removal is outstanding.
    Aborting,
    /// Staging removal acknowledged; the separately reported publication outcome is retained.
    Aborted,
}

/// Explicit local publication barriers. Filesystem/device crash behavior needs separate acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StdFileDownloadDurability {
    /// Flush and sync the staging file before rename; no parent-directory barrier.
    File,
    /// Additionally sync a retained parent-directory handle after rename. Unix only;
    /// construction preflights support and never silently falls back to File.
    FileAndDirectory,
}
/// Acknowledged local publication effects, independent of protocol completion and sink phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StdFilePublication {
    /// No publication job has been admitted.
    NotStarted,
    /// Worker owns publication; the destination may already have changed.
    Pending,
    /// Worker failed before attempting rename.
    NotPublished,
    /// Rename succeeded, including when a later directory barrier failed.
    Published,
    /// Rename returned an error or worker acknowledgement was lost after admission.
    Uncertain,
}
struct PublishCompletion {
    result: io::Result<()>,
    publication: StdFilePublication,
}
enum Command {
    Chunk { offset: usize, buffer: Vec<u8> },
    Publish { length: usize },
    Abort,
}
enum Completion {
    Chunk {
        buffer: Vec<u8>,
        result: io::Result<()>,
    },
    Publish(PublishCompletion),
    Abort(io::Result<()>),
}

/// `std` destination with one fixed-size chunk buffer and one outstanding worker job.
/// Construction creates a private sibling staging file and starts a thread. Sink callbacks
/// only copy bounded bytes or poll channels; filesystem writes, sync and rename run on the worker.
/// Publication replaces the explicit local destination using `std::fs::rename`, without
/// first removing it. Rename atomicity and crash durability depend on the filesystem;
/// the default policy does not sync the parent directory. Optional directory synchronization
/// is explicitly selected. Local paths are made absolute at construction; parent/symlink
/// reengineering still requires external coordination. Remote names never choose local paths.
///
/// Dropping does not join, publish or delete staging. An in-flight worker operation can finish
/// after cancellation/drop, including publication. Recover the sink and explicitly poll then
/// abort staging; publication already begun cannot be rolled back. Worker stack/channel/path
/// storage is additional to the declared chunk buffer. OS calls can stall the worker, not polling.
pub struct StdFileDownloadSink {
    commands: SyncSender<Command>,
    completions: Receiver<Completion>,
    buffer: Option<Vec<u8>>,
    capacity: usize,
    written: usize,
    phase: StdFileDownloadPhase,
    staging: PathBuf,
    durability: StdFileDownloadDurability,
    publication: StdFilePublication,
    synchronized: bool,
}
impl StdFileDownloadSink {
    /// Create private sibling staging for an explicit destination and bounded chunk capacity.
    /// This constructor performs filesystem I/O and allocation; later callbacks are polling.
    /// # Errors
    /// Zero capacity, allocation, staging creation or thread startup; constructor failure
    /// attempts to remove its newly created staging and never changes the final destination.
    pub fn new(destination: impl AsRef<Path>, maximum_chunk: usize) -> io::Result<Self> {
        Self::new_with_durability(destination, maximum_chunk, StdFileDownloadDurability::File)
    }
    /// Create a sink with explicit file/directory synchronization policy. Relative paths are
    /// resolved now, before worker startup. Directory support is preflighted before creating
    /// staging; unsupported targets/filesystems return an error rather than weaker success.
    /// # Errors
    /// Original construction failures, invalid destination or unsupported directory barrier.
    pub fn new_with_durability(
        destination: impl AsRef<Path>,
        maximum_chunk: usize,
        durability: StdFileDownloadDurability,
    ) -> io::Result<Self> {
        if maximum_chunk == 0 {
            return Err(state_error("zero destination chunk capacity"));
        }
        let destination = crate::file_staging::absolute_destination(destination.as_ref())?;
        let parent = storage::prepare_parent(&destination, durability)?;
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(maximum_chunk)
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        let (staging, file) = crate::file_staging::create(&destination)?;
        let (commands, receive) = mpsc::sync_channel(1);
        let (complete, completions) = mpsc::sync_channel(1);
        let worker_path = staging.clone();
        if let Err(error) = thread::Builder::new()
            .name("iec61850-file-sink".into())
            .spawn(move || {
                let mut storage = FileStorage::new(file, &worker_path, &destination, parent);
                worker(&mut storage, &receive, &complete, durability);
            })
        {
            let _ = std::fs::remove_file(&staging);
            return Err(error);
        }
        Ok(Self {
            commands,
            completions,
            buffer: Some(buffer),
            capacity: maximum_chunk,
            written: 0,
            phase: StdFileDownloadPhase::Ready,
            staging,
            durability,
            publication: StdFilePublication::NotStarted,
            synchronized: false,
        })
    }
    /// Current local destination state; Published alone does not validate a remote transfer.
    pub const fn phase(&self) -> StdFileDownloadPhase {
        self.phase
    }
    /// Acknowledged local staged bytes; failed writes may have additional partial effects.
    pub const fn written(&self) -> usize {
        self.written
    }
    /// Immutable selected barriers; this is not a physical crash-durability receipt.
    pub const fn durability(&self) -> StdFileDownloadDurability {
        self.durability
    }
    /// Worker-acknowledged publication effects. Failed/Aborted alone do not imply no publication.
    pub const fn publication(&self) -> StdFilePublication {
        self.publication
    }
    /// Whether the worker acknowledged all selected barriers and publication successfully.
    /// A Published outcome with false here must not be silently retried or called rolled back.
    pub const fn publication_synchronized(&self) -> bool {
        self.synchronized
    }
    /// Private staging path for explicit recovery; do not mutate it while the worker is active.
    pub fn staging_path(&self) -> &Path {
        &self.staging
    }
    /// Begin explicit removal of unpublished staging after pending work has been polled.
    /// No sink callbacks are invoked by protocol cancellation. Recover with into_parts first.
    /// # Errors
    /// Pending work, completed publication/abort or worker failure. Pending work must finish
    /// before abort can be admitted; this never removes the final destination.
    pub fn begin_abort(&mut self) -> io::Result<CallerDownloadSinkStatus> {
        if !matches!(
            self.phase,
            StdFileDownloadPhase::Ready | StdFileDownloadPhase::Failed
        ) || self.publication == StdFilePublication::Published
        {
            return Err(state_error("destination cannot admit abort"));
        }
        self.enqueue(Command::Abort, StdFileDownloadPhase::Aborting)?;
        Ok(CallerDownloadSinkStatus::Pending)
    }
    /// Poll acknowledged staging removal once; no blocking wait or replay.
    /// # Errors
    /// Invalid phase, original staging deletion failure or disconnected worker.
    pub fn poll_abort(&mut self) -> io::Result<CallerDownloadSinkStatus> {
        if self.phase != StdFileDownloadPhase::Aborting {
            return Err(state_error("no destination abort pending"));
        }
        let Some(completion) = self.receive()? else {
            return Ok(CallerDownloadSinkStatus::Pending);
        };
        let Completion::Abort(result) = completion else {
            return self.fail(state_error("unexpected abort completion"));
        };
        match result {
            Ok(()) => {
                self.phase = StdFileDownloadPhase::Aborted;
                Ok(CallerDownloadSinkStatus::Ready)
            }
            Err(e) => self.fail(e),
        }
    }
    fn fail<T>(&mut self, error: io::Error) -> io::Result<T> {
        self.phase = StdFileDownloadPhase::Failed;
        Err(error)
    }
    fn enqueue(&mut self, command: Command, phase: StdFileDownloadPhase) -> io::Result<()> {
        match self.commands.try_send(command) {
            Ok(()) => {
                self.phase = phase;
                Ok(())
            }
            Err(error) => {
                let (command, kind) = match error {
                    TrySendError::Full(c) => (c, io::ErrorKind::WouldBlock),
                    TrySendError::Disconnected(c) => (c, io::ErrorKind::BrokenPipe),
                };
                if let Command::Chunk { buffer, .. } = command {
                    self.buffer = Some(buffer);
                }
                self.fail(io::Error::new(kind, "destination worker refused job"))
            }
        }
    }
    fn receive(&mut self) -> io::Result<Option<Completion>> {
        match self.completions.try_recv() {
            Ok(result) => Ok(Some(result)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => {
                if self.phase == StdFileDownloadPhase::Publishing {
                    self.publication = StdFilePublication::Uncertain;
                }
                self.fail(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "destination worker stopped",
                ))
            }
        }
    }
}
fn state_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl CallerDownloadSink for StdFileDownloadSink {
    type Error = io::Error;
    fn begin_chunk(&mut self, offset: usize, bytes: &[u8]) -> io::Result<CallerDownloadSinkStatus> {
        if self.phase != StdFileDownloadPhase::Ready
            || offset != self.written
            || bytes.len() > self.capacity
            || offset.checked_add(bytes.len()).is_none()
        {
            return Err(state_error("destination chunk phase, offset or capacity"));
        }
        let Some(mut buffer) = self.buffer.take() else {
            return self.fail(state_error("destination buffer unavailable"));
        };
        buffer.clear();
        buffer.extend_from_slice(bytes);
        self.enqueue(
            Command::Chunk { offset, buffer },
            StdFileDownloadPhase::Writing,
        )?;
        Ok(CallerDownloadSinkStatus::Pending)
    }
    fn poll_chunk(&mut self) -> io::Result<CallerDownloadSinkStatus> {
        if self.phase != StdFileDownloadPhase::Writing {
            return Err(state_error("no destination chunk pending"));
        }
        let Some(completion) = self.receive()? else {
            return Ok(CallerDownloadSinkStatus::Pending);
        };
        let Completion::Chunk { buffer, result } = completion else {
            return self.fail(state_error("unexpected chunk completion"));
        };
        let length = buffer.len();
        self.buffer = Some(buffer);
        match result {
            Ok(()) => {
                self.written += length;
                self.phase = StdFileDownloadPhase::Ready;
                Ok(CallerDownloadSinkStatus::Ready)
            }
            Err(error) => self.fail(error),
        }
    }
    fn begin_publish(&mut self, length: usize) -> io::Result<CallerDownloadSinkStatus> {
        if self.phase != StdFileDownloadPhase::Ready || length != self.written {
            return Err(state_error("destination publication phase or length"));
        }
        self.enqueue(
            Command::Publish { length },
            StdFileDownloadPhase::Publishing,
        )?;
        self.publication = StdFilePublication::Pending;
        Ok(CallerDownloadSinkStatus::Pending)
    }
    fn poll_publish(&mut self) -> io::Result<CallerDownloadSinkStatus> {
        if self.phase != StdFileDownloadPhase::Publishing {
            return Err(state_error("no destination publication pending"));
        }
        let Some(completion) = self.receive()? else {
            return Ok(CallerDownloadSinkStatus::Pending);
        };
        let Completion::Publish(completion) = completion else {
            self.publication = StdFilePublication::Uncertain;
            return self.fail(state_error("unexpected publication completion"));
        };
        self.publication = completion.publication;
        match completion.result {
            Ok(()) => {
                self.synchronized = true;
                self.phase = StdFileDownloadPhase::Published;
                Ok(CallerDownloadSinkStatus::Ready)
            }
            Err(error) => self.fail(error),
        }
    }
}

fn worker(
    storage: &mut impl WorkerStorage,
    commands: &Receiver<Command>,
    completions: &SyncSender<Completion>,
    durability: StdFileDownloadDurability,
) {
    let mut written = 0;
    while let Ok(command) = commands.recv() {
        let (completion, terminal) = match command {
            Command::Chunk { offset, buffer } => {
                let result = if offset == written {
                    storage.write(&buffer)
                } else {
                    Err(state_error("worker offset mismatch"))
                };
                if result.is_ok() {
                    written += buffer.len();
                }
                (Completion::Chunk { buffer, result }, false)
            }
            Command::Publish { length } => {
                let prepared = (|| {
                    if length != written {
                        return Err(state_error("worker publication length mismatch"));
                    }
                    storage.flush()?;
                    storage.sync()?;
                    Ok(())
                })();
                let mut publication = StdFilePublication::NotPublished;
                let result = prepared.and_then(|()| {
                    // A failing rename can be externally uncertain (e.g. a remote filesystem).
                    publication = StdFilePublication::Uncertain;
                    storage.publish()?;
                    publication = StdFilePublication::Published;
                    if durability == StdFileDownloadDurability::FileAndDirectory {
                        storage
                            .sync_directory()
                            .map_err(crate::ied::files::DownloadDirectorySyncError::wrap)?;
                    }
                    Ok(())
                });
                // Once rename succeeded, even a failed subsequent barrier must never admit abort
                // or another publication job. The original error and acknowledged effect survive.
                let terminal = publication == StdFilePublication::Published;
                (
                    Completion::Publish(PublishCompletion {
                        result,
                        publication,
                    }),
                    terminal,
                )
            }
            Command::Abort => {
                let result = storage.abort();
                let terminal = result.is_ok();
                (Completion::Abort(result), terminal)
            }
        };
        if completions.send(completion).is_err() || terminal {
            break;
        }
    }
}
