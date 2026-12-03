//! Internal filesystem effects; the same worker sequencing is used by injected fault tests.
use super::{StdFileDownloadDurability, state_error};
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};

pub(super) trait WorkerStorage {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
    fn publish(&mut self) -> io::Result<()>;
    fn sync_directory(&mut self) -> io::Result<()>;
    fn abort(&mut self) -> io::Result<()>;
}
pub(super) struct FileStorage<'a> {
    file: Option<File>,
    staging: &'a Path,
    destination: &'a Path,
    parent: Option<File>,
}
impl<'a> FileStorage<'a> {
    pub(super) fn new(
        file: File,
        staging: &'a Path,
        destination: &'a Path,
        parent: Option<File>,
    ) -> Self {
        Self {
            file: Some(file),
            staging,
            destination,
            parent,
        }
    }
    fn file(&mut self) -> io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| state_error("worker file closed"))
    }
}
impl WorkerStorage for FileStorage<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file()?.write_all(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file()?.flush()
    }
    fn sync(&mut self) -> io::Result<()> {
        self.file()?.sync_all()
    }
    fn publish(&mut self) -> io::Result<()> {
        drop(self.file.take());
        std::fs::rename(self.staging, self.destination)
    }
    fn abort(&mut self) -> io::Result<()> {
        drop(self.file.take());
        match std::fs::remove_file(self.staging) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
    fn sync_directory(&mut self) -> io::Result<()> {
        self.parent
            .as_ref()
            .ok_or_else(|| state_error("directory barrier was not prepared"))?
            .sync_all()
    }
}

pub(super) fn prepare_parent(
    destination: &Path,
    durability: StdFileDownloadDurability,
) -> io::Result<Option<File>> {
    if durability == StdFileDownloadDurability::File {
        return Ok(None);
    }
    crate::file_staging::prepare_parent_barrier(destination).map(Some)
}
