//! Shared collision-safe sibling staging creation for explicit local destinations.
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub(crate) fn absolute_destination(destination: &Path) -> io::Result<PathBuf> {
    // Validate before absolutizing so empty/dot/parent/root paths retain their refusal semantics.
    if destination.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination needs a file name",
        ));
    }
    std::path::absolute(destination)
}

/// Open and probe the directory barrier before staging any data.
#[cfg(unix)]
pub(crate) fn prepare_parent_barrier(destination: &Path) -> io::Result<File> {
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination parent missing"))?;
    let directory = File::open(parent)?;
    if !directory.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination parent is not a directory",
        ));
    }
    directory.sync_all()?;
    Ok(directory)
}

#[cfg(not(unix))]
pub(crate) fn prepare_parent_barrier(_: &Path) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "directory synchronization is not supported on this target",
    ))
}

pub(crate) fn create(destination: &Path) -> io::Result<(PathBuf, File)> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = destination.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "destination needs a file name")
    })?;
    // Disjoint first characters also avoid case-insensitive aliases of the destination.
    let prefix = if name.as_encoded_bytes().starts_with(b".") {
        "_openiec61850"
    } else {
        ".openiec61850"
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    for _ in 0..16 {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!("{prefix}-{}-{id}.part", std::process::id()));
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "staging name budget exhausted",
    ))
}
