//! Visible file metadata pagination with bounded backend progress and postconditions.
use super::{AuthorizedService, FileFailure, FileMetadata, FileService, wire};
use alloc::{string::String, vec::Vec};
impl FileService {
    pub(super) fn protected_directory(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_limit: usize,
        id: u32,
        maximum_bytes: usize,
        permit: &mut impl FnMut(AuthorizedService, &str) -> bool,
    ) -> Result<(Vec<FileMetadata>, bool), FileFailure> {
        let mut visible = Vec::new();
        let mut marker = None::<String>;
        let mut scanned = 0;
        let mut entry_bytes = 0_usize;
        let mut continuing_count = 0;
        let limits = wire::FileLimits::default();
        let fits = |bytes, more| {
            wire::measure_file_directory_pdu(id, bytes, more)
                .map(|size| size <= maximum_bytes)
                .map_err(|_| FileFailure::Resource)
        };
        loop {
            let remaining = self.directory_scan_entries - scanned;
            // At the exact quota boundary only test for EOF, without inspecting or
            // authorizing another candidate.
            let wanted = page_limit - visible.len() + 1;
            let maximum = wanted.min(remaining).max(1);
            let candidates = self
                .store
                .directory(prefix, marker.as_deref().or(after), maximum)?;
            if remaining == 0 {
                return if candidates.is_empty() {
                    Ok((visible, false))
                } else {
                    Err(FileFailure::Resource)
                };
            }
            if candidates.len() > maximum {
                return Err(FileFailure::Resource);
            }
            let exhausted = candidates.len() < maximum;
            for entry in candidates {
                let name = entry.name.as_str();
                if name.len() > 1024 {
                    return Err(FileFailure::Resource);
                }
                if !name.starts_with(prefix)
                    || marker
                        .as_deref()
                        .or(after)
                        .is_some_and(|previous| name <= previous)
                {
                    return Err(FileFailure::Invalid);
                }
                scanned += 1;
                let cursor = marker.get_or_insert_with(String::new);
                cursor.clear();
                cursor
                    .try_reserve(name.len())
                    .map_err(|_| FileFailure::Resource)?;
                cursor.push_str(name);
                if permit(AuthorizedService::FileRead, name) {
                    let size = wire::measure_file_directory_entry(directory_entry(&entry), limits)
                        .map_err(|_| FileFailure::Resource)?;
                    let next = entry_bytes.checked_add(size).ok_or(FileFailure::Resource)?;
                    if visible.len() == page_limit || !fits(next, false)? {
                        // The last fitting final page may be too large once the
                        // continuation flag is present.
                        if continuing_count == 0 {
                            return Err(FileFailure::Resource);
                        }
                        visible.truncate(continuing_count);
                        return Ok((visible, true));
                    }
                    visible.try_reserve(1).map_err(|_| FileFailure::Resource)?;
                    visible.push(entry);
                    entry_bytes = next;
                    if fits(entry_bytes, true)? {
                        continuing_count = visible.len();
                    }
                }
            }
            if exhausted {
                return Ok((visible, false));
            }
        }
    }
}

pub(super) fn directory_entry(entry: &FileMetadata) -> wire::BorrowedDirectoryEntry<'_> {
    wire::BorrowedDirectoryEntry {
        name: wire::BorrowedFileName::from_component(entry.name.as_str().as_bytes()),
        attributes: wire::FileAttributes {
            size: entry.size,
            last_modified: None,
        },
    }
}
