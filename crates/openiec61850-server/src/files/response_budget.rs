//! Complete-PDU fitting, before handle/storage state changes.
use super::{FileFailure, Vec, wire};

pub(super) fn directory_page_limit(
    id: u32,
    maximum_bytes: usize,
    configured_entries: usize,
) -> Result<usize, FileFailure> {
    let measure = |entries| {
        wire::measure_file_response(
            id,
            wire::BorrowedFileResponse::Directory(wire::BorrowedFileDirectoryResponse {
                entries: wire::BorrowedDirectoryEntries::from_slice(entries),
                more_follows: false,
            }),
            wire::FileLimits::default(),
        )
        .map_err(|_| FileFailure::Resource)
    };
    let empty = measure(&[])?;
    let budget = maximum_bytes
        .checked_sub(empty)
        .ok_or(FileFailure::Resource)?;
    let smallest_entry = [wire::BorrowedDirectoryEntry {
        name: wire::BorrowedFileName::from_component(b"a"),
        attributes: wire::FileAttributes {
            size: 0,
            last_modified: None,
        },
    }];
    let minimum_entry_bytes = measure(&smallest_entry)? - empty;
    // Even when no entry fits, inspect one visible entry to distinguish refusal from EOF.
    Ok((budget / minimum_entry_bytes)
        .max(1)
        .min(configured_entries))
}
pub(super) fn encode(
    id: u32,
    response: wire::BorrowedFileResponse<'_>,
    maximum: usize,
) -> Result<Vec<u8>, FileFailure> {
    let limits = wire::FileLimits::default();
    let length =
        wire::measure_file_response(id, response, limits).map_err(|_| FileFailure::Resource)?;
    if length > maximum {
        return Err(FileFailure::Resource);
    }
    encode_measured(id, response, limits, length)
}

fn encode_measured(
    id: u32,
    response: wire::BorrowedFileResponse<'_>,
    limits: wire::FileLimits,
    length: usize,
) -> Result<Vec<u8>, FileFailure> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| FileFailure::Resource)?;
    output.resize(length, 0);
    wire::encode_file_response_into(id, response, limits, &mut output)
        .map_err(|_| FileFailure::Resource)?;
    Ok(output)
}
pub(super) fn fit_prefix<'a>(
    maximum_count: usize,
    empty_allowed: bool,
    maximum_bytes: usize,
    id: u32,
    response: impl Fn(usize) -> wire::BorrowedFileResponse<'a>,
) -> Result<(usize, Vec<u8>), FileFailure> {
    let limits = wire::FileLimits {
        max_read_size: usize::MAX,
        ..wire::FileLimits::default()
    };
    let measure = |count| {
        wire::measure_file_response(id, response(count), limits).map_err(|_| FileFailure::Resource)
    };
    let (count, length) = fit_measurement(maximum_count, maximum_bytes, measure)?;
    if count == 0 && !empty_allowed {
        return Err(FileFailure::Resource);
    }
    Ok((count, encode_measured(id, response(count), limits, length)?))
}

pub(super) fn open_snapshot_limit(
    id: u32,
    mut response: wire::FileOpenResponse<'_>,
    maximum_size: usize,
    maximum_bytes: usize,
) -> Result<usize, FileFailure> {
    let maximum_size = maximum_size.min(usize::try_from(u32::MAX).unwrap_or(usize::MAX));
    fit_measurement(maximum_size, maximum_bytes, |size| {
        response.attributes.size = u32::try_from(size).map_err(|_| FileFailure::Resource)?;
        wire::measure_file_response(
            id,
            wire::BorrowedFileResponse::Open(response),
            wire::FileLimits::default(),
        )
        .map_err(|_| FileFailure::Resource)
    })
    .map(|(size, _)| size)
}

fn fit_measurement(
    maximum_count: usize,
    maximum_bytes: usize,
    mut measure: impl FnMut(usize) -> Result<usize, FileFailure>,
) -> Result<(usize, usize), FileFailure> {
    let full = measure(maximum_count)?;
    let (count, length) = if full <= maximum_bytes {
        (maximum_count, full)
    } else {
        let mut lower = 0;
        let mut upper = maximum_count.saturating_sub(1);
        while lower < upper {
            let middle = lower + (upper - lower).div_ceil(2);
            if measure(middle)? <= maximum_bytes {
                lower = middle;
            } else {
                upper = middle - 1;
            }
        }
        (lower, measure(lower)?)
    };
    if length > maximum_bytes {
        return Err(FileFailure::Resource);
    }
    Ok((count, length))
}
