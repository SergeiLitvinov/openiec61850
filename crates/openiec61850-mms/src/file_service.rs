//! Bounded MMS file-management service codecs.
//!
//! Standard baseline: ISO 9506-2:2003, Edition 2, ASN.1 file services; IEC mapping baseline:
//! IEC 61850-8-1:2011+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use openiec61850_ber::{Class, DecodeError, SliceEncodeError, Tag, decode_i64, decode_tlv};

use crate::confirmed::{ConfirmedError, decode_confirmed_response};

mod borrowed;
pub use borrowed::*;

pub(crate) enum DownloadChunkError {
    Stalled,
    SizeLimit,
    SizeMismatch,
    ChunkLimit,
}

pub(crate) fn download_chunk_total(
    size: u64,
    received: u64,
    chunk_size: u64,
    more_follows: bool,
    max_bytes: u64,
    remaining_capacity: u64,
) -> Result<u64, DownloadChunkError> {
    if more_follows && chunk_size == 0 {
        return Err(DownloadChunkError::Stalled);
    }
    let total = received
        .checked_add(chunk_size)
        .filter(|total| *total <= max_bytes && *total <= size)
        .ok_or(DownloadChunkError::SizeLimit)?;
    if more_follows == (total == size) {
        return Err(DownloadChunkError::SizeMismatch);
    }
    if size - total > remaining_capacity {
        return Err(DownloadChunkError::ChunkLimit);
    }
    Ok(total)
}

const SEQUENCE: Tag = Tag::new(Class::Universal, true, 16);
const GRAPHIC_STRING: Tag = Tag::new(Class::Universal, false, 25);
const FILE_NAME_0: Tag = Tag::new(Class::ContextSpecific, true, 0);
const FILE_NAME_1: Tag = Tag::new(Class::ContextSpecific, true, 1);
const FILE_NAME_2: Tag = Tag::new(Class::ContextSpecific, true, 2);
const INTEGER_0: Tag = Tag::new(Class::ContextSpecific, false, 0);
const INTEGER_1: Tag = Tag::new(Class::ContextSpecific, false, 1);
const OCTETS_0: Tag = Tag::new(Class::ContextSpecific, false, 0);
const BOOLEAN_1: Tag = Tag::new(Class::ContextSpecific, false, 1);
const ATTRIBUTES_1: Tag = Tag::new(Class::ContextSpecific, true, 1);
const GENERALIZED_TIME_1: Tag = Tag::new(Class::ContextSpecific, false, 1);
const DIRECTORY_LIST: Tag = Tag::new(Class::ContextSpecific, true, 0);

const OBTAIN_FILE: u32 = 46;
const FILE_OPEN: u32 = 72;
const FILE_READ: u32 = 73;
const FILE_CLOSE: u32 = 74;
const FILE_RENAME: u32 = 75;
const FILE_DELETE: u32 = 76;
const FILE_DIRECTORY: u32 = 77;

/// Borrowed MMS `FileName` components.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub struct FileName<'a> {
    /// GraphicString components in path order.
    pub components: Vec<&'a [u8]>,
}

#[cfg(feature = "alloc")]
impl fmt::Debug for FileName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileName")
            .field("component_count", &self.components.len())
            .finish_non_exhaustive()
    }
}

/// File attributes returned by MMS.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct FileAttributes<'a> {
    /// File size in octets.
    pub size: u32,
    /// Optional raw GeneralizedTime contents.
    pub last_modified: Option<&'a [u8]>,
}

impl fmt::Debug for FileAttributes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileAttributes")
            .field("size", &self.size)
            .field("has_last_modified", &self.last_modified.is_some())
            .finish_non_exhaustive()
    }
}

/// Result of FileOpen.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileOpenResponse<'a> {
    /// File-read state-machine identifier.
    pub frsm_id: i32,
    /// Current file attributes.
    pub attributes: FileAttributes<'a>,
}

/// One FileRead chunk.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct FileReadResponse<'a> {
    /// Borrowed file octets.
    pub data: &'a [u8],
    /// Whether another FileRead is required; defaults to true when absent.
    pub more_follows: bool,
}

impl fmt::Debug for FileReadResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileReadResponse")
            .field("data_len", &self.data.len())
            .field("more_follows", &self.more_follows)
            .finish_non_exhaustive()
    }
}

/// One file-directory entry.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryEntry<'a> {
    /// Entry name.
    pub name: FileName<'a>,
    /// Entry attributes.
    pub attributes: FileAttributes<'a>,
}

/// One bounded FileDirectory page.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub struct FileDirectoryResponse<'a> {
    /// Entries in server order.
    pub entries: Vec<DirectoryEntry<'a>>,
    /// Whether another page follows; defaults to false when absent.
    pub more_follows: bool,
}

#[cfg(feature = "alloc")]
impl fmt::Debug for FileDirectoryResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileDirectoryResponse")
            .field("entry_count", &self.entries.len())
            .field("more_follows", &self.more_follows)
            .finish_non_exhaustive()
    }
}

/// Resource limits for file names, pages, and chunks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileLimits {
    /// Maximum GraphicString components in one FileName.
    pub max_name_components: usize,
    /// Maximum octets in one component.
    pub max_component_length: usize,
    /// Maximum entries in one directory page.
    pub max_directory_entries: usize,
    /// Maximum accepted FileRead chunk size.
    pub max_read_size: usize,
}

impl Default for FileLimits {
    fn default() -> Self {
        Self {
            max_name_components: 64,
            max_component_length: 1024,
            max_directory_entries: 4096,
            max_read_size: 16 * 1024 * 1024,
        }
    }
}

/// MMS file codec failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileError {
    /// Confirmed-PDU framing failed.
    Confirmed(ConfirmedError),
    /// BER decoding failed.
    Ber(DecodeError),
    /// Caller-output encoding capacity or size overflow.
    BerSlice(SliceEncodeError),
    /// Service or field tag is unexpected.
    UnexpectedTag,
    /// A required field is absent or trailing fields remain.
    InvalidStructure(&'static str),
    /// Integer is outside its ASN.1 subtype range.
    InvalidInteger(i64),
    /// FileName is empty or contains unsupported GraphicString octets.
    InvalidFileName,
    /// BOOLEAN is not strict BER false/true.
    InvalidBoolean,
    /// Owned codec storage could not be reserved.
    AllocationFailed,
    /// A configured resource limit was exceeded.
    ResourceLimitExceeded {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
}

impl fmt::Display for FileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Confirmed(error) => error.fmt(formatter),
            Self::Ber(error) => error.fmt(formatter),
            Self::BerSlice(error) => error.fmt(formatter),
            Self::UnexpectedTag => formatter.write_str("unexpected MMS file-service tag"),
            Self::InvalidStructure(field) => write!(formatter, "invalid MMS file field {field}"),
            Self::InvalidInteger(value) => write!(formatter, "invalid MMS file integer {value}"),
            Self::InvalidFileName => formatter.write_str("invalid MMS FileName"),
            Self::InvalidBoolean => formatter.write_str("invalid MMS file BOOLEAN"),
            Self::AllocationFailed => formatter.write_str("MMS file allocation failed"),
            Self::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "MMS file {resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for FileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Confirmed(error) => Some(error),
            Self::Ber(error) => Some(error),
            Self::BerSlice(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ConfirmedError> for FileError {
    fn from(error: ConfirmedError) -> Self {
        Self::Confirmed(error)
    }
}

impl From<DecodeError> for FileError {
    fn from(error: DecodeError) -> Self {
        Self::Ber(error)
    }
}

impl From<SliceEncodeError> for FileError {
    fn from(error: SliceEncodeError) -> Self {
        Self::BerSlice(error)
    }
}
#[cfg(feature = "alloc")]
impl From<alloc::collections::TryReserveError> for FileError {
    fn from(_: alloc::collections::TryReserveError) -> Self {
        Self::AllocationFailed
    }
}
#[cfg(feature = "alloc")]
pub(crate) fn append_request(
    id: u32,
    value: BorrowedFileRequest<'_>,
    limits: FileLimits,
    output: &mut Vec<u8>,
) -> Result<(), FileError> {
    crate::writer::try_append(output, |writer| {
        borrowed::encode_request(id, value, limits, writer)
    })
}
/// Measure the complete BER file request without writing output or allocating.
/// # Errors
/// Invalid file fields, resource limits or unrepresentable encoded size.
pub fn measure_file_request(
    id: u32,
    value: BorrowedFileRequest<'_>,
    limits: FileLimits,
) -> Result<usize, FileError> {
    crate::writer::measured(|writer| borrowed::encode_request(id, value, limits, writer))
}
#[cfg(feature = "alloc")]
pub(crate) fn append_response(
    id: u32,
    value: BorrowedFileResponse<'_>,
    limits: FileLimits,
    output: &mut Vec<u8>,
) -> Result<(), FileError> {
    crate::writer::try_append(output, |writer| {
        borrowed::encode_response(id, value, limits, writer)
    })
}
/// Measure the complete BER file response without writing output or allocating.
/// # Errors
/// Invalid file fields, resource limits or unrepresentable encoded size.
pub fn measure_file_response(
    id: u32,
    value: BorrowedFileResponse<'_>,
    limits: FileLimits,
) -> Result<usize, FileError> {
    crate::writer::measured(|writer| borrowed::encode_response(id, value, limits, writer))
}

pub(crate) fn fit_file_read_payload(
    id: u32,
    data: &[u8],
    remaining: usize,
    limits: FileLimits,
    pdu_limit: usize,
) -> Result<Option<usize>, FileError> {
    let fits = |count| {
        measure_file_response(
            id,
            BorrowedFileResponse::Read(FileReadResponse {
                data: &data[..count],
                more_follows: count < remaining,
            }),
            limits,
        )
        .map(|size| size <= pdu_limit)
    };
    let maximum = remaining.min(data.len()).min(limits.max_read_size);
    let minimum = usize::from(remaining != 0);
    if maximum >= minimum && fits(maximum)? {
        return Ok(Some(maximum));
    }
    // Smaller candidates all omit the explicit EOF field, so their size is monotonic.
    if maximum <= minimum || !fits(minimum)? {
        return Ok(None);
    }
    let mut low = minimum;
    let mut high = maximum - 1;
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        if fits(middle)? {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    Ok(Some(low))
}
#[cfg(feature = "alloc")]
fn append_unbounded_response(id: u32, value: BorrowedFileResponse<'_>, output: &mut Vec<u8>) {
    append_response(
        id,
        value,
        FileLimits {
            max_read_size: usize::MAX,
            ..FileLimits::default()
        },
        output,
    )
    .expect("infallible scalar file response has representable encoded length");
}
fn validate_component(value: &[u8], limits: FileLimits) -> Result<(), FileError> {
    if value.len() > limits.max_component_length {
        return Err(FileError::ResourceLimitExceeded {
            resource: "name component length",
            limit: limits.max_component_length,
        });
    }
    if value.is_empty() || !value.iter().all(|octet| (0x20..=0x7e).contains(octet)) {
        return Err(FileError::InvalidFileName);
    }
    Ok(())
}

fn decode_u32(value: &[u8]) -> Result<u32, FileError> {
    let value = decode_i64(value)?;
    u32::try_from(value).map_err(|_| FileError::InvalidInteger(value))
}

fn decode_i32(value: &[u8]) -> Result<i32, FileError> {
    let value = decode_i64(value)?;
    i32::try_from(value).map_err(|_| FileError::InvalidInteger(value))
}

fn response(input: &[u8], tag: u32, constructed: bool) -> Result<(u32, &[u8]), FileError> {
    let pdu = decode_confirmed_response(input)?;
    if pdu.service.tag_number != tag || pdu.service.constructed != constructed {
        return Err(FileError::UnexpectedTag);
    }
    Ok((pdu.invoke_id, pdu.service.contents))
}

fn decode_attributes(contents: &[u8]) -> Result<FileAttributes<'_>, FileError> {
    let (size, rest) = decode_tlv(contents)?;
    if size.tag != INTEGER_0 {
        return Err(FileError::UnexpectedTag);
    }
    let (last_modified, rest) = if rest.is_empty() {
        (None, rest)
    } else {
        let (time, rest) = decode_tlv(rest)?;
        if time.tag != GENERALIZED_TIME_1 {
            return Err(FileError::UnexpectedTag);
        }
        (Some(time.value), rest)
    };
    if !rest.is_empty() {
        return Err(FileError::InvalidStructure("FileAttributes"));
    }
    Ok(FileAttributes {
        size: decode_u32(size.value)?,
        last_modified,
    })
}

/// Encodes FileOpen request atomically.
///
/// # Errors
///
/// Returns [`FileError`] for invalid names or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_file_open_request(
    invoke_id: u32,
    name: &FileName<'_>,
    initial_position: u32,
    limits: FileLimits,
    output: &mut Vec<u8>,
) -> Result<(), FileError> {
    append_request(
        invoke_id,
        BorrowedFileRequest::Open {
            name: BorrowedFileName::from_slice(&name.components),
            position: initial_position,
        },
        limits,
        output,
    )
}

/// Encodes FileOpen response.
#[cfg(feature = "alloc")]
pub fn encode_file_open_response(
    invoke_id: u32,
    value: FileOpenResponse<'_>,
    output: &mut Vec<u8>,
) {
    append_unbounded_response(invoke_id, BorrowedFileResponse::Open(value), output);
}

/// Decodes FileOpen response.
///
/// # Errors
///
/// Returns [`FileError`] for malformed confirmed-PDU or service fields.
pub fn decode_file_open_response(input: &[u8]) -> Result<(u32, FileOpenResponse<'_>), FileError> {
    let (invoke_id, contents) = response(input, FILE_OPEN, true)?;
    let (frsm, rest) = decode_tlv(contents)?;
    let (attributes, rest) = decode_tlv(rest)?;
    if frsm.tag != INTEGER_0 || attributes.tag != ATTRIBUTES_1 || !rest.is_empty() {
        return Err(FileError::UnexpectedTag);
    }
    Ok((
        invoke_id,
        FileOpenResponse {
            frsm_id: decode_i32(frsm.value)?,
            attributes: decode_attributes(attributes.value)?,
        },
    ))
}

/// Encodes FileRead request.
/// # Panics
/// Only if a fixed handle request cannot be represented, an internal invariant failure.
#[cfg(feature = "alloc")]
pub fn encode_file_read_request(invoke_id: u32, frsm_id: i32, output: &mut Vec<u8>) {
    append_request(
        invoke_id,
        BorrowedFileRequest::Read(frsm_id),
        FileLimits::default(),
        output,
    )
    .expect("fixed file handle request fits");
}

/// Encodes FileRead response.
#[cfg(feature = "alloc")]
pub fn encode_file_read_response(
    invoke_id: u32,
    value: FileReadResponse<'_>,
    output: &mut Vec<u8>,
) {
    append_unbounded_response(invoke_id, BorrowedFileResponse::Read(value), output);
}

/// Decodes bounded FileRead response.
///
/// # Errors
///
/// Returns [`FileError`] for malformed fields or an oversized data chunk.
pub fn decode_file_read_response(
    input: &[u8],
    limits: FileLimits,
) -> Result<(u32, FileReadResponse<'_>), FileError> {
    let (invoke_id, contents) = response(input, FILE_READ, true)?;
    let (data, rest) = decode_tlv(contents)?;
    if data.tag != OCTETS_0 {
        return Err(FileError::UnexpectedTag);
    }
    if data.value.len() > limits.max_read_size {
        return Err(FileError::ResourceLimitExceeded {
            resource: "read chunk",
            limit: limits.max_read_size,
        });
    }
    let more_follows = if rest.is_empty() {
        true
    } else {
        let (more, trailing) = decode_tlv(rest)?;
        if more.tag != BOOLEAN_1 || !trailing.is_empty() {
            return Err(FileError::UnexpectedTag);
        }
        openiec61850_ber::decode_bool(more.value).map_err(|_| FileError::InvalidBoolean)?
    };
    Ok((
        invoke_id,
        FileReadResponse {
            data: data.value,
            more_follows,
        },
    ))
}

/// Encodes FileClose request.
/// # Panics
/// Only if a fixed handle request cannot be represented, an internal invariant failure.
#[cfg(feature = "alloc")]
pub fn encode_file_close_request(invoke_id: u32, frsm_id: i32, output: &mut Vec<u8>) {
    append_request(
        invoke_id,
        BorrowedFileRequest::Close(frsm_id),
        FileLimits::default(),
        output,
    )
    .expect("fixed file handle request fits");
}

fn decode_null_response(input: &[u8], tag: u32) -> Result<u32, FileError> {
    let (invoke_id, contents) = response(input, tag, false)?;
    if !contents.is_empty() {
        return Err(FileError::InvalidStructure("NULL response"));
    }
    Ok(invoke_id)
}

/// Encodes FileClose response.
#[cfg(feature = "alloc")]
pub fn encode_file_close_response(invoke_id: u32, output: &mut Vec<u8>) {
    append_unbounded_response(invoke_id, BorrowedFileResponse::Closed, output);
}
/// Decodes FileClose response.
///
/// # Errors
///
/// Returns [`FileError`] unless the response is the expected empty service.
pub fn decode_file_close_response(input: &[u8]) -> Result<u32, FileError> {
    decode_null_response(input, FILE_CLOSE)
}

/// Encodes ObtainFile upload request without an optional third-party source server.
///
/// # Errors
///
/// Returns [`FileError`] for invalid names or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_obtain_file_request(
    invoke_id: u32,
    source: &FileName<'_>,
    destination: &FileName<'_>,
    limits: FileLimits,
    output: &mut Vec<u8>,
) -> Result<(), FileError> {
    append_request(
        invoke_id,
        BorrowedFileRequest::Obtain {
            source: BorrowedFileName::from_slice(&source.components),
            destination: BorrowedFileName::from_slice(&destination.components),
        },
        limits,
        output,
    )
}

/// Encodes/decodes successful ObtainFile response.
#[cfg(feature = "alloc")]
pub fn encode_obtain_file_response(invoke_id: u32, output: &mut Vec<u8>) {
    append_unbounded_response(invoke_id, BorrowedFileResponse::Obtained, output);
}
/// Decodes successful ObtainFile response.
///
/// # Errors
///
/// Returns [`FileError`] unless the response is the expected empty service.
pub fn decode_obtain_file_response(input: &[u8]) -> Result<u32, FileError> {
    decode_null_response(input, OBTAIN_FILE)
}

/// Encodes FileRename request atomically.
///
/// # Errors
///
/// Returns [`FileError`] for invalid names or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_file_rename_request(
    invoke_id: u32,
    current: &FileName<'_>,
    new: &FileName<'_>,
    limits: FileLimits,
    output: &mut Vec<u8>,
) -> Result<(), FileError> {
    append_request(
        invoke_id,
        BorrowedFileRequest::Rename {
            current: BorrowedFileName::from_slice(&current.components),
            new: BorrowedFileName::from_slice(&new.components),
        },
        limits,
        output,
    )
}

/// Encodes/decodes successful FileRename response.
#[cfg(feature = "alloc")]
pub fn encode_file_rename_response(invoke_id: u32, output: &mut Vec<u8>) {
    append_unbounded_response(invoke_id, BorrowedFileResponse::Renamed, output);
}
/// Decodes successful FileRename response.
///
/// # Errors
///
/// Returns [`FileError`] unless the response is the expected empty service.
pub fn decode_file_rename_response(input: &[u8]) -> Result<u32, FileError> {
    decode_null_response(input, FILE_RENAME)
}

/// Encodes FileDelete request atomically.
///
/// # Errors
///
/// Returns [`FileError`] for an invalid name or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_file_delete_request(
    invoke_id: u32,
    name: &FileName<'_>,
    limits: FileLimits,
    output: &mut Vec<u8>,
) -> Result<(), FileError> {
    append_request(
        invoke_id,
        BorrowedFileRequest::Delete(BorrowedFileName::from_slice(&name.components)),
        limits,
        output,
    )
}

/// Encodes/decodes successful FileDelete response.
#[cfg(feature = "alloc")]
pub fn encode_file_delete_response(invoke_id: u32, output: &mut Vec<u8>) {
    append_unbounded_response(invoke_id, BorrowedFileResponse::Deleted, output);
}
/// Decodes successful FileDelete response.
///
/// # Errors
///
/// Returns [`FileError`] unless the response is the expected empty service.
pub fn decode_file_delete_response(input: &[u8]) -> Result<u32, FileError> {
    decode_null_response(input, FILE_DELETE)
}

/// Encodes a paginated FileDirectory request atomically.
///
/// # Errors
///
/// Returns [`FileError`] for invalid names or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_file_directory_request(
    invoke_id: u32,
    specification: Option<&FileName<'_>>,
    continue_after: Option<&FileName<'_>>,
    limits: FileLimits,
    output: &mut Vec<u8>,
) -> Result<(), FileError> {
    append_request(
        invoke_id,
        BorrowedFileRequest::Directory {
            specification: specification.map(|name| BorrowedFileName::from_slice(&name.components)),
            after: continue_after.map(|name| BorrowedFileName::from_slice(&name.components)),
        },
        limits,
        output,
    )
}

/// Encodes FileDirectory response atomically.
///
/// # Errors
///
/// Returns [`FileError`] for invalid entries or exceeded limits.
#[cfg(feature = "alloc")]
pub fn encode_file_directory_response(
    invoke_id: u32,
    value: &FileDirectoryResponse<'_>,
    limits: FileLimits,
    output: &mut Vec<u8>,
) -> Result<(), FileError> {
    append_response(
        invoke_id,
        BorrowedFileResponse::Directory(BorrowedFileDirectoryResponse {
            entries: BorrowedDirectoryEntries::from_owned(&value.entries),
            more_follows: value.more_follows,
        }),
        limits,
        output,
    )
}

/// Decodes a bounded FileDirectory response page.
///
/// # Errors
///
/// Returns [`FileError`] for malformed fields or exceeded limits.
#[cfg(feature = "alloc")]
pub fn decode_file_directory_response(
    input: &[u8],
    limits: FileLimits,
) -> Result<(u32, FileDirectoryResponse<'_>), FileError> {
    let (id, value) = decode_file_directory_response_borrowed(input, limits)?;
    Ok((id, copy_directory_response(value)?))
}

#[cfg(feature = "alloc")]
pub(crate) fn copy_directory_response(
    value: BorrowedFileDirectoryResponse<'_>,
) -> Result<FileDirectoryResponse<'_>, FileError> {
    let mut entries = Vec::new();
    entries.try_reserve_exact(value.entries.len())?;
    for entry in value.entries.iter() {
        let mut components = Vec::new();
        components.try_reserve_exact(entry.name.len())?;
        components.extend(entry.name.iter());
        entries.push(DirectoryEntry {
            name: FileName { components },
            attributes: entry.attributes,
        });
    }
    Ok(FileDirectoryResponse {
        entries,
        more_follows: value.more_follows,
    })
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[cfg(feature = "std")]
    #[test]
    fn file_request_name_allocation_failure_can_be_retried() {
        use openiec61850_alloc_profile::fail_after;
        let name = FileName {
            components: vec![b"dir/", b"file"],
        };
        let limits = FileLimits::default();
        let mut wire = Vec::new();
        encode_file_open_request(7, &name, 0, limits, &mut wire).unwrap();
        for allowed in 0..3 {
            assert_eq!(
                fail_after(allowed, || decode_file_source_request(&wire, limits)),
                Err(FileError::AllocationFailed)
            );
        }
        assert_eq!(decode_file_source_request(&wire, limits).unwrap().0, 7);

        wire.clear();
        encode_obtain_file_request(8, &name, &name, limits, &mut wire).unwrap();
        for allowed in 0..6 {
            assert_eq!(
                fail_after(allowed, || decode_file_request(&wire, limits)),
                Err(FileError::AllocationFailed)
            );
        }
        let (id, request) = decode_file_request(&wire, limits).unwrap();
        assert_eq!(id, 8);
        assert_eq!(
            request,
            FileRequest::Obtain {
                source: vec![b"dir/".to_vec(), b"file".to_vec()],
                destination: vec![b"dir/".to_vec(), b"file".to_vec()],
            }
        );
    }

    fn name(value: &[u8]) -> FileName<'_> {
        FileName {
            components: vec![value],
        }
    }

    #[test]
    fn round_trips_open_read_and_close_responses() {
        let attributes = FileAttributes {
            size: 42,
            last_modified: Some(b"20260811120000Z"),
        };
        let mut encoded = Vec::new();
        encode_file_open_response(
            1,
            FileOpenResponse {
                frsm_id: 7,
                attributes,
            },
            &mut encoded,
        );
        assert_eq!(
            decode_file_open_response(&encoded),
            Ok((
                1,
                FileOpenResponse {
                    frsm_id: 7,
                    attributes
                }
            ))
        );
        encoded.clear();
        encode_file_read_response(
            2,
            FileReadResponse {
                data: b"abc",
                more_follows: false,
            },
            &mut encoded,
        );
        assert_eq!(
            decode_file_read_response(&encoded, FileLimits::default()),
            Ok((
                2,
                FileReadResponse {
                    data: b"abc",
                    more_follows: false
                }
            ))
        );
        let (_, response) = decode_file_response_borrowed(&encoded, FileLimits::default()).unwrap();
        let debug = std::format!("{response:#?}");
        assert!(debug.contains("data_len: 3"));
        assert!(!debug.contains("data:"));
        encoded.clear();
        encode_file_close_response(3, &mut encoded);
        assert_eq!(decode_file_close_response(&encoded), Ok(3));
    }

    #[test]
    fn round_trips_directory_page() {
        let page = FileDirectoryResponse {
            entries: vec![DirectoryEntry {
                name: name(b"report.cid"),
                attributes: FileAttributes {
                    size: 9,
                    last_modified: None,
                },
            }],
            more_follows: true,
        };
        let mut encoded = Vec::new();
        encode_file_directory_response(5, &page, FileLimits::default(), &mut encoded)
            .expect("encode");
        let (_, borrowed) = decode_file_response_borrowed(&encoded, FileLimits::default()).unwrap();
        let BorrowedFileResponse::Directory(borrowed) = borrowed else {
            panic!("directory")
        };
        let entry = borrowed.entries.iter().next().unwrap();
        assert_eq!(entry.name.iter().next(), Some(b"report.cid".as_slice()));
        let debug = std::format!("{borrowed:#?} {entry:?} {:?}", borrowed.entries.iter());
        assert!(debug.contains("remaining: 1"));
        for field in ["source:", "components:", "last_modified: None"] {
            assert!(!debug.contains(field), "{debug}");
        }
        assert_eq!(
            decode_file_directory_response(&encoded, FileLimits::default()),
            Ok((5, page))
        );
    }

    #[test]
    fn encodes_management_and_obtain_file_requests_atomically() {
        let source = name(b"source.cid");
        let destination = name(b"destination.cid");
        let mut request = Vec::new();
        encode_obtain_file_request(
            7,
            &source,
            &destination,
            FileLimits::default(),
            &mut request,
        )
        .expect("obtain file");
        let (_, request) = decode_file_request(&request, FileLimits::default()).unwrap();
        assert_eq!(std::format!("{request:#?}"), "Obtain { .. }");
        for encode in [
            encode_obtain_file_request
                as fn(
                    u32,
                    &FileName<'_>,
                    &FileName<'_>,
                    FileLimits,
                    &mut Vec<u8>,
                ) -> Result<(), FileError>,
            encode_file_rename_request,
        ] {
            let mut output = vec![0xaa];
            encode(7, &source, &destination, FileLimits::default(), &mut output).expect("encode");
            assert_eq!(output[0], 0xaa);
        }
        let invalid = FileName {
            components: vec![b"bad\n"],
        };
        let mut output = vec![0xaa];
        assert!(
            encode_file_delete_request(8, &invalid, FileLimits::default(), &mut output).is_err()
        );
        assert_eq!(output, vec![0xaa]);
    }

    #[test]
    fn enforces_read_and_directory_limits() {
        let mut encoded = Vec::new();
        encode_file_read_response(
            1,
            FileReadResponse {
                data: b"abc",
                more_follows: true,
            },
            &mut encoded,
        );
        let limits = FileLimits {
            max_read_size: 2,
            ..FileLimits::default()
        };
        assert!(matches!(
            decode_file_read_response(&encoded, limits),
            Err(FileError::ResourceLimitExceeded {
                resource: "read chunk",
                ..
            })
        ));
    }
}

/// Owned reverse request accepted only while an explicit ObtainFile upload is pending.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub enum FileSourceRequest {
    /// Open the exact application-provided source name at an explicit position.
    Open {
        /// Bounded wire name; never interpret as a local filesystem path.
        components: Vec<Vec<u8>>,
        /// Initial byte offset.
        position: u32,
    },
    /// Read the next chunk from this handle.
    Read(i32),
    /// Close this handle.
    Close(i32),
}
#[cfg(feature = "alloc")]
impl fmt::Debug for FileSourceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open {
                position,
                components,
            } => f
                .debug_struct("Open")
                .field("position", position)
                .field("component_count", &components.len())
                .finish_non_exhaustive(),
            Self::Read(handle) => f.debug_tuple("Read").field(handle).finish(),
            Self::Close(handle) => f.debug_tuple("Close").field(handle).finish(),
        }
    }
}
/// Typed response to a reverse file request.
pub enum FileSourceResponse<'a> {
    /// Open acknowledgement and size.
    Open(FileOpenResponse<'a>),
    /// Bounded data chunk.
    Read(FileReadResponse<'a>),
    /// Close acknowledgement.
    Close,
}
/// Decode a bounded reverse FileOpen/Read/Close request.
/// # Errors
/// Unsupported service, malformed request, invalid integer, exceeded name limits
/// or allocation refusal.
#[cfg(feature = "alloc")]
pub fn decode_file_source_request(
    input: &[u8],
    limits: FileLimits,
) -> Result<(u32, FileSourceRequest), FileError> {
    let pdu = crate::confirmed::decode_confirmed_request(input)?;
    if !matches!(
        (pdu.service.tag_number, pdu.service.constructed),
        (FILE_OPEN, true) | (FILE_READ | FILE_CLOSE, false)
    ) {
        return Err(FileError::UnexpectedTag);
    }
    let (id, value) = decode_file_request_borrowed(input, limits)?;
    let value = match value {
        BorrowedFileRequest::Open { name, position } => FileSourceRequest::Open {
            components: owned_name(name)?,
            position,
        },
        BorrowedFileRequest::Read(handle) => FileSourceRequest::Read(handle),
        BorrowedFileRequest::Close(handle) => FileSourceRequest::Close(handle),
        _ => return Err(FileError::UnexpectedTag),
    };
    Ok((id, value))
}

/// Owned file-management request, bounded before allocating names.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub enum FileRequest {
    /// Open/read/close a file handle.
    Source(FileSourceRequest),
    /// Atomically request a source-to-destination transfer on this association.
    Obtain {
        /// Source filename components.
        source: Vec<Vec<u8>>,
        /// Destination filename components.
        destination: Vec<Vec<u8>>,
    },
    /// Rename without deriving a local filesystem path.
    Rename {
        /// Existing filename.
        current: Vec<Vec<u8>>,
        /// Requested filename.
        new: Vec<Vec<u8>>,
    },
    /// Delete one file.
    Delete(Vec<Vec<u8>>),
    /// Ordered directory page.
    Directory {
        /// Optional directory specification.
        specification: Option<Vec<Vec<u8>>>,
        /// Exclusive continuation filename.
        after: Option<Vec<Vec<u8>>>,
    },
}

#[cfg(feature = "alloc")]
impl fmt::Debug for FileRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(request) => f.debug_tuple("Source").field(request).finish(),
            Self::Obtain { .. } => f.write_str("Obtain { .. }"),
            Self::Rename { .. } => f.write_str("Rename { .. }"),
            Self::Delete(_) => f.write_str("Delete(..)"),
            Self::Directory {
                specification,
                after,
            } => f
                .debug_struct("Directory")
                .field("has_specification", &specification.is_some())
                .field("has_after", &after.is_some())
                .finish_non_exhaustive(),
        }
    }
}

/// Decode an owned file service request; third-party ObtainFile sources are not supported.
/// # Errors
/// Malformed tags, integer/name limits, unsupported service options or allocation refusal.
#[cfg(feature = "alloc")]
pub fn decode_file_request(
    input: &[u8],
    limits: FileLimits,
) -> Result<(u32, FileRequest), FileError> {
    let (id, value) = decode_file_request_borrowed(input, limits)?;
    let value = match value {
        BorrowedFileRequest::Open { name, position } => {
            FileRequest::Source(FileSourceRequest::Open {
                components: owned_name(name)?,
                position,
            })
        }
        BorrowedFileRequest::Read(handle) => FileRequest::Source(FileSourceRequest::Read(handle)),
        BorrowedFileRequest::Close(handle) => FileRequest::Source(FileSourceRequest::Close(handle)),
        BorrowedFileRequest::Obtain {
            source,
            destination,
        } => FileRequest::Obtain {
            source: owned_name(source)?,
            destination: owned_name(destination)?,
        },
        BorrowedFileRequest::Rename { current, new } => FileRequest::Rename {
            current: owned_name(current)?,
            new: owned_name(new)?,
        },
        BorrowedFileRequest::Delete(name) => FileRequest::Delete(owned_name(name)?),
        BorrowedFileRequest::Directory {
            specification,
            after,
        } => FileRequest::Directory {
            specification: specification.map(owned_name).transpose()?,
            after: after.map(owned_name).transpose()?,
        },
    };
    Ok((id, value))
}

#[cfg(feature = "alloc")]
pub(crate) fn owned_name(name: BorrowedFileName<'_>) -> Result<Vec<Vec<u8>>, FileError> {
    let mut components = Vec::new();
    components.try_reserve_exact(name.len())?;
    for component in name.iter() {
        components.push(crate::runner::try_copy_octets(component)?);
    }
    Ok(components)
}
