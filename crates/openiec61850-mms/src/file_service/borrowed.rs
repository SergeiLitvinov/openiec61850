//! Caller-memory file services sharing the existing supported wire profile.
use super::{
    ATTRIBUTES_1, BOOLEAN_1, DIRECTORY_LIST, FILE_CLOSE, FILE_DELETE, FILE_DIRECTORY, FILE_NAME_0,
    FILE_NAME_1, FILE_NAME_2, FILE_OPEN, FILE_READ, FILE_RENAME, FileAttributes, FileError,
    FileLimits, FileOpenResponse, FileReadResponse, GENERALIZED_TIME_1, GRAPHIC_STRING, INTEGER_0,
    INTEGER_1, OBTAIN_FILE, OCTETS_0, SEQUENCE, decode_attributes, decode_i32, decode_u32,
    validate_component,
};
use crate::writer::{Writer, encode_into, measured};
use core::iter::FusedIterator;
use openiec61850_ber::{Class, SliceEncodeError, Tag, decode_tlv};

#[derive(Clone, Copy, Debug)]
enum NameSource<'a> {
    Component(&'a [u8]),
    Slice(&'a [&'a [u8]]),
    Wire(&'a [u8]),
}
/// FileName backed by caller component slices or fully validated wire contents.
#[derive(Clone, Copy)]
pub struct BorrowedFileName<'a> {
    source: NameSource<'a>,
    count: usize,
}

impl core::fmt::Debug for BorrowedFileName<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedFileName")
            .field("component_count", &self.count)
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedFileName<'a> {
    /// Borrow a one-component name directly. Encoding still validates the component.
    pub const fn from_component(component: &'a [u8]) -> Self {
        Self {
            source: NameSource::Component(component),
            count: 1,
        }
    }

    /// Reference application components; encoding validates nonempty printable names and quotas.
    pub const fn from_slice(components: &'a [&'a [u8]]) -> Self {
        Self {
            source: NameSource::Slice(components),
            count: components.len(),
        }
    }
    /// Validate the same whole-name profile used by encoding, without output or allocation.
    /// # Errors
    /// Empty/nonprintable names or configured component count/length quota.
    pub fn validate(self, limits: FileLimits) -> Result<(), FileError> {
        measured(|writer| name_contents(self, limits, writer)).map(|_| ())
    }
    /// Number of GraphicString components.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether no components were supplied.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Exact-size, fused component iterator; decoded names passed whole-name validation.
    pub const fn iter(self) -> BorrowedFileNameIter<'a> {
        BorrowedFileNameIter {
            source: self.source,
            remaining: self.count,
        }
    }
}
impl PartialEq for BorrowedFileName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedFileName<'_> {}
/// Exact-size, fused FileName component traversal.
#[derive(Clone)]
pub struct BorrowedFileNameIter<'a> {
    source: NameSource<'a>,
    remaining: usize,
}

impl core::fmt::Debug for BorrowedFileNameIter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedFileNameIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedFileNameIter<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            NameSource::Component(value) => value,
            NameSource::Slice(values) => {
                let (value, rest) = values.split_first()?;
                self.source = NameSource::Slice(rest);
                *value
            }
            NameSource::Wire(bytes) => {
                let (value, rest) = decode_tlv(bytes).expect("validated FileName");
                self.source = NameSource::Wire(rest);
                value.value
            }
        };
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedFileNameIter<'_> {}
impl FusedIterator for BorrowedFileNameIter<'_> {}
fn decode_name(bytes: &[u8], limits: FileLimits) -> Result<BorrowedFileName<'_>, FileError> {
    let mut rest = bytes;
    let mut count = 0;
    while !rest.is_empty() {
        if count >= limits.max_name_components {
            return Err(FileError::ResourceLimitExceeded {
                resource: "name component count",
                limit: limits.max_name_components,
            });
        }
        let (value, tail) = decode_tlv(rest)?;
        if value.tag != GRAPHIC_STRING {
            return Err(FileError::UnexpectedTag);
        }
        validate_component(value.value, limits)?;
        count += 1;
        rest = tail;
    }
    if count == 0 {
        return Err(FileError::InvalidFileName);
    }
    Ok(BorrowedFileName {
        source: NameSource::Wire(bytes),
        count,
    })
}
fn name_contents(
    name: BorrowedFileName<'_>,
    limits: FileLimits,
    writer: &mut Writer<'_>,
) -> Result<(), FileError> {
    if name.is_empty() || name.len() > limits.max_name_components {
        return Err(FileError::InvalidFileName);
    }
    for value in name.iter() {
        validate_component(value, limits)?;
        writer.header(GRAPHIC_STRING, value.len())?;
        writer.raw(value)?;
    }
    Ok(())
}
fn name_field(
    name: BorrowedFileName<'_>,
    tag: Tag,
    limits: FileLimits,
    writer: &mut Writer<'_>,
) -> Result<(), FileError> {
    writer.header(tag, measured(|writer| name_contents(name, limits, writer))?)?;
    name_contents(name, limits, writer)
}
fn attributes(value: FileAttributes<'_>, writer: &mut Writer<'_>) -> Result<(), FileError> {
    writer.integer(INTEGER_0, i64::from(value.size))?;
    if let Some(time) = value.last_modified {
        writer.header(GENERALIZED_TIME_1, time.len())?;
        writer.raw(time)?;
    }
    Ok(())
}
fn attribute_field(value: FileAttributes<'_>, writer: &mut Writer<'_>) -> Result<(), FileError> {
    writer.header(ATTRIBUTES_1, measured(|writer| attributes(value, writer))?)?;
    attributes(value, writer)
}
/// One immutable directory entry; names and timestamps borrow caller/receive storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedDirectoryEntry<'a> {
    /// Entry name, without interpreting it as a local filesystem path.
    pub name: BorrowedFileName<'a>,
    /// File attributes.
    pub attributes: FileAttributes<'a>,
}
#[derive(Clone, Copy, Debug)]
enum EntrySource<'a> {
    Slice(&'a [BorrowedDirectoryEntry<'a>]),
    Wire(&'a [u8], FileLimits),
    #[cfg(feature = "alloc")]
    Owned(&'a [super::DirectoryEntry<'a>]),
}
/// Complete validated directory-entry page, with no allocated containers.
#[derive(Clone, Copy)]
pub struct BorrowedDirectoryEntries<'a> {
    source: EntrySource<'a>,
    count: usize,
}

impl core::fmt::Debug for BorrowedDirectoryEntries<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedDirectoryEntries")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedDirectoryEntries<'a> {
    /// Reference application entries; encoding validates the whole page.
    pub const fn from_slice(entries: &'a [BorrowedDirectoryEntry<'a>]) -> Self {
        Self {
            source: EntrySource::Slice(entries),
            count: entries.len(),
        }
    }
    #[cfg(feature = "alloc")]
    /// Borrow an existing owned page or a prefix without copying its entries.
    pub const fn from_owned(entries: &'a [super::DirectoryEntry<'a>]) -> Self {
        Self {
            source: EntrySource::Owned(entries),
            count: entries.len(),
        }
    }
    /// Immediate directory-entry count.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether this page has no entries.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Exact-size, fused traversal; incoming entries have passed complete validation.
    pub const fn iter(self) -> BorrowedDirectoryEntryIter<'a> {
        BorrowedDirectoryEntryIter {
            source: self.source,
            remaining: self.count,
        }
    }
}
impl PartialEq for BorrowedDirectoryEntries<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedDirectoryEntries<'_> {}
/// Exact-size, fused directory entry iterator.
#[derive(Clone)]
pub struct BorrowedDirectoryEntryIter<'a> {
    source: EntrySource<'a>,
    remaining: usize,
}

impl core::fmt::Debug for BorrowedDirectoryEntryIter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedDirectoryEntryIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedDirectoryEntryIter<'a> {
    type Item = BorrowedDirectoryEntry<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            EntrySource::Slice(values) => {
                let (value, rest) = values.split_first()?;
                self.source = EntrySource::Slice(rest);
                *value
            }
            EntrySource::Wire(bytes, limits) => {
                let (value, rest) = decode_entry(bytes, limits).expect("validated directory entry");
                self.source = EntrySource::Wire(rest, limits);
                value
            }
            #[cfg(feature = "alloc")]
            EntrySource::Owned(values) => {
                let (value, rest) = values.split_first()?;
                self.source = EntrySource::Owned(rest);
                BorrowedDirectoryEntry {
                    name: BorrowedFileName::from_slice(&value.name.components),
                    attributes: value.attributes,
                }
            }
        };
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedDirectoryEntryIter<'_> {}
impl FusedIterator for BorrowedDirectoryEntryIter<'_> {}
fn decode_entry(
    input: &[u8],
    limits: FileLimits,
) -> Result<(BorrowedDirectoryEntry<'_>, &[u8]), FileError> {
    let (entry, rest) = decode_tlv(input)?;
    if entry.tag != SEQUENCE {
        return Err(FileError::UnexpectedTag);
    }
    let (name, fields) = decode_tlv(entry.value)?;
    let (attributes, fields) = decode_tlv(fields)?;
    if name.tag != FILE_NAME_0 || attributes.tag != ATTRIBUTES_1 || !fields.is_empty() {
        return Err(FileError::UnexpectedTag);
    }
    Ok((
        BorrowedDirectoryEntry {
            name: decode_name(name.value, limits)?,
            attributes: decode_attributes(attributes.value)?,
        },
        rest,
    ))
}
/// Complete directory page; continuation policy remains with the application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedFileDirectoryResponse<'a> {
    /// Entries in server order.
    pub entries: BorrowedDirectoryEntries<'a>,
    /// Whether another page follows; default false.
    pub more_follows: bool,
}
/// File service whose response is expected for an original request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileOperation {
    /// ObtainFile transfer request.
    Obtain,
    /// FileOpen.
    Open,
    /// FileRead.
    Read,
    /// FileClose.
    Close,
    /// FileRename.
    Rename,
    /// FileDelete.
    Delete,
    /// FileDirectory page.
    Directory,
}
impl FileOperation {
    pub(crate) const fn number(self) -> u32 {
        match self {
            Self::Obtain => OBTAIN_FILE,
            Self::Open => FILE_OPEN,
            Self::Read => FILE_READ,
            Self::Close => FILE_CLOSE,
            Self::Rename => FILE_RENAME,
            Self::Delete => FILE_DELETE,
            Self::Directory => FILE_DIRECTORY,
        }
    }
    pub(crate) const fn response_constructed(self) -> bool {
        matches!(self, Self::Open | Self::Read | Self::Directory)
    }
}
/// Supported file request with ephemeral borrowed names and no filesystem ownership.
/// ```
/// use openiec61850_mms::file_service::*;
/// let components = [&b"cfg"[..], &b"x.cid"[..]];
/// let request = BorrowedFileRequest::Open {
///     name: BorrowedFileName::from_slice(&components), position: 0,
/// };
/// let mut output = [0; 128];
/// let limits = FileLimits::default();
/// let length = encode_file_request_into(1, request, limits, &mut output)?;
/// assert_eq!(decode_file_request_borrowed(&output[..length], limits)?, (1, request));
/// # Ok::<(), FileError>(())
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedFileRequest<'a> {
    /// Open a file at the supplied initial position.
    Open {
        /// Exact wire filename.
        name: BorrowedFileName<'a>,
        /// Initial octet offset.
        position: u32,
    },
    /// Read the next chunk from a state-machine handle.
    Read(i32),
    /// Close a handle.
    Close(i32),
    /// ObtainFile without optional third-party source server.
    Obtain {
        /// Source filename.
        source: BorrowedFileName<'a>,
        /// Destination filename.
        destination: BorrowedFileName<'a>,
    },
    /// Rename.
    Rename {
        /// Existing filename.
        current: BorrowedFileName<'a>,
        /// Requested filename.
        new: BorrowedFileName<'a>,
    },
    /// Delete.
    Delete(BorrowedFileName<'a>),
    /// One directory page.
    Directory {
        /// Optional specification.
        specification: Option<BorrowedFileName<'a>>,
        /// Exclusive continuation filename.
        after: Option<BorrowedFileName<'a>>,
    },
}
impl BorrowedFileRequest<'_> {
    /// Response contract derived from the actual request.
    pub const fn operation(self) -> FileOperation {
        match self {
            Self::Open { .. } => FileOperation::Open,
            Self::Read(_) => FileOperation::Read,
            Self::Close(_) => FileOperation::Close,
            Self::Obtain { .. } => FileOperation::Obtain,
            Self::Rename { .. } => FileOperation::Rename,
            Self::Delete(_) => FileOperation::Delete,
            Self::Directory { .. } => FileOperation::Directory,
        }
    }
}
/// Complete validated file response; receive fields borrow immutable caller storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedFileResponse<'a> {
    /// Open response.
    Open(FileOpenResponse<'a>),
    /// Read chunk.
    Read(FileReadResponse<'a>),
    /// Closed successfully.
    Closed,
    /// ObtainFile completed.
    Obtained,
    /// Renamed successfully.
    Renamed,
    /// Deleted successfully.
    Deleted,
    /// Directory page.
    Directory(BorrowedFileDirectoryResponse<'a>),
}
impl BorrowedFileResponse<'_> {
    /// Service represented by this response.
    pub const fn operation(self) -> FileOperation {
        match self {
            Self::Open(_) => FileOperation::Open,
            Self::Read(_) => FileOperation::Read,
            Self::Closed => FileOperation::Close,
            Self::Obtained => FileOperation::Obtain,
            Self::Renamed => FileOperation::Rename,
            Self::Deleted => FileOperation::Delete,
            Self::Directory(_) => FileOperation::Directory,
        }
    }
}
pub(super) fn encode_request(
    id: u32,
    value: BorrowedFileRequest<'_>,
    limits: FileLimits,
    writer: &mut Writer<'_>,
) -> Result<(), FileError> {
    let operation = value.operation();
    let constructed = !matches!(
        value,
        BorrowedFileRequest::Read(_) | BorrowedFileRequest::Close(_)
    );
    crate::confirmed::encode_confirmed_with(
        Tag::new(Class::ContextSpecific, true, 0),
        id,
        Tag::new(Class::ContextSpecific, constructed, operation.number()),
        |writer| {
            match value {
                BorrowedFileRequest::Open { name, position } => {
                    name_field(name, FILE_NAME_0, limits, writer)?;
                    writer.integer(INTEGER_1, i64::from(position))?;
                }
                BorrowedFileRequest::Read(handle) | BorrowedFileRequest::Close(handle) => {
                    let mut bytes = [0; 8];
                    let length = openiec61850_ber::encode_i64_into(i64::from(handle), &mut bytes)?;
                    writer.raw(&bytes[..length])?;
                }
                BorrowedFileRequest::Obtain {
                    source,
                    destination,
                } => {
                    name_field(source, FILE_NAME_1, limits, writer)?;
                    name_field(destination, FILE_NAME_2, limits, writer)?;
                }
                BorrowedFileRequest::Rename { current, new } => {
                    name_field(current, FILE_NAME_0, limits, writer)?;
                    name_field(new, FILE_NAME_1, limits, writer)?;
                }
                BorrowedFileRequest::Delete(name) => name_contents(name, limits, writer)?,
                BorrowedFileRequest::Directory {
                    specification,
                    after,
                } => {
                    if let Some(name) = specification {
                        name_field(name, FILE_NAME_0, limits, writer)?;
                    }
                    if let Some(name) = after {
                        name_field(name, FILE_NAME_1, limits, writer)?;
                    }
                }
            }
            Ok(())
        },
        writer,
    )
}
/// Encode a supported file request atomically into caller output.
/// # Errors
/// Invalid names/quotas, size overflow or output capacity; failures preserve all output bytes.
pub fn encode_file_request_into(
    id: u32,
    value: BorrowedFileRequest<'_>,
    limits: FileLimits,
    output: &mut [u8],
) -> Result<usize, FileError> {
    encode_into(output, |writer| encode_request(id, value, limits, writer))
}
/// Decode the complete supported file request before exposing borrowed names.
/// Third-party ObtainFile sources remain unsupported; no local filesystem path is derived.
/// # Errors
/// Wrong service/tags, malformed fields/integers, invalid names or exceeded quotas.
pub fn decode_file_request_borrowed(
    input: &[u8],
    limits: FileLimits,
) -> Result<(u32, BorrowedFileRequest<'_>), FileError> {
    let pdu = crate::confirmed::decode_confirmed_request(input)?;
    let mut rest = pdu.service.contents;
    let value = match (pdu.service.tag_number, pdu.service.constructed) {
        (FILE_READ, false) => BorrowedFileRequest::Read(decode_i32(rest)?),
        (FILE_CLOSE, false) => BorrowedFileRequest::Close(decode_i32(rest)?),
        (FILE_OPEN, true) => {
            let (name, tail) = decode_tlv(rest)?;
            let (position, tail) = decode_tlv(tail)?;
            if name.tag != FILE_NAME_0 || position.tag != INTEGER_1 || !tail.is_empty() {
                return Err(FileError::UnexpectedTag);
            }
            BorrowedFileRequest::Open {
                name: decode_name(name.value, limits)?,
                position: decode_u32(position.value)?,
            }
        }
        (OBTAIN_FILE | FILE_RENAME, true) => {
            let (first, tail) = decode_tlv(rest)?;
            let (second, tail) = decode_tlv(tail)?;
            let tags = if pdu.service.tag_number == OBTAIN_FILE {
                (FILE_NAME_1, FILE_NAME_2)
            } else {
                (FILE_NAME_0, FILE_NAME_1)
            };
            if first.tag != tags.0 || second.tag != tags.1 || !tail.is_empty() {
                return Err(FileError::UnexpectedTag);
            }
            let a = decode_name(first.value, limits)?;
            let b = decode_name(second.value, limits)?;
            if pdu.service.tag_number == OBTAIN_FILE {
                BorrowedFileRequest::Obtain {
                    source: a,
                    destination: b,
                }
            } else {
                BorrowedFileRequest::Rename { current: a, new: b }
            }
        }
        (FILE_DELETE, true) => BorrowedFileRequest::Delete(decode_name(rest, limits)?),
        (FILE_DIRECTORY, true) => {
            let mut specification = None;
            let mut after = None;
            if !rest.is_empty() {
                let (field, tail) = decode_tlv(rest)?;
                if field.tag == FILE_NAME_0 {
                    specification = Some(decode_name(field.value, limits)?);
                    rest = tail;
                }
            }
            if !rest.is_empty() {
                let (field, tail) = decode_tlv(rest)?;
                if field.tag != FILE_NAME_1 {
                    return Err(FileError::UnexpectedTag);
                }
                after = Some(decode_name(field.value, limits)?);
                rest = tail;
            }
            if !rest.is_empty() {
                return Err(FileError::UnexpectedTag);
            }
            BorrowedFileRequest::Directory {
                specification,
                after,
            }
        }
        _ => return Err(FileError::UnexpectedTag),
    };
    Ok((pdu.invoke_id, value))
}
fn encode_directory_entry(
    entry: BorrowedDirectoryEntry<'_>,
    limits: FileLimits,
    writer: &mut Writer<'_>,
) -> Result<(), FileError> {
    writer.tlv_with(SEQUENCE, |writer| {
        name_field(entry.name, FILE_NAME_0, limits, writer)?;
        attribute_field(entry.attributes, writer)
    })
}

/// Measure one encoded FileDirectory entry, including its SEQUENCE header.
/// # Errors
/// Invalid entry fields, name quotas or encoded size overflow.
pub fn measure_file_directory_entry(
    entry: BorrowedDirectoryEntry<'_>,
    limits: FileLimits,
) -> Result<usize, FileError> {
    measured(|writer| encode_directory_entry(entry, limits, writer))
}

/// Measure the complete FileDirectory response from the sum of its measured entry sizes.
/// The caller applies the entry count limit when accumulating entries.
/// # Errors
/// The encoded length exceeds the addressable size.
pub fn measure_file_directory_pdu(
    id: u32,
    entries_bytes: usize,
    more_follows: bool,
) -> Result<usize, FileError> {
    use openiec61850_ber::encoded_tlv_len;
    let sequence = encoded_tlv_len(SEQUENCE, entries_bytes)?;
    let list = encoded_tlv_len(DIRECTORY_LIST, sequence)?;
    let more = if more_follows {
        encoded_tlv_len(BOOLEAN_1, 1)?
    } else {
        0
    };
    let contents = list
        .checked_add(more)
        .ok_or(SliceEncodeError::SizeOverflow)?;
    let service = encoded_tlv_len(
        Tag::new(Class::ContextSpecific, true, FILE_DIRECTORY),
        contents,
    )?;
    let invoke =
        measured(|writer| writer.integer(Tag::new(Class::Universal, false, 2), i64::from(id)))?;
    let body = invoke
        .checked_add(service)
        .ok_or(SliceEncodeError::SizeOverflow)?;
    Ok(encoded_tlv_len(
        Tag::new(Class::ContextSpecific, true, 1),
        body,
    )?)
}

pub(super) fn encode_response(
    id: u32,
    value: BorrowedFileResponse<'_>,
    limits: FileLimits,
    writer: &mut Writer<'_>,
) -> Result<(), FileError> {
    let operation = value.operation();
    crate::confirmed::encode_confirmed_with(
        Tag::new(Class::ContextSpecific, true, 1),
        id,
        Tag::new(
            Class::ContextSpecific,
            operation.response_constructed(),
            operation.number(),
        ),
        |writer| {
            match value {
                BorrowedFileResponse::Open(value) => {
                    writer.integer(INTEGER_0, i64::from(value.frsm_id))?;
                    attribute_field(value.attributes, writer)?;
                }
                BorrowedFileResponse::Read(value) => {
                    if value.data.len() > limits.max_read_size {
                        return Err(FileError::ResourceLimitExceeded {
                            resource: "read chunk",
                            limit: limits.max_read_size,
                        });
                    }
                    writer.header(OCTETS_0, value.data.len())?;
                    writer.raw(value.data)?;
                    if !value.more_follows {
                        writer.header(BOOLEAN_1, 1)?;
                        writer.raw(&[0])?;
                    }
                }
                BorrowedFileResponse::Directory(value) => {
                    if value.entries.len() > limits.max_directory_entries {
                        return Err(FileError::ResourceLimitExceeded {
                            resource: "directory entry count",
                            limit: limits.max_directory_entries,
                        });
                    }
                    let entries = |writer: &mut Writer<'_>| -> Result<(), FileError> {
                        for entry in value.entries.iter() {
                            encode_directory_entry(entry, limits, writer)?;
                        }
                        Ok(())
                    };
                    let sequence = |writer: &mut Writer<'_>| -> Result<(), FileError> {
                        writer.tlv_with(SEQUENCE, entries)
                    };
                    writer.tlv_with(DIRECTORY_LIST, sequence)?;
                    if value.more_follows {
                        writer.header(BOOLEAN_1, 1)?;
                        writer.raw(&[0xff])?;
                    }
                }
                _ => {}
            }
            Ok(())
        },
        writer,
    )
}
/// Encode a complete file response atomically into caller output with explicit quotas.
/// # Errors
/// Invalid directory names/quotas, oversized read chunk, size overflow or output capacity.
pub fn encode_file_response_into(
    id: u32,
    value: BorrowedFileResponse<'_>,
    limits: FileLimits,
    output: &mut [u8],
) -> Result<usize, FileError> {
    encode_into(output, |writer| encode_response(id, value, limits, writer))
}
/// Decode and validate every directory entry before exposing an immutable page.
/// # Errors
/// Malformed service/list/name/attributes/BOOLEAN or exceeded page/name quotas.
pub fn decode_file_directory_response_borrowed(
    input: &[u8],
    limits: FileLimits,
) -> Result<(u32, BorrowedFileDirectoryResponse<'_>), FileError> {
    let (id, contents) = super::response(input, FILE_DIRECTORY, true)?;
    let (list, rest) = decode_tlv(contents)?;
    if list.tag != DIRECTORY_LIST {
        return Err(FileError::UnexpectedTag);
    }
    let (sequence, trailing) = decode_tlv(list.value)?;
    if sequence.tag != SEQUENCE || !trailing.is_empty() {
        return Err(FileError::UnexpectedTag);
    }
    let mut remaining = sequence.value;
    let mut count = 0;
    while !remaining.is_empty() {
        if count >= limits.max_directory_entries {
            return Err(FileError::ResourceLimitExceeded {
                resource: "directory entry count",
                limit: limits.max_directory_entries,
            });
        }
        remaining = decode_entry(remaining, limits)?.1;
        count += 1;
    }
    let more_follows = if rest.is_empty() {
        false
    } else {
        let (more, trailing) = decode_tlv(rest)?;
        if more.tag != BOOLEAN_1 || !trailing.is_empty() {
            return Err(FileError::UnexpectedTag);
        }
        openiec61850_ber::decode_bool(more.value).map_err(|_| FileError::InvalidBoolean)?
    };
    Ok((
        id,
        BorrowedFileDirectoryResponse {
            entries: BorrowedDirectoryEntries {
                source: EntrySource::Wire(sequence.value, limits),
                count,
            },
            more_follows,
        },
    ))
}
/// Decode a supported file response with complete validation and no allocated containers.
/// # Errors
/// Unsupported/malformed service, invalid integers/BOOLEAN/names or exceeded quotas.
pub fn decode_file_response_borrowed(
    input: &[u8],
    limits: FileLimits,
) -> Result<(u32, BorrowedFileResponse<'_>), FileError> {
    let pdu = crate::confirmed::decode_confirmed_response(input)?;
    let value = match pdu.service.tag_number {
        FILE_OPEN => BorrowedFileResponse::Open(super::decode_file_open_response(input)?.1),
        FILE_READ => BorrowedFileResponse::Read(super::decode_file_read_response(input, limits)?.1),
        FILE_DIRECTORY => BorrowedFileResponse::Directory(
            decode_file_directory_response_borrowed(input, limits)?.1,
        ),
        FILE_CLOSE | OBTAIN_FILE | FILE_RENAME | FILE_DELETE => {
            super::decode_null_response(input, pdu.service.tag_number)?;
            match pdu.service.tag_number {
                FILE_CLOSE => BorrowedFileResponse::Closed,
                OBTAIN_FILE => BorrowedFileResponse::Obtained,
                FILE_RENAME => BorrowedFileResponse::Renamed,
                _ => BorrowedFileResponse::Deleted,
            }
        }
        _ => return Err(FileError::UnexpectedTag),
    };
    Ok((pdu.invoke_id, value))
}
