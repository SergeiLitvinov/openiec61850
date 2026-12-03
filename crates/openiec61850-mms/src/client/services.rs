//! Sequential discovery, data-set and file operations with owned results.
//! ISO 9506-2:2003 Ed.2; IEC 61850-8-1 Ed.2.1; PROVISIONAL.
use super::{MmsClient, MmsClientError, MmsClientEvent};
use crate::connection::MmsConnection;
use crate::file_service::{FileLimits, FileName};
use crate::runner::{LogicalNodePage, NameListPage, try_copy_octets};
use crate::services::{NameListLimits, ObjectScope};
use crate::variable_access::type_description::{TypeLimits, VariableAttributes};
use crate::variable_access::{
    DeleteNamedVariableListRequest, DeleteNamedVariableListResponse,
    NamedVariableListAttributesWithAccess, NamedVariableListWithAccess, ObjectName,
};
use alloc::vec::Vec;
use core::fmt;
use openiec61850_platform::ByteStream;

/// Owned data-set attributes retaining every AlternateAccess branch.
#[derive(Clone, Eq, PartialEq)]
pub struct DataSetAttributes {
    encoded: Vec<u8>,
}

impl fmt::Debug for DataSetAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataSetAttributes")
            .field("encoded_len", &self.encoded_len())
            .finish_non_exhaustive()
    }
}
impl DataSetAttributes {
    /// Retained encoded response size, including its original invoke ID.
    /// Use logical borrowed attributes when comparing responses to different requests.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.encoded.len()
    }
    /// Borrow validated ordered attributes from this immutable owned result.
    ///
    /// # Panics
    /// Only if an internal codec invariant is violated; public APIs cannot mutate these bytes.
    #[must_use]
    pub fn as_borrowed(&self) -> NamedVariableListAttributesWithAccess<'_> {
        crate::variable_access::decode_get_named_variable_list_attributes_response_with_access(
            &self.encoded,
        )
        .expect("validated immutable attributes")
        .1
    }
}
/// Owned metadata for an open peer file. The application must close the handle.
#[derive(Clone, Eq, PartialEq)]
pub struct OpenFile {
    /// Peer's file-read state-machine identifier.
    pub frsm_id: i32,
    /// Advertised size in bytes.
    pub size: u32,
    /// Optional GeneralizedTime wire contents.
    pub last_modified: Option<Vec<u8>>,
}

impl core::fmt::Debug for OpenFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenFile")
            .field("frsm_id", &self.frsm_id)
            .field("size", &self.size)
            .field("has_last_modified", &self.last_modified.is_some())
            .finish_non_exhaustive()
    }
}
/// Owned remote directory entry; name components remain opaque wire identifiers.
#[derive(Clone, Eq, PartialEq)]
pub struct FileEntry {
    /// Ordered file-name components, detached from the response buffer.
    pub components: Vec<Vec<u8>>,
    /// Advertised file size.
    pub size: u32,
    /// Optional wire GeneralizedTime.
    pub last_modified: Option<Vec<u8>>,
}

impl core::fmt::Debug for FileEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FileEntry")
            .field("component_count", &self.components.len())
            .field("size", &self.size)
            .field("has_last_modified", &self.last_modified.is_some())
            .finish_non_exhaustive()
    }
}

fn copy_directory_entries(
    page: crate::file_service::BorrowedFileDirectoryResponse<'_>,
) -> Result<(Vec<FileEntry>, bool), crate::file_service::FileError> {
    let mut entries = Vec::new();
    entries.try_reserve_exact(page.entries.len())?;
    for entry in page.entries.iter() {
        entries.push(FileEntry {
            components: crate::file_service::owned_name(entry.name)?,
            size: entry.attributes.size,
            last_modified: entry
                .attributes
                .last_modified
                .map(try_copy_octets)
                .transpose()?,
        });
    }
    Ok((entries, page.more_follows))
}

#[cfg(all(test, feature = "std"))]
#[test]
fn directory_allocation_refusal_never_returns_a_partial_page() {
    use crate::file_service::{
        DirectoryEntry, FileAttributes, FileDirectoryResponse, FileError,
        decode_file_directory_response, decode_file_directory_response_borrowed,
        encode_file_directory_response,
    };
    use openiec61850_alloc_profile::fail_after;

    let page = FileDirectoryResponse {
        entries: vec![DirectoryEntry {
            name: FileName {
                components: vec![b"sub/", b"data"],
            },
            attributes: FileAttributes {
                size: 17,
                last_modified: Some(b"20261003000000Z"),
            },
        }],
        more_follows: false,
    };
    let limits = FileLimits::default();
    let mut wire = vec![0xaa];
    assert_eq!(
        fail_after(0, || encode_file_directory_response(
            1, &page, limits, &mut wire
        )),
        Err(FileError::AllocationFailed),
    );
    assert_eq!(wire, [0xaa]);
    wire.clear();
    encode_file_directory_response(1, &page, limits, &mut wire).unwrap();
    let detach = || {
        let (id, page) = decode_file_directory_response_borrowed(&wire, limits)?;
        Ok((id, copy_directory_entries(page)?))
    };
    for allowed in 0..2 {
        assert_eq!(
            fail_after(allowed, || decode_file_directory_response(&wire, limits)),
            Err(FileError::AllocationFailed)
        );
    }
    for allowed in 0..5 {
        assert_eq!(
            fail_after(allowed, detach),
            Err(FileError::AllocationFailed)
        );
    }
    let (id, (entries, more_follows)) = detach().unwrap();
    assert!(!more_follows);
    assert_eq!(id, 1);
    assert_eq!(entries[0].components, [b"sub/".to_vec(), b"data".to_vec()]);
    assert_eq!(
        entries[0].last_modified.as_deref(),
        Some(b"20261003000000Z".as_slice())
    );
}
/// Owned discovery and service outcomes.
#[derive(Clone, Eq, PartialEq)]
pub enum ServiceResult {
    /// One logical-device directory page.
    LogicalDevices(NameListPage),
    /// One logical-node page, with an opaque wire continuation marker.
    LogicalNodes(LogicalNodePage),
    /// Full named-variable identifiers, including functional constraints.
    VariableNames(NameListPage),
    /// Resolved online type metadata detached from the receive buffer.
    VariableAttributes(VariableAttributes),
    /// One named-variable-list directory page.
    DataSetNames(NameListPage),
    /// A named data set was defined.
    DataSetDefined,
    /// Ordered data-set members and deletion permission.
    DataSetAttributes(DataSetAttributes),
    /// Matched/deleted counters, including partial deletion.
    DataSetsDeleted(DeleteNamedVariableListResponse),
    /// An opened file's peer handle and attributes.
    FileOpened(OpenFile),
    /// ObtainFile completed at the receiving peer.
    FileObtained,
    /// One owned chunk. The application must bound total transfer size and progress.
    FileRead {
        /// File bytes detached from the receive buffer.
        data: Vec<u8>,
        /// Whether another serialized FileRead is necessary.
        more_follows: bool,
    },
    /// FileClose was acknowledged.
    FileClosed,
    /// One owned directory page.
    FileDirectory {
        /// Ordered entries with bounded names and metadata.
        entries: Vec<FileEntry>,
        /// Whether the last name must be used as the next continuation marker.
        more_follows: bool,
    },
    /// FileRename acknowledged.
    FileRenamed,
    /// FileDelete acknowledged.
    FileDeleted,
    /// Owned journal query page with continuation metadata.
    Journal(crate::journal::JournalPage),
}

impl fmt::Debug for ServiceResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LogicalDevices(page) => f.debug_tuple("LogicalDevices").field(page).finish(),
            Self::LogicalNodes(page) => f.debug_tuple("LogicalNodes").field(page).finish(),
            Self::VariableNames(page) => f.debug_tuple("VariableNames").field(page).finish(),
            Self::VariableAttributes(attributes) => f
                .debug_tuple("VariableAttributes")
                .field(attributes)
                .finish(),
            Self::DataSetNames(page) => f.debug_tuple("DataSetNames").field(page).finish(),
            Self::DataSetDefined => f.write_str("DataSetDefined"),
            Self::DataSetAttributes(attributes) => f
                .debug_tuple("DataSetAttributes")
                .field(attributes)
                .finish(),
            Self::DataSetsDeleted(counts) => {
                f.debug_tuple("DataSetsDeleted").field(counts).finish()
            }
            Self::FileOpened(file) => f.debug_tuple("FileOpened").field(file).finish(),
            Self::FileObtained => f.write_str("FileObtained"),
            Self::FileRead { data, more_follows } => f
                .debug_struct("FileRead")
                .field("data_len", &data.len())
                .field("more_follows", more_follows)
                .finish_non_exhaustive(),
            Self::FileClosed => f.write_str("FileClosed"),
            Self::FileDirectory {
                entries,
                more_follows,
            } => f
                .debug_struct("FileDirectory")
                .field("entry_count", &entries.len())
                .field("more_follows", more_follows)
                .finish_non_exhaustive(),
            Self::FileRenamed => f.write_str("FileRenamed"),
            Self::FileDeleted => f.write_str("FileDeleted"),
            Self::Journal(page) => f.debug_tuple("Journal").field(page).finish(),
        }
    }
}
#[derive(Clone, Copy)]
pub(super) enum ServiceOperation {
    LogicalDevices(NameListLimits),
    LogicalNodes(NameListLimits),
    VariableNames(NameListLimits),
    VariableAttributes(TypeLimits),
    DataSetNames(NameListLimits),
    DefineDataSet,
    DataSetAttributes,
    DeleteDataSets,
    ObtainFile(FileLimits),
    FileOpen,
    FileRead(FileLimits),
    FileClose,
    FileDirectory(FileLimits),
    FileRename,
    FileDelete,
    ReadJournal(crate::journal::JournalLimits),
}
impl<S: ByteStream> MmsClient<S> {
    /// Query a named variable's resolved type with fixed limits and deadline.
    ///
    /// # Errors
    /// State, Busy, codec or queue failures preserve ownership and the next ID.
    pub fn variable_attributes(
        &mut self,
        name: ObjectName<'_>,
        limits: TypeLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_variable_attributes(id, deadline, name, limits)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::VariableAttributes(limits)),
        ))
    }
    /// Queue logical devices with a fixed deadline.
    ///
    /// Names and selections are encoded immediately. Pages use opaque continuation markers;
    /// callers must bound whole scans. File handles and whole transfers remain caller-owned.
    /// State-changing requests are never automatically replayed.
    ///
    /// # Errors
    /// State, Busy, identifier, codec or queue failures preserve the connection and next ID.
    pub fn logical_devices(
        &mut self,
        continue_after: Option<&[u8]>,
        limits: NameListLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_logical_devices(id, deadline, continue_after)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::LogicalDevices(limits)),
        ))
    }
    /// Queue logical nodes with a fixed deadline.
    ///
    /// Names and selections are encoded immediately. Pages use opaque continuation markers;
    /// callers must bound whole scans. File handles and whole transfers remain caller-owned.
    /// State-changing requests are never automatically replayed.
    ///
    /// # Errors
    /// State, Busy, identifier, codec or queue failures preserve the connection and next ID.
    pub fn logical_nodes(
        &mut self,
        domain: &[u8],
        continue_after: Option<&[u8]>,
        limits: NameListLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_logical_nodes(id, deadline, domain, continue_after)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::LogicalNodes(limits)),
        ))
    }
    /// Queue variable names with a fixed deadline.
    ///
    /// Names and selections are encoded immediately. Pages use opaque continuation markers;
    /// callers must bound whole scans. File handles and whole transfers remain caller-owned.
    /// State-changing requests are never automatically replayed.
    ///
    /// # Errors
    /// State, Busy, identifier, codec or queue failures preserve the connection and next ID.
    pub fn variable_names(
        &mut self,
        domain: &[u8],
        continue_after: Option<&[u8]>,
        limits: NameListLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_variable_names(id, deadline, domain, continue_after)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::VariableNames(limits)),
        ))
    }
    /// Queue data set names with a fixed deadline.
    ///
    /// Names and selections are encoded immediately. Pages use opaque continuation markers;
    /// callers must bound whole scans. File handles and whole transfers remain caller-owned.
    /// State-changing requests are never automatically replayed.
    ///
    /// # Errors
    /// State, Busy, identifier, codec or queue failures preserve the connection and next ID.
    pub fn data_set_names(
        &mut self,
        scope: ObjectScope<'_>,
        continue_after: Option<&[u8]>,
        limits: NameListLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_data_set_names(id, deadline, scope, continue_after)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::DataSetNames(limits)),
        ))
    }
    /// Queue define data set with a fixed deadline.
    ///
    /// Names and selections are encoded immediately. Pages use opaque continuation markers;
    /// callers must bound whole scans. File handles and whole transfers remain caller-owned.
    /// State-changing requests are never automatically replayed.
    ///
    /// # Errors
    /// State, Busy, identifier, codec or queue failures preserve the connection and next ID.
    pub fn define_data_set(
        &mut self,
        definition: &NamedVariableListWithAccess<'_>,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_define_data_set(id, deadline, definition)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::DefineDataSet),
        ))
    }
    /// Queue data set attributes with a fixed deadline.
    ///
    /// Names and selections are encoded immediately. Pages use opaque continuation markers;
    /// callers must bound whole scans. File handles and whole transfers remain caller-owned.
    /// State-changing requests are never automatically replayed.
    ///
    /// # Errors
    /// State, Busy, identifier, codec or queue failures preserve the connection and next ID.
    pub fn data_set_attributes(
        &mut self,
        name: ObjectName<'_>,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_data_set_attributes(id, deadline, name)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::DataSetAttributes),
        ))
    }
    /// Queue delete data sets with a fixed deadline.
    ///
    /// Names and selections are encoded immediately. Pages use opaque continuation markers;
    /// callers must bound whole scans. File handles and whole transfers remain caller-owned.
    /// State-changing requests are never automatically replayed.
    ///
    /// # Errors
    /// State, Busy, identifier, codec or queue failures preserve the connection and next ID.
    pub fn delete_data_sets(
        &mut self,
        request: &DeleteNamedVariableListRequest<'_>,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_delete_data_sets(id, deadline, request)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::DeleteDataSets),
        ))
    }
    /// Queue file open with a fixed deadline.
    ///
    /// Names and selections are encoded immediately. Pages use opaque continuation markers;
    /// callers must bound whole scans. File handles and whole transfers remain caller-owned.
    /// State-changing requests are never automatically replayed.
    ///
    /// # Errors
    /// State, Busy, identifier, codec or queue failures preserve the connection and next ID.
    pub fn file_open(
        &mut self,
        name: &FileName<'_>,
        initial_position: u32,
        limits: FileLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_file_open(id, deadline, name, initial_position, limits)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::FileOpen),
        ))
    }
    /// Queue file read with a fixed deadline.
    ///
    /// Names and selections are encoded immediately. Pages use opaque continuation markers;
    /// callers must bound whole scans. File handles and whole transfers remain caller-owned.
    /// State-changing requests are never automatically replayed.
    ///
    /// # Errors
    /// State, Busy, identifier, codec or queue failures preserve the connection and next ID.
    pub fn file_read(
        &mut self,
        frsm_id: i32,
        limits: FileLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_file_read(id, deadline, frsm_id)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::FileRead(limits)),
        ))
    }
    /// Queue file close with a fixed deadline.
    ///
    /// Names and selections are encoded immediately. Pages use opaque continuation markers;
    /// callers must bound whole scans. File handles and whole transfers remain caller-owned.
    /// State-changing requests are never automatically replayed.
    ///
    /// # Errors
    /// State, Busy, identifier, codec or queue failures preserve the connection and next ID.
    pub fn file_close(
        &mut self,
        frsm_id: i32,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_file_close(id, deadline, frsm_id)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::FileClose),
        ))
    }
}
pub(super) fn accept<S: ByteStream>(
    connection: &mut MmsConnection<S>,
    invoke_id: u32,
    operation: ServiceOperation,
    data: &[u8],
    now: u64,
) -> Result<MmsClientEvent, MmsClientError<S::Error>> {
    let runner = connection.runner_mut();
    let result = (|| {
        Ok(match operation {
            ServiceOperation::VariableAttributes(limits) => ServiceResult::VariableAttributes(
                runner.accept_variable_attributes(data, now, limits)?,
            ),
            ServiceOperation::LogicalDevices(limits) => {
                ServiceResult::LogicalDevices(runner.accept_logical_devices(data, now, limits)?)
            }
            ServiceOperation::LogicalNodes(limits) => {
                ServiceResult::LogicalNodes(runner.accept_logical_nodes(data, now, limits)?)
            }
            ServiceOperation::VariableNames(limits) => {
                ServiceResult::VariableNames(runner.accept_variable_names(data, now, limits)?)
            }
            ServiceOperation::DataSetNames(limits) => {
                ServiceResult::DataSetNames(runner.accept_data_set_names(data, now, limits)?)
            }
            ServiceOperation::DefineDataSet => {
                runner.accept_define_data_set(data, now)?;
                ServiceResult::DataSetDefined
            }
            ServiceOperation::DataSetAttributes => {
                runner.accept_data_set_attributes(data, now)?;
                ServiceResult::DataSetAttributes(DataSetAttributes {
                    encoded: data.to_vec(),
                })
            }
            ServiceOperation::DeleteDataSets => {
                ServiceResult::DataSetsDeleted(runner.accept_delete_data_sets(data, now)?)
            }
            ServiceOperation::ObtainFile(_) => {
                runner.accept_obtain_file(data, now)?;
                ServiceResult::FileObtained
            }
            ServiceOperation::FileOpen => runner.accept_file_open_with(data, now, |file| {
                Ok(ServiceResult::FileOpened(OpenFile {
                    frsm_id: file.frsm_id,
                    size: file.attributes.size,
                    last_modified: file
                        .attributes
                        .last_modified
                        .map(try_copy_octets)
                        .transpose()?,
                }))
            })?,
            ServiceOperation::FileRead(limits) => {
                runner.accept_file_read_with(data, now, limits, |chunk| {
                    Ok(ServiceResult::FileRead {
                        data: try_copy_octets(chunk.data)?,
                        more_follows: chunk.more_follows,
                    })
                })?
            }
            ServiceOperation::FileDirectory(limits) => {
                let (entries, more_follows) =
                    runner.accept_file_directory_with(data, now, limits, copy_directory_entries)?;
                ServiceResult::FileDirectory {
                    entries,
                    more_follows,
                }
            }
            ServiceOperation::FileRename => {
                runner.accept_file_rename(data, now)?;
                ServiceResult::FileRenamed
            }
            ServiceOperation::FileDelete => {
                runner.accept_file_delete(data, now)?;
                ServiceResult::FileDeleted
            }
            ServiceOperation::ReadJournal(limits) => {
                ServiceResult::Journal(runner.accept_read_journal(data, now, limits)?)
            }
            ServiceOperation::FileClose => {
                runner.accept_file_close(data, now)?;
                ServiceResult::FileClosed
            }
        })
    })()
    .map_err(MmsClientError::Protocol)?;
    Ok(MmsClientEvent::Service { invoke_id, result })
}

impl<S: ByteStream> MmsClient<S> {
    /// Queue FileRename with an owned result and fixed deadline.
    /// # Errors
    /// Busy, lifecycle, validation or queue failure; no automatic replay.
    pub fn file_rename(
        &mut self,
        current: &FileName<'_>,
        new: &FileName<'_>,
        limits: FileLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_file_rename(id, deadline, current, new, limits)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::FileRename),
        ))
    }
    /// Queue FileDelete with an owned result and fixed deadline.
    /// # Errors
    /// Busy, lifecycle, validation or queue failure; no automatic replay.
    pub fn file_delete(
        &mut self,
        name: &FileName<'_>,
        limits: FileLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_file_delete(id, deadline, name, limits)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::FileDelete),
        ))
    }
    /// Queue FileDirectory with an owned result and fixed deadline.
    /// # Errors
    /// Busy, lifecycle, validation or queue failure; no automatic replay.
    pub fn file_directory(
        &mut self,
        specification: Option<&FileName<'_>>,
        continue_after: Option<&FileName<'_>>,
        limits: FileLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_file_directory(id, deadline, specification, continue_after, limits)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::FileDirectory(limits)),
        ))
    }
}

impl<S: ByteStream> MmsClient<S> {
    pub(crate) fn preflight_read_journal(
        &mut self,
        query: crate::journal::JournalQuery<'_>,
        limits: crate::journal::JournalLimits,
    ) -> Result<(), MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .preflight_read_journal(id, query, limits)
            .map_err(MmsClientError::Protocol)
    }

    /// Read a journal page through the owned association.
    /// # Errors
    /// Busy, invalid query, lifecycle or queue failure.
    pub fn read_journal(
        &mut self,
        query: crate::journal::JournalQuery<'_>,
        limits: crate::journal::JournalLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_read_journal(id, deadline, query, limits)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::ReadJournal(limits)),
        ))
    }
}

impl<S: ByteStream> MmsClient<S> {
    /// Start upload. Poll emits FileSourceRequest events until the peer completes ObtainFile.
    /// # Errors
    /// Busy, invalid names or transport lifecycle. This mutation is never replayed.
    pub fn obtain_file(
        &mut self,
        source: &FileName<'_>,
        destination: &FileName<'_>,
        limits: FileLimits,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let id = self.available_id()?;
        if self
            .negotiated
            .as_ref()
            .is_none_or(|parameters| parameters.max_outstanding_called == 0)
        {
            return Err(MmsClientError::Protocol(
                crate::runner::MmsRunnerError::UnexpectedOperation,
            ));
        }
        self.active()?
            .runner_mut()
            .queue_obtain_file(id, deadline, source, destination, limits)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(
            id,
            deadline,
            super::Operation::Service(ServiceOperation::ObtainFile(limits)),
        ))
    }
    /// Answer the single outstanding reverse file request without completing ObtainFile.
    /// Queue failure retains the request for explicit handling. Polling returns Busy
    /// while a reply is pending, unless cancellation or a deadline ends the operation.
    /// The application owns source/handle authorization.
    /// # Errors
    /// Wrong request ID/response kind, no upload, invalid data or queue capacity.
    pub fn respond_file_source(
        &mut self,
        id: u32,
        response: crate::file_service::FileSourceResponse<'_>,
    ) -> Result<(), MmsClientError<S::Error>> {
        use crate::file_service::{self as f, FileSourceResponse as R};
        let Some((expected, kind)) = self.reverse_file else {
            return Err(MmsClientError::Busy);
        };
        if id != expected {
            return Err(MmsClientError::Protocol(
                crate::runner::MmsRunnerError::UnexpectedOperation,
            ));
        }
        let Some(super::Pending {
            operation: super::Operation::Service(ServiceOperation::ObtainFile(limits)),
            ..
        }) = self.pending
        else {
            return Err(MmsClientError::Busy);
        };
        let response = match (kind, response) {
            (72, R::Open(value)) => f::BorrowedFileResponse::Open(value),
            (73, R::Read(value)) => {
                if value.data.len() > limits.max_read_size {
                    return Err(MmsClientError::Protocol(
                        crate::runner::MmsRunnerError::File(f::FileError::ResourceLimitExceeded {
                            resource: "upload chunk",
                            limit: limits.max_read_size,
                        }),
                    ));
                }
                f::BorrowedFileResponse::Read(value)
            }
            (74, R::Close) => f::BorrowedFileResponse::Closed,
            _ => {
                return Err(MmsClientError::Protocol(
                    crate::runner::MmsRunnerError::UnexpectedOperation,
                ));
            }
        };
        let limit = self.file_source_transmit_limit()?;
        let file_error =
            |error| MmsClientError::Protocol(crate::runner::MmsRunnerError::File(error));
        let required = f::measure_file_response(id, response, limits).map_err(file_error)?;
        if required > limit {
            return Err(MmsClientError::Protocol(
                crate::runner::MmsRunnerError::PduLimit(limit),
            ));
        }
        let mut bytes = Vec::new();
        f::append_response(id, response, limits, &mut bytes).map_err(file_error)?;
        self.queue_file_source_reply(&bytes)
    }

    /// Send a confirmed-request Reject for the outstanding reverse file request.
    /// The original ObtainFile remains pending until the peer completes it.
    ///
    /// # Errors
    /// Wrong invocation, no pending source request, invalid reason or queue failure.
    pub fn reject_file_source(
        &mut self,
        id: u32,
        reason: i64,
    ) -> Result<(), MmsClientError<S::Error>> {
        use crate::error_pdu::{RejectPdu, RejectReason, encode_reject_into};

        let Some((expected, _)) = self.reverse_file else {
            return Err(MmsClientError::Busy);
        };
        if id != expected {
            return Err(MmsClientError::Protocol(
                crate::runner::MmsRunnerError::UnexpectedOperation,
            ));
        }
        // Two outer octets, a five-octet unsigned invoke ID and an eight-octet
        // signed reason, with two tag/length octets per field.
        let mut bytes = [0; 19];
        let length = encode_reject_into(
            RejectPdu {
                original_invoke_id: Some(id),
                reason: RejectReason {
                    pdu_type: 1,
                    value: reason,
                },
            },
            &mut bytes,
        )
        .map_err(|error| {
            MmsClientError::Protocol(crate::runner::MmsRunnerError::Negative(error.into()))
        })?;
        let limit = self.file_source_transmit_limit()?;
        if length > limit {
            return Err(MmsClientError::Protocol(
                crate::runner::MmsRunnerError::PduLimit(limit),
            ));
        }
        self.queue_file_source_reply(&bytes[..length])
    }

    fn queue_file_source_reply(&mut self, bytes: &[u8]) -> Result<(), MmsClientError<S::Error>> {
        let super::State::Active(connection) = &mut self.state else {
            return Err(MmsClientError::AlreadyFailed);
        };
        connection
            .runner_mut()
            .queue_data(bytes)
            .map_err(MmsClientError::Protocol)?;
        self.reverse_file = None;
        Ok(())
    }

    pub(crate) fn flush_file_source_transmit(
        &mut self,
        context: openiec61850_platform::OperationContext<'_>,
    ) -> Result<crate::connection::TpktTransmitStatus, MmsClientError<S::Error>> {
        let super::State::Active(connection) = &mut self.state else {
            return Err(MmsClientError::AlreadyFailed);
        };
        connection
            .flush_transmit(context)
            .map_err(MmsClientError::Connection)
    }

    #[cfg(all(test, feature = "std"))]
    pub(crate) fn queue_test_output(&mut self, bytes: &[u8]) {
        let super::State::Active(connection) = &mut self.state else {
            panic!("test requires an active client");
        };
        assert!(
            connection
                .runner_mut()
                .queue_data::<S::Error>(bytes)
                .is_ok()
        );
    }

    #[cfg(all(test, feature = "std"))]
    pub(crate) fn test_reverse_file_pending(&self) -> bool {
        self.reverse_file.is_some()
    }

    pub(crate) fn file_source_transmit_limit(&mut self) -> Result<usize, MmsClientError<S::Error>> {
        let super::State::Active(connection) = &mut self.state else {
            return Err(MmsClientError::AlreadyFailed);
        };
        Ok(connection.runner_mut().client_framed_transmit_pdu_limit())
    }

    pub(crate) fn file_source_read_budget(
        &mut self,
        id: u32,
        buffer: &[u8],
        remaining: usize,
        limits: FileLimits,
    ) -> Result<usize, MmsClientError<S::Error>> {
        let limit = self.file_source_transmit_limit()?;
        crate::file_service::fit_file_read_payload(id, buffer, remaining, limits, limit)
            .map_err(|error| MmsClientError::Protocol(crate::runner::MmsRunnerError::File(error)))?
            .ok_or(MmsClientError::Protocol(
                crate::runner::MmsRunnerError::PduLimit(limit),
            ))
    }
}
