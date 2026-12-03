//! Typed provisional MMS file-read session operations.
//! ISO 9506-2:2003 Ed.2; IEC 61850-8-1 Ed.2.1. No filesystem or handle ownership.
use super::{MmsRunner, MmsRunnerError, TypedOperation};
use crate::file_service::{
    BorrowedFileName, BorrowedFileRequest, FileError, FileLimits, FileName, FileOpenResponse,
    FileReadResponse, decode_file_close_response, decode_file_open_response,
    decode_file_read_response,
};
use alloc::vec::Vec;

impl MmsRunner {
    fn queue_bounded_file_request<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        request: BorrowedFileRequest<'_>,
        limits: FileLimits,
        operation: TypedOperation,
    ) -> Result<(), MmsRunnerError<E>> {
        let limit = self.client_framed_transmit_pdu_limit();
        let length = crate::file_service::measure_file_request(invoke_id, request, limits)
            .map_err(MmsRunnerError::File)?;
        if length > limit {
            return Err(MmsRunnerError::PduLimit(limit));
        }
        let mut encoded = Vec::new();
        crate::file_service::append_request(invoke_id, request, limits, &mut encoded)
            .map_err(MmsRunnerError::File)?;
        self.queue_typed_encoded(invoke_id, deadline, &encoded, operation)
    }

    /// Queue FileOpen at an explicit byte position with bounded wire-name components.
    /// Names are opaque MMS components, not validated local filesystem paths.
    /// Opening allocates peer state; never automatically replay an uncertain request.
    ///
    /// # Errors
    /// Returns codec/limit, state, invoke-ID or queue errors without registering a failed request.
    pub fn queue_file_open<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        name: &FileName<'_>,
        initial_position: u32,
        limits: FileLimits,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_bounded_file_request(
            invoke_id,
            deadline,
            BorrowedFileRequest::Open {
                name: BorrowedFileName::from_slice(&name.components),
                position: initial_position,
            },
            limits,
            TypedOperation::FileOpen,
        )
    }

    /// Queue one FileRead using an application-owned peer handle.
    /// This advances the peer cursor and must not be automatically replayed.
    /// The application must serialize reads for each handle and bound total transfer size.
    ///
    /// # Errors
    /// Returns PDU-limit, state, invoke-ID or queue errors.
    pub fn queue_file_read<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        frsm_id: i32,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_bounded_file_request(
            invoke_id,
            deadline,
            BorrowedFileRequest::Read(frsm_id),
            FileLimits::default(),
            TypedOperation::FileRead,
        )
    }

    /// Queue FileClose for an application-owned peer handle; never replay automatically.
    /// A successful response does not update a local handle registry.
    ///
    /// # Errors
    /// Returns PDU-limit, state, invoke-ID or queue errors.
    pub fn queue_file_close<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        frsm_id: i32,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_bounded_file_request(
            invoke_id,
            deadline,
            BorrowedFileRequest::Close(frsm_id),
            FileLimits::default(),
            TypedOperation::FileClose,
        )
    }

    /// Validate a FileOpen response before completing its invocation.
    /// Optional timestamp bytes borrow the caller's response. The caller owns handle cleanup.
    ///
    /// # Errors
    /// Returns malformed/PDU-limit, operation, unknown invocation or deadline errors.
    pub fn accept_file_open<'a, E>(
        &mut self,
        data: &'a [u8],
        now: u64,
    ) -> Result<FileOpenResponse<'a>, MmsRunnerError<E>> {
        self.accept_file_open_with(data, now, Ok)
    }

    pub(crate) fn accept_file_open_with<'a, E, T>(
        &mut self,
        data: &'a [u8],
        now: u64,
        prepare: impl FnOnce(FileOpenResponse<'a>) -> Result<T, FileError>,
    ) -> Result<T, MmsRunnerError<E>> {
        self.accept_file_response_with(
            data,
            now,
            TypedOperation::FileOpen,
            decode_file_open_response,
            prepare,
        )
    }

    /// Validate one bounded FileRead chunk before completing its invocation.
    /// Octets borrow the caller's buffer. This does not enforce whole-transfer progress or size.
    ///
    /// # Errors
    /// Returns codec/chunk/PDU-limit, operation, unknown invocation or deadline errors.
    pub fn accept_file_read<'a, E>(
        &mut self,
        data: &'a [u8],
        now: u64,
        limits: FileLimits,
    ) -> Result<FileReadResponse<'a>, MmsRunnerError<E>> {
        self.accept_file_read_with(data, now, limits, Ok)
    }

    pub(crate) fn accept_file_read_with<'a, E, T>(
        &mut self,
        data: &'a [u8],
        now: u64,
        limits: FileLimits,
        prepare: impl FnOnce(FileReadResponse<'a>) -> Result<T, FileError>,
    ) -> Result<T, MmsRunnerError<E>> {
        self.accept_file_response_with(
            data,
            now,
            TypedOperation::FileRead,
            |data| decode_file_read_response(data, limits),
            prepare,
        )
    }

    /// Validate FileClose acknowledgement and retire exactly its invocation.
    ///
    /// # Errors
    /// Returns malformed/PDU-limit, operation, unknown invocation or deadline errors.
    pub fn accept_file_close<E>(&mut self, data: &[u8], now: u64) -> Result<(), MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let invoke_id = decode_file_close_response(data).map_err(MmsRunnerError::File)?;
        self.require_typed_operation(invoke_id, TypedOperation::FileClose)?;
        self.complete_typed(invoke_id, now)
    }
}

impl MmsRunner {
    /// Queue bounded FileRename with explicit correlation and no replay.
    /// # Errors
    /// Invalid names, resource limits, lifecycle or invocation failure.
    pub fn queue_file_rename<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        current: &FileName<'_>,
        new: &FileName<'_>,
        limits: FileLimits,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_bounded_file_request(
            invoke_id,
            deadline,
            BorrowedFileRequest::Rename {
                current: BorrowedFileName::from_slice(&current.components),
                new: BorrowedFileName::from_slice(&new.components),
            },
            limits,
            TypedOperation::FileRename,
        )
    }
    /// Complete a correlated FileRename acknowledgement.
    /// # Errors
    /// Wrong service/invocation, malformed response or expired deadline.
    pub fn accept_file_rename<E>(
        &mut self,
        data: &[u8],
        now: u64,
    ) -> Result<(), MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let id =
            crate::file_service::decode_file_rename_response(data).map_err(MmsRunnerError::File)?;
        self.require_typed_operation(id, TypedOperation::FileRename)?;
        self.complete_typed(id, now)?;
        Ok(())
    }
    /// Queue bounded FileDelete with explicit correlation and no replay.
    /// # Errors
    /// Invalid names, resource limits, lifecycle or invocation failure.
    pub fn queue_file_delete<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        name: &FileName<'_>,
        limits: FileLimits,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_bounded_file_request(
            invoke_id,
            deadline,
            BorrowedFileRequest::Delete(BorrowedFileName::from_slice(&name.components)),
            limits,
            TypedOperation::FileDelete,
        )
    }
    /// Complete a correlated FileDelete acknowledgement.
    /// # Errors
    /// Wrong service/invocation, malformed response or expired deadline.
    pub fn accept_file_delete<E>(
        &mut self,
        data: &[u8],
        now: u64,
    ) -> Result<(), MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let id =
            crate::file_service::decode_file_delete_response(data).map_err(MmsRunnerError::File)?;
        self.require_typed_operation(id, TypedOperation::FileDelete)?;
        self.complete_typed(id, now)?;
        Ok(())
    }
    /// Queue one directory page with opaque continuation and bounded names.
    /// # Errors
    /// Invalid names, lifecycle, resource or invocation failure.
    pub fn queue_file_directory<E>(
        &mut self,
        invoke_id: u32,
        deadline: u64,
        specification: Option<&FileName<'_>>,
        continue_after: Option<&FileName<'_>>,
        limits: FileLimits,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_bounded_file_request(
            invoke_id,
            deadline,
            BorrowedFileRequest::Directory {
                specification: specification
                    .map(|name| BorrowedFileName::from_slice(&name.components)),
                after: continue_after.map(|name| BorrowedFileName::from_slice(&name.components)),
            },
            limits,
            TypedOperation::FileDirectory,
        )
    }
    /// Validate and complete one bounded directory page.
    /// # Errors
    /// Wrong service/invocation, oversized/malformed response or expired deadline.
    pub fn accept_file_directory<'a, E>(
        &mut self,
        data: &'a [u8],
        now: u64,
        limits: FileLimits,
    ) -> Result<crate::file_service::FileDirectoryResponse<'a>, MmsRunnerError<E>> {
        self.accept_file_directory_with(
            data,
            now,
            limits,
            crate::file_service::copy_directory_response,
        )
    }

    pub(crate) fn accept_file_directory_with<'a, E, T>(
        &mut self,
        data: &'a [u8],
        now: u64,
        limits: FileLimits,
        prepare: impl FnOnce(
            crate::file_service::BorrowedFileDirectoryResponse<'a>,
        ) -> Result<T, crate::file_service::FileError>,
    ) -> Result<T, MmsRunnerError<E>> {
        self.accept_file_response_with(
            data,
            now,
            TypedOperation::FileDirectory,
            |data| crate::file_service::decode_file_directory_response_borrowed(data, limits),
            prepare,
        )
    }

    fn accept_file_response_with<'a, E, V, T>(
        &mut self,
        data: &'a [u8],
        now: u64,
        operation: TypedOperation,
        decode: impl FnOnce(&'a [u8]) -> Result<(u32, V), FileError>,
        prepare: impl FnOnce(V) -> Result<T, FileError>,
    ) -> Result<T, MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let (id, value) = decode(data).map_err(MmsRunnerError::File)?;
        self.require_typed_operation(id, operation)?;
        let result = prepare(value).map_err(MmsRunnerError::File)?;
        self.complete_typed(id, now)?;
        Ok(result)
    }
}

impl MmsRunner {
    /// Queue one bounded ReadJournal query page with typed invocation correlation.
    /// # Errors
    /// Invalid query, limits, lifecycle or invocation failure.
    pub fn queue_read_journal<E>(
        &mut self,
        id: u32,
        deadline: u64,
        query: crate::journal::JournalQuery<'_>,
        limits: crate::journal::JournalLimits,
    ) -> Result<(), MmsRunnerError<E>> {
        self.preflight_read_journal(id, query, limits)?;
        let mut encoded = Vec::new();
        crate::journal::encode_read_journal(id, query, limits, &mut encoded)
            .map_err(MmsRunnerError::VariableAccess)?;
        self.queue_typed_encoded(id, deadline, &encoded, TypedOperation::ReadJournal)
    }
    pub(crate) fn preflight_read_journal<E>(
        &self,
        id: u32,
        query: crate::journal::JournalQuery<'_>,
        limits: crate::journal::JournalLimits,
    ) -> Result<(), MmsRunnerError<E>> {
        let limit = self.client_framed_transmit_pdu_limit();
        let length = query
            .encoded_size(id, limits)
            .map_err(MmsRunnerError::VariableAccess)?;
        if length > limit {
            return Err(MmsRunnerError::PduLimit(limit));
        }
        Ok(())
    }
    /// Validate and retire exactly one ReadJournal invocation.
    /// # Errors
    /// Wrong service/invocation, expired deadline, malformed/oversized page or allocation failure.
    pub fn accept_read_journal<E>(
        &mut self,
        data: &[u8],
        now: u64,
        limits: crate::journal::JournalLimits,
    ) -> Result<crate::journal::JournalPage, MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let (id, page) = crate::journal::decode_read_journal(data, limits)
            .map_err(MmsRunnerError::VariableAccess)?;
        self.require_typed_operation(id, TypedOperation::ReadJournal)?;
        self.complete_typed(id, now)?;
        Ok(page)
    }
}

impl MmsRunner {
    /// Queue ObtainFile; its reverse source requests require explicit client servicing.
    /// # Errors
    /// Invalid name, lifecycle, queue or invocation error. Never automatically replayed.
    pub fn queue_obtain_file<E>(
        &mut self,
        id: u32,
        deadline: u64,
        source: &FileName<'_>,
        destination: &FileName<'_>,
        limits: FileLimits,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_bounded_file_request(
            id,
            deadline,
            BorrowedFileRequest::Obtain {
                source: BorrowedFileName::from_slice(&source.components),
                destination: BorrowedFileName::from_slice(&destination.components),
            },
            limits,
            TypedOperation::ObtainFile,
        )
    }
    /// Validate final ObtainFile acknowledgement and retire the initiating request.
    /// # Errors
    /// PDU, invocation, deadline or service mismatch.
    pub fn accept_obtain_file<E>(
        &mut self,
        data: &[u8],
        now: u64,
    ) -> Result<(), MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let id =
            crate::file_service::decode_obtain_file_response(data).map_err(MmsRunnerError::File)?;
        self.require_typed_operation(id, TypedOperation::ObtainFile)?;
        self.complete_typed(id, now)
    }
}
