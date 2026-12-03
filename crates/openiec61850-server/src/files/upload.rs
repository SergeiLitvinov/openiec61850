//! Association-owned ObtainFile state; only a complete closed source is committed.
use super::FileBytes as Arc;
#[cfg(test)]
use super::failure_response;
use super::{
    AssociationId, FileFailure, FilePath, FileService, bounded_failure_response,
    encode_failure_response, response_budget, wire,
};
use alloc::vec::Vec;
use openiec61850_mms::{confirmed::decode_confirmed_response, error_pdu::decode_confirmed_error};
#[cfg(test)]
mod tests;
const OUTGOING_PDU_RESOURCE: &str = "upload outgoing PDU bytes";

pub(crate) enum UploadAction {
    Request(Vec<u8>),
    Complete(Vec<u8>),
    Finished,
}
#[derive(Clone, Copy)]
enum Stage {
    Open,
    Read(i32),
    Close(Option<FileFailure>),
}
pub(super) struct Upload {
    cancelled: bool,
    original_id: u32,
    expected_id: u32,
    destination: FilePath,
    stage: Stage,
    // Provisional byte limit during Open, then the declared source size.
    size: usize,
    bytes: Vec<u8>,
    deadline: u64,
}
impl Upload {
    fn append_read(&mut self, read: wire::FileReadResponse<'_>) -> Result<(), FileFailure> {
        let length = self
            .bytes
            .len()
            .checked_add(read.data.len())
            .filter(|length| *length <= self.size)
            .ok_or(FileFailure::Invalid)?;
        if (read.more_follows && read.data.is_empty()) || read.more_follows == (length == self.size)
        {
            return Err(FileFailure::Invalid);
        }
        if length > self.bytes.capacity() {
            let capacity = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .max(length)
                .min(self.size);
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(|_| FileFailure::Resource)?;
        }
        self.bytes.extend_from_slice(read.data);
        Ok(())
    }

    pub(super) fn snapshot_reservation(&self) -> usize {
        if self.cancelled || matches!(self.stage, Stage::Close(Some(_))) {
            return 0;
        }
        self.size
    }
}
impl FileService {
    pub(crate) fn check_upload_completion_budget(
        id: u32,
        maximum: usize,
    ) -> Result<(), wire::FileError> {
        let success = wire::measure_file_response(
            id,
            wire::BorrowedFileResponse::Obtained,
            wire::FileLimits::default(),
        )?;
        let failure = encode_failure_response(id, FileFailure::Resource, &mut [0; 32])?;
        if success.max(failure) > maximum {
            return Err(outgoing_pdu_refusal(maximum));
        }
        Ok(())
    }

    pub(crate) fn cancel_upload(&mut self, owner: AssociationId, id: u32) -> bool {
        let Some(upload) = self.uploads.get_mut(&owner) else {
            return false;
        };
        if upload.original_id != id || upload.cancelled {
            return false;
        }
        self.retained -= upload.snapshot_reservation();
        upload.cancelled = true;
        upload.bytes = Vec::new();
        // Keep the reverse invocation alive until its reply permits FileClose. No commit is
        // possible after acknowledgement; association teardown handles an unresponsive peer.
        true
    }
    pub(crate) fn upload_destination(&self, owner: AssociationId) -> Option<&str> {
        self.uploads.get(&owner).map(|u| u.destination.as_str())
    }
    /// Cleanup of a cancelled or failed transfer cannot publish data and
    /// does not require another authorization decision.
    pub(crate) fn upload_requires_write_permission(&self, owner: AssociationId) -> bool {
        self.uploads
            .get(&owner)
            .is_some_and(|u| !u.cancelled && !matches!(u.stage, Stage::Close(Some(_))))
    }
    pub(crate) fn cancellable_upload_destination(
        &self,
        owner: AssociationId,
        id: u32,
    ) -> Option<&str> {
        self.uploads
            .get(&owner)
            .filter(|upload| upload.original_id == id && !upload.cancelled)
            .map(|upload| upload.destination.as_str())
    }
    /// Acknowledged cancellation already completed the original ObtainFile, even while
    /// reverse FileClose is still pending. Teardown must not track that operation twice.
    pub(crate) fn pending_upload_destination(&self, owner: AssociationId) -> Option<&str> {
        self.uploads
            .get(&owner)
            .filter(|u| !u.cancelled)
            .map(|u| u.destination.as_str())
    }
    pub(crate) fn upload_expired(&self, owner: AssociationId, now: u64) -> bool {
        self.uploads.get(&owner).is_some_and(|u| now >= u.deadline)
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep original request identity, names, authorization, deadline and per-peer PDU budget explicit"
    )]
    pub(crate) fn begin_upload(
        &mut self,
        owner: AssociationId,
        id: u32,
        source: wire::BorrowedFileName<'_>,
        destination: wire::BorrowedFileName<'_>,
        allowed: bool,
        now: u64,
        maximum: usize,
    ) -> Result<UploadAction, wire::FileError> {
        Self::check_upload_completion_budget(id, maximum)?;
        let prepared = (|| {
            if !allowed {
                return Err(FileFailure::Denied);
            }
            if self.uploads.contains_key(&owner) || !self.file_slot_available(owner) {
                return Err(FileFailure::Resource);
            }
            let source = FilePath::wire_name(source)?;
            let destination = FilePath::wire_name(destination)?;
            let reservation =
                (self.limits.snapshot_bytes - self.retained).min(self.limits.file_bytes);
            let next = self
                .next_request
                .checked_add(1)
                .ok_or(FileFailure::Resource)?;
            let open = wire::BorrowedFileRequest::Open {
                name: wire::BorrowedFileName::from_component(source.as_str().as_bytes()),
                position: 0,
            };
            let limits = wire::FileLimits::default();
            let length = wire::measure_file_request(self.next_request, open, limits)
                .map_err(|_| FileFailure::Name)?;
            if length > maximum {
                return Err(FileFailure::Resource);
            }
            let mut request = Vec::new();
            request
                .try_reserve_exact(length)
                .map_err(|_| FileFailure::Resource)?;
            request.resize(length, 0);
            wire::encode_file_request_into(self.next_request, open, limits, &mut request)
                .map_err(|_| FileFailure::Name)?;
            self.uploads.insert(
                owner,
                Upload {
                    cancelled: false,
                    original_id: id,
                    expected_id: self.next_request,
                    destination,
                    stage: Stage::Open,
                    size: reservation,
                    bytes: Vec::new(),
                    deadline: now.saturating_add(self.upload_timeout_ms()),
                },
            );
            self.next_request = next;
            self.retained += reservation;
            Ok(request)
        })();
        match prepared {
            Ok(request) => Ok(UploadAction::Request(request)),
            Err(error) => {
                let response = bounded_failure_response(id, error, maximum, OUTGOING_PDU_RESOURCE)?;
                Ok(UploadAction::Complete(response))
            }
        }
    }
    #[allow(
        clippy::too_many_lines,
        reason = "one upload state transition validates correlation and controls storage commit"
    )]
    pub(crate) fn advance_upload(
        &mut self,
        owner: AssociationId,
        input: &[u8],
        allowed: bool,
        maximum: usize,
    ) -> Result<UploadAction, wire::FileError> {
        let negative = matches!(input.first(), Some(0xa2 | 0xa4));
        let id = match input.first() {
            Some(0xa2) => {
                decode_confirmed_error(input)
                    .map_err(|_| wire::FileError::InvalidStructure("upload service error"))?
                    .invoke_id
            }
            Some(0xa4) => {
                let reject = openiec61850_mms::error_pdu::decode_reject(input)
                    .map_err(|_| wire::FileError::InvalidStructure("upload reject"))?;
                reject
                    .original_invoke_id
                    .filter(|_| reject.reason.pdu_type == 1)
                    .ok_or(wire::FileError::InvalidStructure(
                        "upload reject invocation",
                    ))?
            }
            _ => {
                decode_confirmed_response(input)
                    .map_err(wire::FileError::Confirmed)?
                    .invoke_id
            }
        };
        let Some(current) = self.uploads.get(&owner) else {
            return Err(wire::FileError::InvalidStructure("no upload"));
        };
        if id != current.expected_id {
            return Err(wire::FileError::InvalidStructure("upload invoke ID"));
        }
        // Complete codec and wire-budget preflight before removing original state or bytes.
        let opened = if matches!(current.stage, Stage::Open) && !negative {
            wire::decode_file_open_response(input)
                .ok()
                .map(|(_, opened)| opened)
        } else {
            None
        };
        // A cancelled or revoked upload only needs the correlated invocation
        // to close the remote handle. Do not decode data we cannot publish.
        let read = if matches!(current.stage, Stage::Read(_))
            && !negative
            && !current.cancelled
            && allowed
        {
            wire::decode_file_read_response(
                input,
                wire::FileLimits {
                    max_read_size: self.limits.file_bytes,
                    ..wire::FileLimits::default()
                },
            )
            .map(|(_, read)| read)
            .map_err(|error| match error {
                wire::FileError::ResourceLimitExceeded { .. } => FileFailure::Resource,
                _ => FileFailure::Invalid,
            })
        } else {
            Err(FileFailure::Invalid)
        };
        let closed = matches!(current.stage, Stage::Close(_))
            && !negative
            && wire::decode_file_close_response(input).is_ok();
        let terminal = matches!(current.stage, Stage::Close(_))
            || (matches!(current.stage, Stage::Open) && opened.is_none());
        let next = if terminal {
            self.next_request
        } else {
            self.next_request
                .checked_add(1)
                .ok_or(wire::FileError::InvalidStructure(
                    "upload invoke IDs exhausted",
                ))?
        };
        let mut preflight = Vec::new();
        let mut commit_failure = Vec::new();
        let limits = wire::FileLimits::default();
        if terminal {
            if !current.cancelled {
                let error = match current.stage {
                    Stage::Open if !allowed => Some(FileFailure::Denied),
                    Stage::Open if negative => Some(FileFailure::Io),
                    Stage::Open => Some(FileFailure::Invalid),
                    Stage::Close(error) => error.or(if !allowed {
                        Some(FileFailure::Denied)
                    } else if negative {
                        Some(FileFailure::Io)
                    } else if !closed {
                        Some(FileFailure::Invalid)
                    } else {
                        None
                    }),
                    Stage::Read(_) => unreachable!(),
                };
                if let Some(error) = error {
                    preflight = bounded_failure_response(
                        current.original_id,
                        error,
                        maximum,
                        OUTGOING_PDU_RESOURCE,
                    )?;
                } else {
                    preflight = response_budget::encode(
                        current.original_id,
                        wire::BorrowedFileResponse::Obtained,
                        maximum,
                    )
                    .map_err(|_| outgoing_pdu_refusal(maximum))?;
                    // A store failure is only known after commit. All file failure values
                    // have the same BER width, so reserve room for either outcome first.
                    commit_failure = bounded_failure_response(
                        current.original_id,
                        FileFailure::Resource,
                        maximum,
                        OUTGOING_PDU_RESOURCE,
                    )?;
                }
            }
        } else {
            let handle = match current.stage {
                Stage::Open => opened.as_ref().expect("validated Open").frsm_id,
                Stage::Read(handle) => handle,
                Stage::Close(_) => unreachable!(),
            };
            let read_length = wire::measure_file_request(
                self.next_request,
                wire::BorrowedFileRequest::Read(handle),
                limits,
            )?;
            let close_length = wire::measure_file_request(
                self.next_request,
                wire::BorrowedFileRequest::Close(handle),
                limits,
            )?;
            let length = read_length.max(close_length);
            if length > maximum || preflight.try_reserve_exact(length).is_err() {
                return Err(outgoing_pdu_refusal(maximum));
            }
            preflight.resize(length, 0);
        }
        let mut upload = self.uploads.remove(&owner).expect("upload exists");
        self.retained -= upload.snapshot_reservation();
        let request = match upload.stage {
            Stage::Open => {
                let Some(opened) = opened else {
                    return if upload.cancelled {
                        Ok(UploadAction::Finished)
                    } else {
                        Ok(UploadAction::Complete(preflight))
                    };
                };
                let size = usize::try_from(opened.attributes.size)
                    .ok()
                    .filter(|size| *size <= upload.size && isize::try_from(*size).is_ok());
                let error = if upload.cancelled || !allowed {
                    Some(FileFailure::Denied)
                } else if size.is_none() {
                    Some(FileFailure::Resource)
                } else {
                    None
                };
                if error.is_some() {
                    upload.stage = Stage::Close(error);
                    wire::BorrowedFileRequest::Close(opened.frsm_id)
                } else {
                    upload.size = size.expect("validated Open size");
                    upload.stage = Stage::Read(opened.frsm_id);
                    wire::BorrowedFileRequest::Read(opened.frsm_id)
                }
            }
            Stage::Read(handle) => {
                let mut error = if upload.cancelled || !allowed {
                    Some(FileFailure::Denied)
                } else if negative {
                    Some(FileFailure::Io)
                } else {
                    read.as_ref().err().copied()
                };
                let mut more = false;
                if error.is_none() {
                    let read = read.expect("validated Read");
                    more = read.more_follows;
                    error = upload.append_read(read).err();
                }
                if error.is_some() || !more {
                    if error.is_some() {
                        upload.bytes = Vec::new();
                    }
                    upload.stage = Stage::Close(error);
                    wire::BorrowedFileRequest::Close(handle)
                } else {
                    wire::BorrowedFileRequest::Read(handle)
                }
            }
            Stage::Close(_) => {
                if upload.cancelled {
                    return Ok(UploadAction::Finished);
                }
                if commit_failure.is_empty() {
                    return Ok(UploadAction::Complete(preflight));
                }
                return match self
                    .store
                    .commit(&upload.destination, Arc::from(upload.bytes), false)
                {
                    Ok(()) => Ok(UploadAction::Complete(preflight)),
                    Err(error) => {
                        let length =
                            encode_failure_response(upload.original_id, error, &mut commit_failure)
                                .expect("file failure response was sized before commit");
                        commit_failure.truncate(length);
                        Ok(UploadAction::Complete(commit_failure))
                    }
                };
            }
        };
        let length =
            wire::encode_file_request_into(self.next_request, request, limits, &mut preflight)
                .expect("reverse request was measured before updating upload state");
        preflight.truncate(length);
        upload.expected_id = self.next_request;
        self.next_request = next;
        self.retained += upload.snapshot_reservation();
        self.uploads.insert(owner, upload);
        Ok(UploadAction::Request(preflight))
    }
}

fn outgoing_pdu_refusal(maximum: usize) -> wire::FileError {
    wire::FileError::ResourceLimitExceeded {
        resource: OUTGOING_PDU_RESOURCE,
        limit: maximum,
    }
}
