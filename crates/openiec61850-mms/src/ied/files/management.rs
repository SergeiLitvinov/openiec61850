//! Single-request remote file mutations with explicit completion and no replay.

use super::{RemoteFilePath, allocation_error};
use crate::{client::MmsClientError, file_service::FileLimits, ied::IedClient};
use openiec61850_platform::ByteStream;

impl<S: ByteStream> IedClient<S> {
    /// Queue deletion of exactly one validated remote path without transport I/O.
    /// Poll for the correlated FileDeleted service result or negative response.
    /// Deadline/cancellation or transport loss may leave the remote outcome unknown;
    /// never replay a mutation automatically. No local filesystem path is accessed.
    /// # Errors
    /// Suspended control, busy/lifecycle state, encoding or queue failure.
    pub fn begin_delete_file(
        &mut self,
        path: &RemoteFilePath,
        deadline_ms: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        if self.has_suspended_control() {
            return Err(MmsClientError::Busy);
        }
        let name = path.try_file_name().map_err(allocation_error)?;
        self.mms_mut()
            .file_delete(&name, FileLimits::default(), deadline_ms)
    }

    /// Queue one remote rename without transport I/O. Peer overwrite policy is not
    /// inferred. Poll for the correlated FileRenamed result or negative response.
    /// Timeout/cancellation does not prove rollback and never triggers replay.
    /// # Errors
    /// Suspended control, busy/lifecycle state, encoding or queue failure.
    pub fn begin_rename_file(
        &mut self,
        from: &RemoteFilePath,
        to: &RemoteFilePath,
        deadline_ms: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        if self.has_suspended_control() {
            return Err(MmsClientError::Busy);
        }
        let from = from.try_file_name().map_err(allocation_error)?;
        let to = to.try_file_name().map_err(allocation_error)?;
        self.mms_mut()
            .file_rename(&from, &to, FileLimits::default(), deadline_ms)
    }
}
