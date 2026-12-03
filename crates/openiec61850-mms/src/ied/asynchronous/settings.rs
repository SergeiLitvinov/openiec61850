//! Explicit asynchronous SGCB primitives over the original scalar Read/Write contracts.
use super::{AsyncIedClient, Expected, IedError, IedWake, MmsClientError, MmsClientEvent};
use crate::{
    ied::settings::{SettingGroupCommand, SettingGroupReference, SettingGroupStatus},
    variable_access::WriteResult,
};
use openiec61850_platform::{ByteStream, OperationContext};

impl<S: ByteStream, W: IedWake<S>> AsyncIedClient<'_, S, W> {
    /// Read the five SGCB core fields and optional ResvTms on the original association.
    /// Shared exact-count/type/range/access checks; not an atomic changing-model snapshot.
    /// Drop after submission disconnects; reports require an explicit bounded handler.
    /// # Errors
    /// Admission, malformed status, field access denial, peer/transport or operation stop.
    pub async fn read_setting_group(
        &mut self,
        reference: &SettingGroupReference,
        reservation: bool,
        context: OperationContext<'_>,
    ) -> Result<SettingGroupStatus, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let id =
            self.client
                .begin_setting_group_read(reference, reservation, context.deadline_ms())?;
        match self.completion(Expected::Response(id), context).await? {
            MmsClientEvent::Read { results, .. } => {
                SettingGroupStatus::from_results(results, reservation)
            }
            _ => Err(IedError::Invalid("unexpected SGCB Read result")),
        }
    }
    /// Send one explicit edit/confirm/activate/release command, preserving their separation.
    /// No SE staging, automatic retry, implicit confirm or remote rollback is inferred.
    /// Drop/timeout after submission can leave the peer mutation outcome uncertain.
    /// # Errors
    /// Invalid group/reference, access denial, wrong result count, peer/transport or stop.
    pub async fn command_setting_group(
        &mut self,
        reference: &SettingGroupReference,
        command: SettingGroupCommand,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let id =
            self.client
                .begin_setting_group_command(reference, command, context.deadline_ms())?;
        match self.completion(Expected::Response(id), context).await? {
            MmsClientEvent::Write { results, .. } if results.len() == 1 => match results[0] {
                WriteResult::Success => Ok(()),
                WriteResult::Failure(code) => Err(IedError::Access(code)),
            },
            _ => Err(IedError::Invalid("unexpected SGCB Write result")),
        }
    }
}
