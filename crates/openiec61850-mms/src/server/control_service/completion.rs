//! One exclusive completion transaction across original control, model and event/history stores.
use super::{
    AssociationId, BorrowedDataValues, BorrowedVariables, CallerMmsControlService, CallerMmsModel,
    CallerMmsReportAssociation, CallerMmsValue, CallerMmsWriteBuffer, CommandTermination,
    ControlServiceError, ControlState, data, infallible, information_report, wire,
};
use crate::{
    journal::CallerJournalStore,
    server::{
        CallerMmsJournalRecord, CallerMmsPreparedWrite, CallerMmsReportEventTarget,
        CallerMmsRoutedLogGroup,
    },
};
/// Explicit original command outcome and physical feedback; all nested memory remains borrowed.
#[derive(Clone, Copy, Debug)]
pub struct ControlCompletion<'a> {
    /// Original authenticated association and generation.
    pub association: CallerMmsReportAssociation,
    /// Admitted control number.
    pub number: u8,
    /// Application-confirmed physical outcome.
    pub termination: CommandTermination,
    /// Original feedback model targets; CO command/configuration rows are excluded.
    pub variables: BorrowedVariables<'a>,
    /// Actual feedback values; none are inferred from the command.
    pub values: BorrowedDataValues<'a>,
}
impl CallerMmsControlService<'_, '_> {
    /// Atomically complete enhanced CO with physical feedback, original RCB event windows and
    /// optional history. Refusal preserves the pending control, model, RCBs and journal; output
    /// remains invisible until admission succeeds. Scratch/observations may change. No I/O runs.
    /// # Errors
    /// Control/model/output preflight or any original event/history admission fails.
    pub fn complete_events(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        completion: ControlCompletion<'_>,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<(), ControlServiceError> {
        self.finish_with(model, completion, candidates, |prepared| {
            prepared
                .stage_report_events(now, targets, journal)
                .map(|_| ())
                .map_err(ControlServiceError::Publication)
        })
    }
    /// Atomically complete enhanced CO across the original feedback model, RCBs and routed
    /// LCB producers/journals. Every event/history reservation precedes retained-state commit.
    /// Failed admission preserves lifecycle, feedback and all original publication owners.
    /// No transport admission or remote-delivery guarantee is implied.
    /// # Errors
    /// Control/model/output preflight, route, producer, journal or RCB admission fails.
    pub fn complete_routed_logs(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        completion: ControlCompletion<'_>,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        group: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(), ControlServiceError> {
        self.finish_with(model, completion, candidates, |prepared| {
            let CallerMmsRoutedLogGroup {
                destinations,
                logs,
                pending,
            } = group;
            prepared
                .stage_report_events_routed_logs(now, targets, destinations, logs, pending)
                .map(|_| ())
                .map_err(ControlServiceError::Publication)
        })
    }
    pub(super) fn finish_with(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        completion: ControlCompletion<'_>,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        publish: impl FnOnce(
            CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
        ) -> Result<(), ControlServiceError>,
    ) -> Result<(), ControlServiceError> {
        let ControlCompletion {
            association,
            number,
            termination,
            variables,
            values,
        } = completion;
        self.model(model)?;
        self.connection(association)?;
        if self.owner != Some(association)
            || self.core.state()
                != (ControlState::AwaitingTermination {
                    owner: AssociationId(association.id),
                    control_number: number,
                })
        {
            return Err(ControlServiceError::Association);
        }
        if variables
            .iter()
            .any(|v| self.binding.command(v.name).is_some() || v.name == self.binding.model)
        {
            return Err(ControlServiceError::RequestProfile);
        }
        let (command, value) = self.accepted_command(model)?;
        let failure = match termination {
            CommandTermination::Success => None,
            CommandTermination::Failure { additional_cause } => {
                Some((self.failure.error, i64::from(additional_cause)))
            }
        };
        let deliver = !self.disconnected;
        if deliver {
            self.preflight_information(command, value, failure)?;
        }
        // Borrow disjoint output storage while retained command views remain live.
        let length = if deliver {
            wire::completion_information(self.binding, command, value, failure, |r| {
                information_report::information_report_size(r, self.limits.information)
            })?
        } else {
            0
        };
        let binding = self.binding;
        let limits = self.limits.information;
        let schema = model
            .get(binding.oper)
            .and_then(CallerMmsValue::schema)
            .ok_or(ControlServiceError::Schema)?;
        let value = data::decode_data_borrowed_with_limits(
            &self.accepted[..self.accepted_length],
            self.limits.variables.data,
        )?;
        let command = wire::parse(value, schema, self.limits.types, self.limits.write.data)?;
        let prepared =
            model.prepare_process_update(variables, values, self.limits.write, candidates)?;
        if deliver {
            wire::completion_information(binding, command, value, failure, |r| {
                information_report::encode_information_report_into(r, limits, self.information)
            })?;
        }
        publish(prepared)?;
        // Only library-owned publication closures are admitted here. They receive the
        // exclusive model transaction and cannot access this exclusively borrowed CO.
        // Consequently the already validated owner/number/state cannot change before terminate.
        self.core
            .terminate(AssociationId(association.id), number, termination)
            .map_err(infallible)?;
        if deliver {
            self.sequence += 1;
            self.pending = Some(self.information_token(association));
            self.information_length = length;
        }
        self.accepted_length = 0;
        self.release_disconnected();
        Ok(())
    }
}
