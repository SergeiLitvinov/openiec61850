//! Atomic model admission, retained selection and deferred outcomes.
use super::{
    AssociationId, BorrowedData, BorrowedDataValues, BorrowedVariables, CallerControlHandler,
    CallerMmsControlService, CallerMmsModel, CallerMmsReportAssociation, CallerMmsValue,
    CallerMmsWriteBuffer, CommandTermination, ControlAccess, ControlAccessRequest,
    ControlCompletion, ControlDispatch, ControlError, ControlInformation, ControlInformationToken,
    ControlModel, ControlOutcome, ControlRequest, ControlServiceError, ControlServicePolicy,
    ControlState, ObjectName, WriteResult, data, infallible, information_report, wire, writer,
};

impl CallerMmsControlService<'_, '_> {
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Keep complete singleton admission and deterministic commit in one transaction"
    )]
    pub(super) fn write<P: ControlServicePolicy, H: CallerControlHandler<Error = u16>>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        name: ObjectName<'_>,
        value: BorrowedData<'_>,
        action: ControlAccess,
        invoke: u32,
        d: &mut ControlDispatch<'_, '_, P, H>,
        output: &mut [u8],
    ) -> Result<usize, ControlServiceError> {
        let schema = model
            .get(name)
            .and_then(CallerMmsValue::schema)
            .ok_or(ControlServiceError::Schema)?;
        let command = wire::parse(value, schema, self.limits.types, self.limits.write.data)?;
        let full = data::encoded_data_size(value, self.limits.variables.data)?;
        let reply = writer::measured(|w| {
            wire::write(invoke, WriteResult::Success, self.limits.variables, w)
        })?;
        wire::fit(reply, output.len().min(d.max_response_bytes))?;
        let association = AssociationId(d.association.id);
        let busy = matches!(
            action,
            ControlAccess::Operate | ControlAccess::SelectWithValue
        ) && matches!(
            self.core.state(),
            ControlState::Scheduled { .. } | ControlState::AwaitingTermination { .. }
        );
        let repeated_selection = action == ControlAccess::SelectWithValue
            && matches!(self.core.state(), ControlState::Selected { owner, deadline }
                if owner == association && d.now < deadline);
        let mut inconsistent_operate = false;
        match action {
            ControlAccess::SelectWithValue if !busy && !repeated_selection => {
                wire::fit(full, self.selection.len())?;
            }
            ControlAccess::Operate if !busy => {
                wire::fit(full, self.accepted.len())?;
                if self.core.policy().model == ControlModel::SelectBeforeOperateEnhanced
                    && matches!(
                        self.core.state(),
                        ControlState::Selected { owner, deadline }
                            if owner == association && d.now < deadline
                    )
                {
                    inconsistent_operate = self.selection_length == 0
                        || !self.selected(model)?.matches_operate(command);
                }
                if !inconsistent_operate {
                    self.preflight_information(
                        command,
                        value,
                        Some((self.failure.error, i64::from(u16::MAX))),
                    )?;
                    if matches!(
                        self.core.policy().model,
                        ControlModel::DirectEnhanced | ControlModel::SelectBeforeOperateEnhanced
                    ) {
                        self.preflight_information(command, value, None)?;
                    }
                }
            }
            ControlAccess::Cancel | ControlAccess::SelectWithValue | ControlAccess::Operate => {}
            ControlAccess::Select => return Err(ControlServiceError::RequestProfile),
        }
        let ctl_length = data::encoded_data_size(command.value, self.limits.write.data)?;
        wire::fit(ctl_length, d.value.len())?;
        data::encode_data_into_with_limits(command.value, self.limits.write.data, d.value)?;
        let names = [name];
        let values = [value];
        let prepared = model.prepare_process_update(
            BorrowedVariables::from_names(&names),
            BorrowedDataValues::from_slice(&values),
            self.limits.write,
            d.candidates,
        )?;
        if !d.policy.authorize(ControlAccessRequest {
            association: d.association,
            attribute: name,
            operation: action,
            value: Some(value),
        }) {
            return Err(ControlServiceError::AccessDenied);
        }
        if busy {
            const COMMAND_ALREADY_IN_EXECUTION: i64 = 12;
            self.retain_information(
                (action == ControlAccess::SelectWithValue).then_some(b"SBOw"),
                command,
                value,
                Some((self.failure.error, COMMAND_ALREADY_IN_EXECUTION)),
                d.association,
            )?;
            return Err(ControlServiceError::Control(ControlError::Busy));
        }
        if repeated_selection {
            const OBJECT_ALREADY_SELECTED: i64 = 19;
            self.retain_information(
                Some(b"SBOw"),
                command,
                value,
                Some((self.failure.error, OBJECT_ALREADY_SELECTED)),
                d.association,
            )?;
            return Err(ControlServiceError::AlreadySelected);
        }
        if inconsistent_operate {
            const INCONSISTENT_PARAMETERS: i64 = 26;
            self.retain_information(
                None,
                command,
                value,
                Some((self.failure.error, INCONSISTENT_PARAMETERS)),
                d.association,
            )?;
            self.core.cancel(association, d.now).map_err(infallible)?;
            self.selection_length = 0;
            return Err(ControlServiceError::CommandMismatch);
        }
        match action {
            ControlAccess::SelectWithValue => {
                self.core.select(association, d.now).map_err(infallible)?;
                self.selection_length = data::encode_data_into_with_limits(
                    value,
                    self.limits.variables.data,
                    self.selection,
                )?;
            }
            ControlAccess::Cancel => {
                let previous = match self.core.state() {
                    ControlState::Selected { owner, deadline }
                        if owner == association
                            && d.now < deadline
                            && self.selection_length != 0 =>
                    {
                        Some(self.selected(prepared.original_model())?)
                    }
                    ControlState::Scheduled { owner, .. } if owner == association => {
                        Some(self.accepted_command(prepared.original_model())?.0)
                    }
                    _ => None,
                };
                if previous.is_some_and(|p| !p.same_command(command)) {
                    self.retain_information(
                        Some(b"Cancel"),
                        command,
                        value,
                        Some((self.failure.error, 26)),
                        d.association,
                    )?;
                    return Err(ControlServiceError::CommandMismatch);
                }
                if matches!(self.core.state(), ControlState::AwaitingTermination { .. }) {
                    self.retain_information(
                        Some(b"Cancel"),
                        command,
                        value,
                        Some((self.failure.error, 12)),
                        d.association,
                    )?;
                    return Err(ControlServiceError::Control(ControlError::Busy));
                }
                if let Err(error) = self.core.cancel(association, d.now) {
                    if self.core.state() == ControlState::Idle {
                        self.selection_length = 0;
                    }
                    if matches!(error, ControlError::NotSelected) {
                        self.retain_information(
                            Some(b"Cancel"),
                            command,
                            value,
                            Some((self.failure.error, 18)),
                            d.association,
                        )?;
                    }
                    return Err(infallible(error));
                }
                self.selection_length = 0;
                self.accepted_length = 0;
            }
            ControlAccess::Operate => {
                if matches!(
                    self.core.policy().model,
                    ControlModel::SelectBeforeOperate | ControlModel::SelectBeforeOperateEnhanced
                ) && !matches!(self.core.state(), ControlState::Selected { owner, deadline }
                    if owner == association && d.now < deadline)
                {
                    self.retain_information(
                        None,
                        command,
                        value,
                        Some((self.failure.error, 18)),
                        d.association,
                    )?;
                    if matches!(self.core.state(), ControlState::Selected { deadline, .. } if d.now >= deadline)
                    {
                        let _ = self.core.cancel(association, d.now);
                        self.selection_length = 0;
                    }
                    return Err(ControlServiceError::Control(ControlError::NotSelected));
                }
                let operate_at = match command.at {
                    None => None,
                    Some(utc) => {
                        let Some(at) = d.policy.activation_time(utc, d.now) else {
                            self.retain_information(
                                None,
                                command,
                                value,
                                Some((self.failure.error, 0)),
                                d.association,
                            )?;
                            return Err(ControlServiceError::ActivationTime);
                        };
                        Some(at)
                    }
                };
                let result = self.core.operate(
                    ControlRequest {
                        association,
                        encoded_value: &d.value[..ctl_length],
                        origin: command.origin,
                        control_number: command.number,
                        test: command.test,
                        checks: command.checks,
                        operate_at,
                    },
                    d.now,
                    d.handler,
                );
                if let Err(error) = result {
                    let cause = match &error {
                        ControlError::Application(cause) => {
                            self.owner = Some(d.association);
                            Some(i64::from(*cause))
                        }
                        ControlError::NotSelected => Some(18),
                        ControlError::DuplicateControlNumber(_) => Some(26),
                        ControlError::ActivationInPast => Some(0),
                        _ => None,
                    };
                    if let Some(cause) = cause {
                        self.retain_information(
                            None,
                            command,
                            value,
                            Some((self.failure.error, cause)),
                            d.association,
                        )?;
                    }
                    return Err(ControlServiceError::Control(error));
                }
                self.accepted_length = data::encode_data_into_with_limits(
                    value,
                    self.limits.variables.data,
                    self.accepted,
                )?;
                self.selection_length = 0;
            }
            ControlAccess::Select => return Err(ControlServiceError::RequestProfile),
        }
        self.owner = Some(d.association);
        prepared.commit();
        Ok(writer::encode_into(output, |w| {
            wire::write(invoke, WriteResult::Success, self.limits.variables, w)
        })?)
    }
    fn selected<'a>(
        &'a self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
    ) -> Result<wire::Command<'a>, ControlServiceError> {
        let name = self.binding.sbow.ok_or(ControlServiceError::Schema)?;
        let schema = model
            .get(name)
            .and_then(CallerMmsValue::schema)
            .ok_or(ControlServiceError::Schema)?;
        wire::parse(
            data::decode_data_borrowed_with_limits(
                &self.selection[..self.selection_length],
                self.limits.variables.data,
            )?,
            schema,
            self.limits.types,
            self.limits.write.data,
        )
    }
    pub(super) fn accepted_command<'a>(
        &'a self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
    ) -> Result<(wire::Command<'a>, BorrowedData<'a>), ControlServiceError> {
        let schema = model
            .get(self.binding.oper)
            .and_then(CallerMmsValue::schema)
            .ok_or(ControlServiceError::Schema)?;
        let value = data::decode_data_borrowed_with_limits(
            &self.accepted[..self.accepted_length],
            self.limits.variables.data,
        )?;
        Ok((
            wire::parse(value, schema, self.limits.types, self.limits.write.data)?,
            value,
        ))
    }
    pub(super) fn preflight_information(
        &self,
        command: wire::Command<'_>,
        value: BorrowedData<'_>,
        failure: Option<(i64, i64)>,
    ) -> Result<usize, ControlServiceError> {
        self.sequence
            .checked_add(1)
            .ok_or(ControlServiceError::SequenceOverflow)?;
        let enhanced = matches!(
            self.core.policy().model,
            ControlModel::DirectEnhanced | ControlModel::SelectBeforeOperateEnhanced
        );
        let length = wire::outcome(self.binding, command, value, failure, enhanced, |r| {
            information_report::information_report_size(r, self.limits.information)
        })?;
        wire::fit(length, self.information.len())?;
        Ok(length)
    }
    fn retain_information(
        &mut self,
        reference_suffix: Option<&[u8]>,
        command: wire::Command<'_>,
        value: BorrowedData<'_>,
        failure: Option<(i64, i64)>,
        association: CallerMmsReportAssociation,
    ) -> Result<(), ControlServiceError> {
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(ControlServiceError::SequenceOverflow)?;
        let length = if let Some(suffix) = reference_suffix {
            let failure = failure.ok_or(ControlServiceError::Schema)?;
            let encode = |writer: &mut writer::Writer<'_>| {
                wire::named_diagnostic(
                    self.binding,
                    suffix,
                    command,
                    failure,
                    self.limits.information,
                    writer,
                )
            };
            let length = writer::measured(encode)?;
            wire::fit(length, self.information.len())?;
            writer::encode_into(self.information, encode)?
        } else {
            let length = wire::information(self.binding, command, value, failure, |report| {
                information_report::information_report_size(report, self.limits.information)
            })?;
            wire::fit(length, self.information.len())?;
            wire::information(self.binding, command, value, failure, |r| {
                information_report::encode_information_report_into(
                    r,
                    self.limits.information,
                    self.information,
                )
            })?
        };
        self.information_length = length;
        self.sequence = sequence;
        self.pending = Some(self.information_token(association));
        Ok(())
    }
    /// Observe retained output for the original association only. Failed queue admission may
    /// retry the same bytes/token; no actuator callback or model update is repeated.
    pub fn information(
        &self,
        association: CallerMmsReportAssociation,
    ) -> Option<ControlInformation<'_>> {
        let token = self.pending.filter(|p| p.association == association)?;
        Some(ControlInformation {
            token,
            encoded: &self.information[..self.information_length],
        })
    }
    /// Acknowledge successful local queue admission. Stale/wrong tokens preserve pending bytes.
    /// # Errors
    /// No matching pending report.
    pub fn acknowledge_information(
        &mut self,
        token: ControlInformationToken,
    ) -> Result<(), ControlServiceError> {
        if self.pending != Some(token) {
            return Err(ControlServiceError::Association);
        }
        self.pending = None;
        self.information_length = 0;
        Ok(())
    }
    /// Admit retained output through the original MMS runner. The application must bind this
    /// runner to the supplied authenticated association generation. Failed validation/queue
    /// admission preserves output; success releases it without repeating the actuator.
    /// Returns false when this association has no pending output. This is local admission only.
    /// # Errors
    /// Runner is inactive, its negotiated quota is insufficient, or the lower queue is full.
    pub fn queue_information<E>(
        &mut self,
        association: CallerMmsReportAssociation,
        runner: &mut crate::runner::BorrowedMmsRunner<'_, '_>,
    ) -> Result<bool, crate::runner::BorrowedMmsRunnerError<E>> {
        let Some(view) = self.information(association) else {
            return Ok(false);
        };
        let report = information_report::decode_information_report_borrowed(
            view.encoded,
            self.limits.information,
        )
        .map_err(crate::runner::BorrowedMmsRunnerError::VariableAccess)?;
        runner.queue_information_report(report, self.limits.information)?;
        self.pending = None;
        self.information_length = 0;
        Ok(true)
    }
    /// Complete an enhanced command and atomically commit explicitly supplied feedback.
    /// No status values or report/history events are inferred. Use complete_events or
    /// complete_routed_logs to include original RCB/history admission in this transaction.
    /// # Errors
    /// Wrong owner/state, model/schema, feedback workspace, pending output or report capacity.
    #[allow(
        clippy::too_many_arguments,
        reason = "Preserve the existing explicit completion interface"
    )]
    pub fn complete(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        association: CallerMmsReportAssociation,
        number: u8,
        termination: CommandTermination,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
    ) -> Result<(), ControlServiceError> {
        self.finish_with(
            model,
            ControlCompletion {
                association,
                number,
                termination,
                variables,
                values,
            },
            candidates,
            |prepared| {
                prepared.commit();
                Ok(())
            },
        )
    }
    /// Poll a due command once using the original retained Oper. Preflight failure output
    /// before the actuator runs. If a diagnostic occupies the output slot, a failure cause
    /// is retained and published by a later poll after the slot is drained.
    /// # Errors
    /// Wrong model/owner, pending report, insufficient diagnostic storage or actuator failure.
    pub fn poll<H: CallerControlHandler<Error = u16>>(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        association: CallerMmsReportAssociation,
        now: u64,
        handler: &mut H,
    ) -> Result<Option<ControlOutcome>, ControlServiceError> {
        self.model(model)?;
        self.check_owner(association)?;
        self.expire(now)?;
        if let Some(cause) = self.deferred_failure
            && self.pending.is_none()
        {
            self.publish_polled_failure(model, association, cause)?;
            self.deferred_failure = None;
            return Ok(None);
        }
        let due =
            matches!(self.core.state(),ControlState::Scheduled{operate_at,..} if now>=operate_at);
        if self.pending.is_some() && !due {
            return Err(ControlServiceError::PendingInformation);
        }
        if due && !self.disconnected {
            let (command, value) = self.accepted_command(model)?;
            self.preflight_information(
                command,
                value,
                Some((self.failure.error, i64::from(u16::MAX))),
            )?;
        }
        let result = self.core.poll(now, handler);
        if let Err(ControlError::Application(cause)) = result
            && !self.disconnected
        {
            if self.pending.is_some() {
                self.deferred_failure = Some(cause);
            } else {
                self.publish_polled_failure(model, association, cause)?;
            }
        }
        self.release_disconnected();
        result.map_err(ControlServiceError::Control)
    }

    fn publish_polled_failure(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        association: CallerMmsReportAssociation,
        cause: u16,
    ) -> Result<(), ControlServiceError> {
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(ControlServiceError::SequenceOverflow)?;
        let enhanced = matches!(
            self.core.policy().model,
            ControlModel::DirectEnhanced | ControlModel::SelectBeforeOperateEnhanced
        );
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
        let length = wire::outcome(
            binding,
            command,
            value,
            Some((self.failure.error, i64::from(cause))),
            enhanced,
            |r| information_report::encode_information_report_into(r, limits, self.information),
        )?;
        self.sequence = sequence;
        self.pending = Some(self.information_token(association));
        self.information_length = length;
        Ok(())
    }
    /// Retire the disconnected generation only after its retained physical work is done.
    pub(super) fn release_disconnected(&mut self) {
        if self.disconnected && self.core.state() == ControlState::Idle {
            if let Some(owner) = self.owner {
                // Execution after disconnect can create a replay tuple. It belongs to the
                // retired generation and must not reject a new connection reusing the ID.
                self.core.disconnect(AssociationId(owner.id));
            }
            self.owner = None;
            self.disconnected = false;
            self.accepted_length = 0;
            self.selection_length = 0;
            self.pending = None;
            self.deferred_failure = None;
            self.information_length = 0;
        }
    }
    /// Apply shared disconnect policy to the exact original connection; discard undeliverable
    /// output. Retained scheduled commands keep their original generation until polled/cancelled.
    pub fn disconnect(&mut self, association: CallerMmsReportAssociation) {
        if self.owner != Some(association) || self.disconnected {
            return;
        }
        self.core.disconnect(AssociationId(association.id));
        self.disconnected = true;
        self.pending = None;
        self.deferred_failure = None;
        self.information_length = 0;
        self.selection_length = 0;
        self.release_disconnected();
    }
}
