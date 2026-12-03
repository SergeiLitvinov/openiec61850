//! Explicit command phases, sharing wire payload and termination correlation.
use super::{
    CommandTermination, ControlCommand, ControlContinuation, ControlModel, IedError, TypeLimits,
    termination_report,
};
use crate::ied::ClientIdentity as Arc;
use crate::{
    client::{MmsClientEvent, MmsClientState, ServiceResult},
    ied::IedClient,
    runner::{OwnedData, ReadResult},
    variable_access::{WriteResult, information_report::OwnedInformationReport},
};
use alloc::format;
use alloc::vec::Vec;
use core::marker::PhantomData;
use openiec61850_platform::{ByteStream, OperationContext};

/// Explicit step, never automatically chained or replayed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlAction {
    /// SBO Read or SBOw Write according to the online model.
    Select,
    /// Oper acknowledgement; enhanced/scheduled outcome stays pending.
    Operate,
    /// Cancel matching selected/scheduled parameters.
    Cancel,
    /// Wait for correlated enhanced termination, including an early stored report.
    WaitTermination,
}
/// One bounded caller-driven command turn.
pub enum ControlStepEvent {
    /// No transport progress.
    WouldBlock,
    /// Transport or next explicit phase advanced.
    Progress,
    /// Unrelated report to route immediately.
    InformationReport(OwnedInformationReport),
    /// Full acknowledgement/termination and renewed exclusive session ownership.
    Complete {
        /// Resume or start the next explicit step on the same client.
        session: ControlContinuation,
        /// Present only for enhanced termination, including negative details.
        termination: Option<CommandTermination>,
    },
}
enum Phase {
    Selection,
    Metadata,
    Write,
    Termination,
}
struct Command {
    value: OwnedData,
    category: u8,
    origin: Vec<u8>,
    timestamp: [u8; 8],
    operate_at: Option<[u8; 8]>,
    test: bool,
    checks: super::ControlChecks,
}
impl Command {
    fn copy(command: &ControlCommand<'_>) -> Self {
        Self {
            value: OwnedData::from_borrowed(&command.value),
            category: command.origin.category,
            origin: command.origin.identifier.to_vec(),
            timestamp: command.timestamp,
            operate_at: command.operate_at,
            test: command.test,
            checks: command.checks,
        }
    }

    fn borrowed(&self) -> ControlCommand<'_> {
        ControlCommand {
            value: self.value.as_borrowed(),
            origin: super::ControlOrigin {
                category: self.category,
                identifier: &self.origin,
            },
            timestamp: self.timestamp,
            operate_at: self.operate_at,
            test: self.test,
            checks: self.checks,
        }
    }
}
/// Owned command operation. Drive only this operation until terminal; abandon
/// unfinished state or destroy its original client before Drop. No Drop I/O.
pub struct ControlStepContinuation<E> {
    session: Option<ControlContinuation>,
    identity: Arc<()>,
    command: Option<Command>,
    action: ControlAction,
    phase: Phase,
    initial_id: u32,
    invoke_id: u32,
    deadline: u64,
    terminal: bool,
    error: PhantomData<E>,
}
impl ControlContinuation {
    /// Whether this token still owns the exclusive session (accepted begin transfers it).
    pub fn active(&self) -> bool {
        !self.transferred
    }
    fn validate<S: ByteStream>(&self, client: &IedClient<S>) -> Result<(), &'static str> {
        if self.transferred
            || !client.control_suspended
            || !Arc::ptr_eq(&self.identity, &client.control_identity)
            || client.state() != MmsClientState::Ready
        {
            return Err("wrong, busy or transferred control session");
        }
        Ok(())
    }
    /// Release exclusive local ownership without I/O, only with no pending command.
    /// # Errors
    /// Wrong/busy client, transferred token or unresolved selection/outcome.
    pub fn finish<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), IedError<S::Error>> {
        self.validate(client).map_err(IedError::Invalid)?;
        if self.pending() {
            return Err(IedError::Invalid("control outcome remains pending"));
        }
        self.transferred = true;
        client.control_suspended = false;
        Ok(())
    }
    /// Acknowledge an application-reconciled normal scheduled outcome without I/O.
    /// Call only after the application has independently established the actual outcome.
    /// # Errors
    /// Wrong/busy client, transferred token or no normal scheduled command pending.
    pub fn acknowledge_scheduled_outcome<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), IedError<S::Error>> {
        self.validate(client).map_err(IedError::Invalid)?;
        if self.model.enhanced() || !self.outstanding || !self.scheduled {
            return Err(IedError::Invalid("no normal scheduled operation pending"));
        }
        self.outstanding = false;
        self.active_key = None;
        self.scheduled = false;
        self.number += 1;
        client.control_number = self.number;
        Ok(())
    }
    fn attribute(&self, name: &str) -> Result<crate::data_reference::DataReference, &'static str> {
        crate::data_reference::DataReference::parse(
            &format!("{}.{}", self.reference, name),
            crate::data_reference::FunctionalConstraint::CONTROL,
            256,
        )
        .map_err(|_| "invalid control attribute reference")
    }
    fn copy_for_operation(&self) -> Self {
        Self {
            identity: self.identity.clone(),
            reference: self.reference.clone(),
            oper: self.oper.clone(),
            schema: self.schema.clone(),
            model: self.model,
            number: self.number,
            selection: self.selection.clone(),
            outstanding: self.outstanding,
            origin: self.origin.clone(),
            termination: self.termination,
            active_key: self.active_key.clone(),
            scheduled: self.scheduled,
            transferred: false,
        }
    }
    /// Validate and queue the first phase without I/O. Input bytes/value are copied.
    /// Local validation/queue failure preserves this token. Accepted begin transfers
    /// ownership; only Complete returns a usable session. One deadline covers metadata,
    /// command acknowledgement or termination. No automatic Select/Operate/Cancel.
    /// # Errors
    /// Wrong/busy client, reused token, wrong model/state, changed parameters or queue failure.
    pub fn begin_step<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        action: ControlAction,
        command: Option<&ControlCommand<'_>>,
        deadline: u64,
    ) -> Result<ControlStepContinuation<S::Error>, IedError<S::Error>> {
        self.validate(client).map_err(IedError::Invalid)?;
        let mut session = self.copy_for_operation();
        let (phase, id, owned) = if action == ControlAction::WaitTermination {
            if !self.model.enhanced() || !self.outstanding {
                return Err(IedError::Invalid("no enhanced termination pending"));
            }
            (Phase::Termination, 0, None)
        } else {
            let command = command.ok_or(IedError::Invalid("command parameters required"))?;
            let number = u8::try_from(self.number)
                .map_err(|_| IedError::Invalid("control-number budget exhausted"))?;
            let normalized = command
                .payload(&self.schema, number, true)
                .map_err(IedError::Invalid)?;
            let mut key = Vec::new();
            super::encode_data(&normalized, &mut key)
                .map_err(|_| IedError::Invalid("invalid control value"))?;
            match action {
                ControlAction::Select
                    if !self.model.sbo() || self.selection.is_some() || self.outstanding =>
                {
                    return Err(IedError::Invalid(
                        "control cannot be selected in this state",
                    ));
                }
                ControlAction::Operate
                    if self.outstanding
                        || (self.model.sbo() && self.selection.as_ref() != Some(&key)) =>
                {
                    return Err(IedError::Invalid(
                        "control selection missing, changed or operation pending",
                    ));
                }
                ControlAction::Cancel
                    if (self.selection.is_none() && !self.outstanding)
                        || self
                            .selection
                            .as_ref()
                            .or(self.active_key.as_ref())
                            .is_some_and(|selected| *selected != key) =>
                {
                    return Err(IedError::Invalid("no matching control to cancel"));
                }
                _ => {}
            }
            let name = match action {
                ControlAction::Select if self.model == ControlModel::SboNormal => "SBO",
                ControlAction::Select => "SBOw",
                ControlAction::Operate => "Oper",
                ControlAction::Cancel => "Cancel",
                ControlAction::WaitTermination => unreachable!(),
            };
            let reference = self.attribute(name).map_err(IedError::Invalid)?;
            let (phase, id) = if name == "SBO" {
                (Phase::Selection, client.read_value(&reference, deadline)?)
            } else {
                (
                    Phase::Metadata,
                    client.mms_mut().variable_attributes(
                        reference.object_name(),
                        TypeLimits::default(),
                        deadline,
                    )?,
                )
            };
            if action == ControlAction::Select {
                session.selection = Some(key);
            } else if action == ControlAction::Operate {
                session.origin =
                    Some((command.origin.category, command.origin.identifier.to_vec()));
                session.termination = None;
                session.outstanding = true;
                session.active_key = Some(key);
                session.scheduled =
                    crate::caller_ied::control::scheduled_activation(command.operate_at);
            }
            let owned = Command::copy(command);
            (phase, id, Some(owned))
        };
        self.transferred = true;
        Ok(ControlStepContinuation {
            session: Some(session),
            identity: self.identity.clone(),
            command: owned,
            action,
            phase,
            initial_id: id,
            invoke_id: id,
            deadline,
            terminal: false,
            error: PhantomData,
        })
    }
}
impl<E> ControlStepContinuation<E> {
    /// Explicit action of this operation.
    pub fn action(&self) -> ControlAction {
        self.action
    }
    /// First request ID; zero for report-only termination waiting.
    pub fn initial_invoke_id(&self) -> u32 {
        self.initial_id
    }
    /// Most recent matching report, including a negative report before Write rejection.
    pub fn termination(&self) -> Option<CommandTermination> {
        self.session.as_ref().and_then(|s| s.termination)
    }
    /// Dispose original association without replay or implicit Cancel.
    /// # Errors
    /// Different client; neither client changes. Terminal abandonment is a no-op.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err("different control client");
        }
        if !self.terminal {
            client.disconnect();
            self.terminal = true;
            self.command = None;
            self.session = None;
        }
        Ok(())
    }
    fn complete<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<ControlStepEvent, IedError<E>> {
        let mut session = self
            .session
            .take()
            .ok_or(IedError::Invalid("missing control session"))?;
        let termination = if self.action == ControlAction::WaitTermination {
            session.termination.take()
        } else {
            None
        };
        if self.action == ControlAction::Operate {
            session.selection = None;
        }
        if self.action == ControlAction::Cancel
            || self.action == ControlAction::WaitTermination
            || (self.action == ControlAction::Operate
                && !session.model.enhanced()
                && !session.scheduled)
        {
            session.outstanding = false;
            session.selection = None;
            session.active_key = None;
            session.scheduled = false;
            if self.action == ControlAction::Cancel {
                session.termination = None;
            }
            session.number += 1;
            client.control_number = session.number;
        }
        self.command = None;
        self.terminal = true;
        Ok(ControlStepEvent::Complete {
            session,
            termination,
        })
    }
    fn queue_write<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        schema: &super::TypeDescription,
    ) -> Result<(), IedError<E>> {
        let session = self
            .session
            .as_ref()
            .ok_or(IedError::Invalid("missing control session"))?;
        let command = self
            .command
            .as_ref()
            .ok_or(IedError::Invalid("missing control command"))?
            .borrowed();
        let payload = command
            .payload(
                schema,
                u8::try_from(session.number)
                    .map_err(|_| IedError::Invalid("control-number budget exhausted"))?,
                false,
            )
            .map_err(IedError::Invalid)?;
        let name = match self.action {
            ControlAction::Select => "SBOw",
            ControlAction::Operate => "Oper",
            ControlAction::Cancel => "Cancel",
            ControlAction::WaitTermination => {
                return Err(IedError::Invalid("unexpected control metadata"));
            }
        };
        let reference = session.attribute(name).map_err(IedError::Invalid)?;
        self.invoke_id = client.write_value(&reference, payload, self.deadline)?;
        self.phase = Phase::Write;
        Ok(())
    }
    /// One transport turn and at most one queued Write. Reports are correlated during
    /// metadata/acknowledgement too; an early termination never substitutes for Write ACK.
    /// Any accepted-step failure disconnects with uncertain remote state; no rollback.
    /// # Errors
    /// Wrong/terminal client, metadata/ack failure, unexpected reply, cancellation or expiry.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<ControlStepEvent, IedError<E>> {
        if self.terminal || !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err(IedError::Invalid("wrong or completed control step"));
        }
        let context = context.with_deadline(self.deadline);
        let outcome = (|| {
            context
                .checkpoint()
                .map_err(crate::client::MmsClientError::Stopped)?;
            if now >= self.deadline {
                return Err(IedError::Client(crate::client::MmsClientError::Stopped(
                    openiec61850_platform::OperationStop::DeadlineElapsed,
                )));
            }
            if matches!(self.phase, Phase::Termination) && self.termination().is_some() {
                return self.complete(client);
            }
            let event = client.poll(context, now)?;
            context
                .checkpoint()
                .map_err(crate::client::MmsClientError::Stopped)?;
            match event {
                MmsClientEvent::WouldBlock => Ok(ControlStepEvent::WouldBlock),
                MmsClientEvent::Progress => Ok(ControlStepEvent::Progress),
                MmsClientEvent::InformationReport(report) => {
                    let session = self
                        .session
                        .as_mut()
                        .ok_or(IedError::Invalid("missing control session"))?;
                    if let Some(result) = termination_report(
                        &session.oper,
                        &session.schema,
                        session.origin.as_ref(),
                        session.number,
                        &report,
                    )
                    .map_err(IedError::Invalid)?
                    {
                        if session
                            .termination
                            .is_some_and(|previous| previous != result)
                        {
                            return Err(IedError::Invalid("conflicting control termination"));
                        }
                        session.termination = Some(result);
                        if matches!(self.phase, Phase::Termination) {
                            self.complete(client)
                        } else {
                            Ok(ControlStepEvent::Progress)
                        }
                    } else {
                        Ok(ControlStepEvent::InformationReport(report))
                    }
                }
                MmsClientEvent::Read { invoke_id, results }
                    if invoke_id == self.invoke_id && matches!(self.phase, Phase::Selection) =>
                {
                    match results.as_slice() {
                        [ReadResult::Success(OwnedData::VisibleString(v))]
                            if !v.is_empty() && v.len() <= 129 =>
                        {
                            self.complete(client)
                        }
                        [ReadResult::Failure(code)] => Err(IedError::Access(*code)),
                        _ => Err(IedError::Invalid("SBO selection refused")),
                    }
                }
                MmsClientEvent::Service {
                    invoke_id,
                    result: ServiceResult::VariableAttributes(value),
                } if invoke_id == self.invoke_id && matches!(self.phase, Phase::Metadata) => {
                    self.queue_write(client, &value.description)?;
                    Ok(ControlStepEvent::Progress)
                }
                MmsClientEvent::Write { invoke_id, results }
                    if invoke_id == self.invoke_id && matches!(self.phase, Phase::Write) =>
                {
                    match results.as_slice() {
                        [WriteResult::Success] => self.complete(client),
                        [WriteResult::Failure(code)] => Err(IedError::Access(*code)),
                        _ => Err(IedError::Invalid("unexpected control write count")),
                    }
                }
                MmsClientEvent::Negative { invoke_id, result }
                    if invoke_id == self.invoke_id && !matches!(self.phase, Phase::Termination) =>
                {
                    Err(IedError::Negative(result))
                }
                _ => Err(IedError::Invalid("unexpected control step response")),
            }
        })();
        if outcome.is_err() {
            client.disconnect();
            self.terminal = true;
            self.command = None;
        }
        outcome
    }
}
