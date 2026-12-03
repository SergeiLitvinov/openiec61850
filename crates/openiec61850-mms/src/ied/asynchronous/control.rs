//! Explicit control futures preserve original ownership and first termination diagnostics.
use super::{
    AsyncIedClient, IedError, IedWake, MmsClientError,
    compound::{Continuation, Step},
};
use crate::ied::{
    IedClient,
    control::{
        CommandTermination, ControlAction, ControlCommand, ControlContinuation,
        ControlOpenContinuation, ControlOpenEvent, ControlStepContinuation, ControlStepEvent,
    },
};
use openiec61850_platform::{ByteStream, OperationContext};

/// Local outcome of one explicit asynchronous action, not the whole scheduled control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncControlOutcome {
    /// Admitted original action remains active.
    InProgress,
    /// This action acknowledged/completed; renewed session may still have a pending outcome.
    Complete,
    /// Original polling action failed; diagnostics do not establish peer rollback.
    Failed,
    /// Unfinished future explicitly dropped/abandoned on the original client.
    Abandoned,
}
/// Detached scalar evidence, retained after Future error/Drop; not transferable session ownership.
#[derive(Clone, Copy, Debug)]
pub struct AsyncControlRecovery {
    /// Explicit action; no implicit Select/Operate/Cancel chaining.
    pub action: ControlAction,
    /// First original request ID, zero for a termination-only wait.
    pub initial_invoke_id: u32,
    /// Fixed original deadline.
    pub deadline_ms: u64,
    /// First observed correlated enhanced diagnostic, including an early report.
    pub termination: Option<CommandTermination>,
    /// Local action outcome; Complete does not resolve a normal scheduled command.
    pub outcome: AsyncControlOutcome,
}
impl<S: ByteStream> Continuation<S> for ControlOpenContinuation<S::Error> {
    type Output = ControlContinuation;
    fn advance(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
    ) -> Result<Step<Self::Output>, IedError<S::Error>> {
        Ok(match self.poll(client, context, context.now_ms())? {
            ControlOpenEvent::WouldBlock => Step::Pending,
            ControlOpenEvent::Progress => Step::Progress,
            ControlOpenEvent::InformationReport(report) => Step::Report(report),
            ControlOpenEvent::Complete(session) => Step::Complete(session),
        })
    }
    fn abandon(&mut self, client: &mut IedClient<S>) -> Result<(), &'static str> {
        self.abandon(client)
    }
}
struct Control<'a, E> {
    operation: ControlStepContinuation<E>,
    receipt: &'a mut Option<AsyncControlRecovery>,
    deadline: u64,
}
impl<E> Control<'_, E> {
    fn record(&mut self, outcome: AsyncControlOutcome) {
        *self.receipt = Some(AsyncControlRecovery {
            action: self.operation.action(),
            initial_invoke_id: self.operation.initial_invoke_id(),
            deadline_ms: self.deadline,
            termination: self
                .receipt
                .as_ref()
                .and_then(|r| r.termination)
                .or(self.operation.termination()),
            outcome,
        });
    }
}
impl<S: ByteStream> Continuation<S> for Control<'_, S::Error> {
    type Output = (ControlContinuation, Option<CommandTermination>);
    fn advance(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
    ) -> Result<Step<Self::Output>, IedError<S::Error>> {
        let result = self.operation.poll(client, context, context.now_ms());
        self.record(match &result {
            Ok(ControlStepEvent::Complete { .. }) => AsyncControlOutcome::Complete,
            Ok(_) => AsyncControlOutcome::InProgress,
            Err(_) => AsyncControlOutcome::Failed,
        });
        if let Ok(ControlStepEvent::Complete {
            termination: Some(value),
            ..
        }) = &result
            && let Some(receipt) = self.receipt.as_mut()
        {
            receipt.termination = receipt.termination.or(Some(*value));
        }
        Ok(match result? {
            ControlStepEvent::WouldBlock => Step::Pending,
            ControlStepEvent::Progress => Step::Progress,
            ControlStepEvent::InformationReport(report) => Step::Report(report),
            ControlStepEvent::Complete {
                session,
                termination,
            } => Step::Complete((session, termination)),
        })
    }
    fn abandon(&mut self, client: &mut IedClient<S>) -> Result<(), &'static str> {
        let result = self.operation.abandon(client);
        self.record(AsyncControlOutcome::Abandoned);
        result
    }
}
impl<S: ByteStream, W: IedWake<S>> AsyncIedClient<'_, S, W> {
    /// Read original online ctlModel/Oper metadata and return an exclusive move-only session.
    /// No command is issued; Drop after admission abandons original transport.
    /// # Errors
    /// Reference/model/schema, busy/suspended client, peer/transport or operation stop.
    pub async fn control_open(
        &mut self,
        reference: &str,
        context: OperationContext<'_>,
    ) -> Result<ControlContinuation, IedError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = self
            .client
            .begin_control_open(reference, context.deadline_ms())?;
        self.compound(operation, context).await
    }
    /// Drive one explicit Select/Operate/Cancel/WaitTermination on the original control session.
    /// Input is copied by the polling engine; success returns renewed ownership. Admission
    /// refusal preserves the token. Complete means this action only: normal scheduled outcomes
    /// require independent reconciliation; enhanced outcomes require explicit termination wait.
    /// Receipt is retained after error/Drop, including the first early diagnostic. Unpolled
    /// futures leave it untouched; first poll clears it, and refusal leaves None.
    /// Drop/cancel abandons transport, without remote rollback, automatic command chaining/replay.
    /// # Errors
    /// Source/model/state, immutable command/schema, peer refusal, report/conflict or stop.
    pub async fn control_step(
        &mut self,
        session: &mut ControlContinuation,
        action: ControlAction,
        command: Option<&ControlCommand<'_>>,
        receipt: &mut Option<AsyncControlRecovery>,
        context: OperationContext<'_>,
    ) -> Result<(ControlContinuation, Option<CommandTermination>), IedError<S::Error>> {
        *receipt = None;
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let operation = session.begin_step(self.client, action, command, context.deadline_ms())?;
        let mut control = Control {
            operation,
            receipt,
            deadline: context.deadline_ms(),
        };
        control.record(AsyncControlOutcome::InProgress);
        self.compound(control, context).await
    }
}
