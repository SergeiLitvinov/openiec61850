//! Owned online control metadata lookup; no command is issued or replayed.
use super::{
    ByteStream, ControlContinuation, ControlModel, DataReference, IedError, MmsClientEvent,
    OperationContext, OwnedData, OwnedInformationReport, ServiceResult, TypeLimits,
};
use crate::ied::ClientIdentity as Arc;
use crate::{client::MmsClientState, ied::IedClient, runner::ReadResult};
use alloc::format;
use alloc::string::String;
use core::marker::PhantomData;

/// One bounded metadata lookup turn.
pub enum ControlOpenEvent {
    /// No transport progress.
    WouldBlock,
    /// Transport or the next metadata request advanced.
    Progress,
    /// Route an unrelated report to the application.
    InformationReport(OwnedInformationReport),
    /// Exclusively owned session; resume using the existing control API.
    Complete(ControlContinuation),
}
/// Original-client, original-deadline control lookup. Abandon before dropping an
/// unfinished lookup, or destroy its client. Drop itself performs no I/O.
pub struct ControlOpenContinuation<E> {
    identity: Arc<()>,
    reference: String,
    oper: DataReference,
    model: Option<ControlModel>,
    initial_id: u32,
    invoke_id: u32,
    deadline: u64,
    terminal: bool,
    error: PhantomData<E>,
}
impl<S: ByteStream> IedClient<S> {
    /// Queue ctlModel Read without I/O, then read Oper metadata through polling.
    /// Completion reserves this client for the returned move-only control session.
    /// No Select, Operate, Cancel, automatic retry or command number consumption.
    /// # Errors
    /// Invalid reference, busy/suspended client or exhausted command-number budget.
    pub fn begin_control_open(
        &mut self,
        reference: &str,
        deadline: u64,
    ) -> Result<ControlOpenContinuation<S::Error>, IedError<S::Error>> {
        if self.control_suspended || self.state() != MmsClientState::Ready {
            return Err(IedError::Invalid("busy control client"));
        }
        if self.control_number > 255 {
            return Err(IedError::Invalid(
                "control-number budget exhausted for this association",
            ));
        }
        let oper = DataReference::parse(
            &format!("{reference}.Oper"),
            crate::data_reference::FunctionalConstraint::CONTROL,
            256,
        )
        .map_err(|_| IedError::Invalid("invalid control reference"))?;
        let model_ref = DataReference::parse(
            &format!("{reference}.ctlModel"),
            crate::data_reference::FunctionalConstraint::CONFIGURATION,
            256,
        )
        .map_err(|_| IedError::Invalid("invalid control reference"))?;
        let id = self.read_value(&model_ref, deadline)?;
        Ok(ControlOpenContinuation {
            identity: self.control_identity.clone(),
            reference: reference.into(),
            oper,
            model: None,
            initial_id: id,
            invoke_id: id,
            deadline,
            terminal: false,
            error: PhantomData,
        })
    }
}
impl<E> ControlOpenContinuation<E> {
    /// Original Read ID, unchanged by the metadata request.
    pub fn initial_invoke_id(&self) -> u32 {
        self.initial_id
    }
    /// Dispose unfinished original transport; terminal abandonment is a no-op.
    /// # Errors
    /// Wrong client; neither association is changed.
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
        }
        Ok(())
    }
    /// One transport turn and at most one queued metadata request.
    /// Peer refusal or unsupported model preserves a Ready association. Unexpected
    /// events, cancellation, deadline or transport failure dispose it. Complete once.
    /// # Errors
    /// Wrong/terminal client, unsupported model, metadata failure or stop.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<ControlOpenEvent, IedError<E>> {
        if self.terminal || !Arc::ptr_eq(&self.identity, &client.control_identity) {
            return Err(IedError::Invalid("wrong or completed control lookup"));
        }
        let context = context.with_deadline(self.deadline);
        let outcome = (|| {
            let event = client.poll(context, now)?;
            context
                .checkpoint()
                .map_err(crate::client::MmsClientError::Stopped)?;
            match event {
                MmsClientEvent::WouldBlock => Ok(ControlOpenEvent::WouldBlock),
                MmsClientEvent::Progress => Ok(ControlOpenEvent::Progress),
                MmsClientEvent::InformationReport(report) => {
                    Ok(ControlOpenEvent::InformationReport(report))
                }
                MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                    Err(IedError::Negative(result))
                }
                MmsClientEvent::Read { invoke_id, results }
                    if invoke_id == self.invoke_id && self.model.is_none() =>
                {
                    let model = match results.as_slice() {
                        [ReadResult::Success(OwnedData::Integer(value))] => {
                            ControlModel::from_wire(*value).map_err(|_| {
                                IedError::Invalid("unsupported or status-only control model")
                            })?
                        }
                        [ReadResult::Failure(code)] => return Err(IedError::Access(*code)),
                        _ => {
                            return Err(IedError::Invalid(
                                "unsupported or status-only control model",
                            ));
                        }
                    };
                    self.invoke_id = client.mms_mut().variable_attributes(
                        self.oper.object_name(),
                        TypeLimits::default(),
                        self.deadline,
                    )?;
                    self.model = Some(model);
                    Ok(ControlOpenEvent::Progress)
                }
                MmsClientEvent::Service {
                    invoke_id,
                    result: ServiceResult::VariableAttributes(value),
                } if invoke_id == self.invoke_id && self.model.is_some() => {
                    if client.mms_mut().information_report_limits().is_none() {
                        client.mms_mut().enable_information_reports(crate::variable_access::information_report::InformationReportLimits::default())?;
                    }
                    let state = ControlContinuation {
                        identity: self.identity.clone(),
                        reference: self.reference.clone(),
                        oper: self.oper.clone(),
                        schema: value.description,
                        model: self
                            .model
                            .ok_or(IedError::Invalid("missing control model"))?,
                        number: client.control_number,
                        selection: None,
                        outstanding: false,
                        origin: None,
                        termination: None,
                        active_key: None,
                        scheduled: false,
                        transferred: false,
                    };
                    client.control_suspended = true;
                    self.terminal = true;
                    Ok(ControlOpenEvent::Complete(state))
                }
                _ => {
                    client.disconnect();
                    Err(IedError::Invalid("unexpected control lookup response"))
                }
            }
        })();
        if outcome.is_err() {
            if matches!(outcome, Err(IedError::Client(_)))
                || client.state() != MmsClientState::Ready
            {
                client.disconnect();
            }
            self.terminal = true;
        }
        outcome
    }
}
