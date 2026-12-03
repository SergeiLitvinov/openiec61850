//! One association-bound read-only preflight, shared by polling and hosted adapters.
use super::{SclReportInputs, SclReportReference};
use crate::ied::scl_values::ObservedReportBinding;
use crate::ied::scl_values::{
    ProjectionDiagnostic as D, ProjectionReason as R, ProjectionStage as Stage,
};
use crate::{
    client::{
        DataSetAttributes, MmsClientEvent, MmsClientState, ServiceResult,
        rcb::{UrcbAttribute, UrcbValue},
    },
    ied::{ClientIdentity, IedClient, blocking::IedError, brcb::BrcbAttribute},
    variable_access::information_report::OwnedInformationReport,
};
use alloc::string::String;
use core::marker::PhantomData;
mod attributes;
use openiec61850_platform::{ByteStream, OperationContext};

/// One bounded transport turn; reports preserve the original deadline.
pub enum SclReportPreflightEvent {
    /// Transport cannot advance now.
    WouldBlock,
    /// Transport or one metadata read advanced.
    Progress,
    /// Unsolicited report for the application's bounded handler.
    InformationReport(OwnedInformationReport),
    /// Both revision reads and complete ordered membership matched, emitted once.
    Complete(()),
}
#[derive(Clone, Copy)]
enum Phase {
    Revision,
    DataSet,
    ReportId,
    Members,
    RevisionAgain,
    Terminal,
}
/// Owned read-only preflight. Drive exclusively on the original client.
/// Abandon before dropping unfinished state, or destroy the client; Drop performs no I/O.
/// Completion is an observation, not a remote lock or atomic configuration snapshot.
pub struct SclReportPreflight<E> {
    plan: SclReportInputs,
    identity: ClientIdentity<()>,
    association: ClientIdentity<()>,
    diagnostic: Option<D>,
    phase: Phase,
    deadline: u64,
    invoke_id: u32,
    error: PhantomData<E>,
    members: Option<DataSetAttributes>,
    expected_report_id: Option<String>,
    observed_data_set: Option<String>,
    binding: Option<ObservedReportBinding>,
}
impl SclReportInputs {
    /// Queue the first ConfRev read without transport I/O. No ownership mutation is made.
    /// Drive this operation exclusively to completion, then begin the explicit report lifecycle.
    /// # Errors
    /// Busy/suspended client, invalid state, encoding or request admission failure.
    pub fn begin_preflight<S: ByteStream>(
        &self,
        client: &mut IedClient<S>,
        deadline: u64,
    ) -> Result<SclReportPreflight<S::Error>, IedError<S::Error>> {
        if client.has_suspended_control() || client.state() != MmsClientState::Ready {
            return Err(IedError::Invalid(
                "SCL report preflight requires a ready exclusive client",
            ));
        }
        let invoke_id = self.queue_revision(client, deadline)?;
        Ok(SclReportPreflight {
            plan: self.clone(),
            identity: client.control_identity.clone(),
            association: client.client.identity.clone(),
            diagnostic: None,
            phase: Phase::Revision,
            deadline,
            invoke_id,
            error: PhantomData,
            members: None,
            expected_report_id: None,
            observed_data_set: None,
            binding: None,
        })
    }
    /// Queue read-only binding preflight: ConfRev, current DatSet/RptID, ordered members,
    /// repeated ConfRev. Identities must match exactly; no RCB writes/reservation are made.
    /// # Errors
    /// Invalid bounded report identity, busy/not-Ready client or request admission failure.
    pub fn begin_binding_preflight<S: ByteStream>(
        &self,
        client: &mut IedClient<S>,
        report_id: &str,
        deadline: u64,
    ) -> Result<SclReportPreflight<S::Error>, IedError<S::Error>> {
        validate_report_id(report_id).map_err(IedError::Invalid)?;
        if self.data_set().len() > 129 {
            return Err(IedError::Invalid("SCL report binding identity limits"));
        }
        let mut operation = self.begin_preflight(client, deadline)?;
        operation.expected_report_id = Some(report_id.into());
        Ok(operation)
    }
    fn queue_revision<S: ByteStream>(
        &self,
        client: &mut IedClient<S>,
        deadline: u64,
    ) -> Result<u32, IedError<S::Error>> {
        self.queue_attribute(client, UrcbAttribute::ConfigurationRevision, deadline)
    }
    fn queue_attribute<S: ByteStream>(
        &self,
        client: &mut IedClient<S>,
        attribute: UrcbAttribute,
        deadline: u64,
    ) -> Result<u32, IedError<S::Error>> {
        match &self.reference {
            SclReportReference::Unbuffered(reference) => {
                Ok(client.mms_mut().read_urcb(reference, attribute, deadline)?)
            }
            SclReportReference::Buffered(reference) => {
                client.begin_brcb_read(reference, BrcbAttribute::Common(attribute), deadline)
            }
        }
    }
    fn check_members(&self, attributes: &DataSetAttributes, stage: Stage) -> Result<(), D> {
        crate::ied::scl_members::check_members(
            &self.members,
            attributes,
            stage,
            "live report data set differs from SCL",
        )
    }
}
impl<E> SclReportPreflight<E> {
    /// Last typed refusal, including terminal failures; None after successful progress/completion.
    pub fn diagnostic(&self) -> Option<&D> {
        self.diagnostic.as_ref()
    }
    pub(super) fn stage(&self) -> Stage {
        match self.phase {
            Phase::Revision => Stage::RevisionBefore,
            Phase::DataSet => Stage::DataSetBefore,
            Phase::ReportId => Stage::ReportIdBefore,
            Phase::Members => Stage::MembersBefore,
            Phase::RevisionAgain => Stage::RevisionBeforeAgain,
            Phase::Terminal => Stage::Admission,
        }
    }
    fn record(&mut self, diagnostic: D) -> IedError<E> {
        let message = diagnostic.message;
        self.diagnostic = Some(diagnostic);
        IedError::Invalid(message)
    }
    fn owns<S: ByteStream<Error = E>>(&self, client: &IedClient<S>) -> bool {
        ClientIdentity::ptr_eq(&self.identity, &client.control_identity)
            && ClientIdentity::ptr_eq(&self.association, &client.client.identity)
    }

    /// Abandon only the original unfinished client; wrong client is unchanged.
    /// # Errors
    /// The supplied client does not own this operation.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !self.owns(client) {
            return Err("different SCL preflight client");
        }
        if !matches!(self.phase, Phase::Terminal) {
            client.disconnect();
            self.phase = Phase::Terminal;
            self.members = None;
            self.observed_data_set = None;
            self.binding = None;
        }
        Ok(())
    }
    /// Poll once, admitting at most one next read, using the fixed original deadline.
    /// Complete negative/mismatch responses preserve a Ready association. Uncorrelated
    /// responses, transport errors, cancellation or pending-request failures disconnect.
    /// # Errors
    /// Wrong/completed operation, metadata mismatch, access/refusal, transport or stop.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<SclReportPreflightEvent, IedError<E>> {
        if matches!(self.phase, Phase::Terminal) {
            if self.diagnostic.is_none() {
                self.diagnostic = Some(D::new(
                    Stage::Admission,
                    R::InvalidState,
                    "wrong or completed SCL preflight",
                ));
            }
            return Err(IedError::Invalid("wrong or completed SCL preflight"));
        }
        if !self.owns(client) {
            return Err(self.record(D::new(
                Stage::Admission,
                R::ForeignClient,
                "wrong or completed SCL preflight",
            )));
        }
        self.diagnostic = None;
        let context = context.with_deadline(self.deadline);
        let result = (|| {
            let event = client.poll(context, now)?;
            context
                .checkpoint()
                .map_err(crate::client::MmsClientError::Stopped)?;
            match event {
                MmsClientEvent::WouldBlock => return Ok(SclReportPreflightEvent::WouldBlock),
                MmsClientEvent::Progress => return Ok(SclReportPreflightEvent::Progress),
                MmsClientEvent::InformationReport(report) => {
                    return Ok(SclReportPreflightEvent::InformationReport(report));
                }
                MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                    return Err(IedError::Negative(result));
                }
                other => self.accept(client, other)?,
            }
            self.queue_next(client)?;
            if matches!(self.phase, Phase::Terminal) {
                return Ok(SclReportPreflightEvent::Complete(()));
            }

            Ok(SclReportPreflightEvent::Progress)
        })();
        if let Err(error) = &result {
            if self.diagnostic.is_none() {
                self.diagnostic = Some(D::from_error(self.stage(), error));
            }
            self.members = None;
            self.observed_data_set = None;
            self.binding = None;
            if matches!(result, Err(IedError::Client(_))) || client.state() != MmsClientState::Ready
            {
                client.disconnect();
            }
            self.phase = Phase::Terminal;
        }
        result
    }
    fn queue_next<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), IedError<E>> {
        self.phase = match self.phase {
            Phase::Revision if self.expected_report_id.is_some() => Phase::DataSet,
            Phase::Revision | Phase::ReportId => Phase::Members,
            Phase::DataSet => Phase::ReportId,
            Phase::Members => Phase::RevisionAgain,
            Phase::RevisionAgain => Phase::Terminal,
            Phase::Terminal => return Err(IedError::Invalid("completed SCL preflight")),
        };
        self.invoke_id = match self.phase {
            Phase::Members => client.data_set_directory(&self.plan.data_set, self.deadline)?,
            Phase::DataSet => {
                self.plan
                    .queue_attribute(client, UrcbAttribute::DataSet, self.deadline)?
            }
            Phase::ReportId => {
                self.plan
                    .queue_attribute(client, UrcbAttribute::ReportId, self.deadline)?
            }
            Phase::RevisionAgain => self.plan.queue_revision(client, self.deadline)?,
            Phase::Terminal => return Ok(()),
            Phase::Revision => return Err(IedError::Invalid("SCL preflight phase")),
        };
        Ok(())
    }
    fn accept<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        event: MmsClientEvent,
    ) -> Result<(), IedError<E>> {
        if matches!(self.phase, Phase::Members) {
            match event {
                MmsClientEvent::Service {
                    invoke_id,
                    result: ServiceResult::DataSetAttributes(attributes),
                } if invoke_id == self.invoke_id => {
                    self.plan
                        .check_members(&attributes, self.stage())
                        .map_err(|diagnostic| self.record(diagnostic))?;
                    self.members = Some(attributes);
                    return Ok(());
                }
                _ => {}
            }
        } else {
            return self.accept_attribute(client, event);
        }
        client.disconnect();
        Err(self.record(D::new(
            self.stage(),
            R::Protocol,
            "unexpected SCL member response",
        )))
    }
}
impl<E> SclReportPreflight<E> {
    /// Actual identities from a successful binding preflight; absent in ordinary preflight.
    pub fn report_binding(&self) -> Option<&ObservedReportBinding> {
        if matches!(self.phase, Phase::Terminal) && self.diagnostic.is_none() {
            self.binding.as_ref()
        } else {
            None
        }
    }
    pub(super) fn take_binding(&mut self) -> Option<ObservedReportBinding> {
        if matches!(self.phase, Phase::Terminal) && self.diagnostic.is_none() {
            self.binding.take()
        } else {
            None
        }
    }
    pub(super) fn take_members(&mut self) -> Option<DataSetAttributes> {
        if matches!(self.phase, Phase::Terminal) {
            self.members.take()
        } else {
            None
        }
    }
}

pub(super) fn validate_report_id(report_id: &str) -> Result<(), &'static str> {
    if report_id.is_empty()
        || report_id.len() > 129
        || !report_id.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        return Err("SCL report binding identity limits");
    }
    Ok(())
}
