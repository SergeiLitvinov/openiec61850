//! Original-association schema observation bracketed by the shared SCL preflight.
use super::{SclReportInputs, SclReportPreflight, SclReportPreflightEvent};
use crate::ied::schema_snapshot::types::ColumnSchemas;
use crate::ied::scl_values::{
    ProjectionDiagnostic as D, ProjectionReason as R, ProjectionStage as Stage,
};
use crate::{
    client::{MmsClientEvent, MmsClientState, ServiceResult},
    ied::{
        ClientIdentity, IedClient,
        blocking::IedError,
        scl_values::{InputProjectionLimits, InputValueProjection},
    },
    variable_access::information_report::OwnedInformationReport,
    variable_access::type_description::TypeDescription,
};
use alloc::string::String;
use openiec61850_platform::{ByteStream, OperationContext};
enum Phase<E> {
    Before(SclReportPreflight<E>),
    Types,
    After(SclReportPreflight<E>),
    Terminal,
}
/// One bounded schema observation turn; reports are forwarded without extending the deadline.
pub enum SclInputProjectionEvent {
    /// Transport cannot advance now.
    WouldBlock,
    /// Transport or one acknowledged metadata read advanced.
    Progress,
    /// Unsolicited report for the installed bounded handler.
    InformationReport(OwnedInformationReport),
    /// All metadata admitted and the exact typed projection compiled, emitted once.
    Complete(InputValueProjection),
}
#[cfg(feature = "std")]
mod hosted;
/// Original-client schema observation. Drive exclusively, abandon unfinished state before Drop.
/// No reconnect, reservation or mutation. ConfRev/membership checks bracket two type passes;
/// these observations are not a remote engineering lock or proof of an atomic snapshot.
pub struct SclInputProjectionSnapshot<E> {
    identity: ClientIdentity<()>,
    association: ClientIdentity<()>,
    plan: SclReportInputs,
    phase: Phase<E>,
    deadline: u64,
    limits: InputProjectionLimits,
    column_types: Option<ColumnSchemas>,
    invoke_id: u32,
    diagnostic: Option<D>,
    stage: Stage,
    report_id: Option<String>,
}
impl SclReportInputs {
    /// Observe exact live column schemas and compile automatic named/array extraction.
    /// First/final shared preflight verifies ConfRev and logical ordered membership, including
    /// named-parent AlternateAccess representations. All queries share the original deadline.
    /// # Errors
    /// Invalid quotas, wrong/busy client or first-request admission failure.
    pub fn begin_value_projection<S: ByteStream>(
        &self,
        client: &mut IedClient<S>,
        limits: InputProjectionLimits,
        deadline: u64,
    ) -> Result<SclInputProjectionSnapshot<S::Error>, IedError<S::Error>> {
        self.begin_projection(client, limits, deadline, None)
    }
    /// Observe actual RCB.DatSet/RptID and ConfRev/membership before and after all type reads,
    /// then compile the same typed projection. Exact report identity is explicit, never guessed.
    /// No ownership/configuration writes or remote engineering lock. One original deadline.
    /// # Errors
    /// Same source/schema/resource/transport/stop failures as begin_value_projection, plus
    /// invalid expected identity or observed DatSet/RptID mismatch. No partial result escapes.
    pub fn begin_report_binding_projection<S: ByteStream>(
        &self,
        client: &mut IedClient<S>,
        report_id: &str,
        limits: InputProjectionLimits,
        deadline: u64,
    ) -> Result<SclInputProjectionSnapshot<S::Error>, IedError<S::Error>> {
        self.begin_projection(client, limits, deadline, Some(report_id))
    }
    fn begin_projection<S: ByteStream>(
        &self,
        client: &mut IedClient<S>,
        limits: InputProjectionLimits,
        deadline: u64,
        report_id: Option<&str>,
    ) -> Result<SclInputProjectionSnapshot<S::Error>, IedError<S::Error>> {
        if self.members.len() > limits.max_members
            || self.inputs.len() > limits.max_inputs
            || limits.validate().is_err()
        {
            return Err(IedError::Invalid("SCL projection snapshot limits"));
        }
        let before = match report_id {
            Some(id) => self.begin_binding_preflight(client, id, deadline)?,
            None => self.begin_preflight(client, deadline)?,
        };
        Ok(SclInputProjectionSnapshot {
            identity: client.control_identity.clone(),
            association: client.client.identity.clone(),
            plan: self.clone(),
            phase: Phase::Before(before),
            deadline,
            limits,
            column_types: None,
            invoke_id: 0,
            diagnostic: None,
            stage: Stage::RevisionBefore,
            report_id: report_id.map(String::from),
        })
    }
}
impl<E> SclInputProjectionSnapshot<E> {
    /// Current observation stage; detailed refusal stage is retained in diagnostic().
    pub fn stage(&self) -> Stage {
        match &self.phase {
            Phase::Before(operation) => operation.stage(),
            Phase::After(operation) => preflight_stage(operation.stage(), true),
            Phase::Types => self
                .column_types
                .as_ref()
                .map_or(Stage::MemberType, ColumnSchemas::stage),
            Phase::Terminal => self.stage,
        }
    }
    /// Last typed refusal; retained after partial schemas are discarded. A resumed valid poll
    /// clears a non-terminal foreign-client diagnostic. No diagnostic grants schema authority.
    pub fn diagnostic(&self) -> Option<&D> {
        self.diagnostic.as_ref()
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
    /// Abandon unfinished state only on its original client; no remote cleanup/replay.
    /// # Errors
    /// Foreign client, which is left unchanged.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !self.owns(client) {
            return Err("different SCL projection client");
        }
        if !matches!(self.phase, Phase::Terminal) {
            client.disconnect();
            self.discard();
        }
        Ok(())
    }
    fn discard(&mut self) {
        self.phase = Phase::Terminal;
        self.column_types = None;
    }
    fn queue_type<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), IedError<E>> {
        let types = self
            .column_types
            .as_ref()
            .ok_or(IedError::Invalid("missing SCL column observer"))?;
        self.stage = types.stage();
        let name = types
            .name()
            .ok_or(IedError::Invalid("SCL projection member cursor"))?;
        self.invoke_id =
            client
                .mms_mut()
                .variable_attributes(name, self.limits.types, self.deadline)?;
        Ok(())
    }
    /// One original-client poll and at most one following query admission.
    /// Completed mismatch/type/resource failures preserve Ready; pending/transport/stop dispose.
    /// # Errors
    /// Wrong/completed state, metadata/schema, access, resource, transport or stop failure.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<SclInputProjectionEvent, IedError<E>> {
        if matches!(self.phase, Phase::Terminal) {
            if self.diagnostic.is_none() {
                self.diagnostic = Some(D::new(
                    Stage::Admission,
                    R::InvalidState,
                    "wrong or completed SCL projection snapshot",
                ));
            }
            return Err(IedError::Invalid(
                "wrong or completed SCL projection snapshot",
            ));
        }
        if !self.owns(client) {
            return Err(self.record(D::new(
                Stage::Admission,
                R::ForeignClient,
                "wrong or completed SCL projection snapshot",
            )));
        }
        self.diagnostic = None;
        let context = context.with_deadline(self.deadline);
        let outcome = self.advance(client, context, now);
        if let Err(error) = &outcome {
            if self.diagnostic.is_none() {
                let mut diagnostic = D::from_error(self.stage, error);
                if matches!(self.stage, Stage::MemberType | Stage::MemberTypeAfter)
                    && let Some(member) = self.column_types.as_ref().and_then(ColumnSchemas::member)
                {
                    diagnostic = diagnostic.at_member(member);
                }
                self.diagnostic = Some(diagnostic);
            }
            if matches!(outcome, Err(IedError::Client(_)))
                || client.state() != MmsClientState::Ready
            {
                client.disconnect();
            }
            self.discard();
        }
        outcome
    }
    fn accept_type(&mut self, description: &TypeDescription) -> Result<(), IedError<E>> {
        let plan = &self.plan;
        let result = self
            .column_types
            .as_mut()
            .ok_or(IedError::Invalid("missing SCL column observer"))?
            .accept(description, |member, count| {
                check_indexed_inputs(plan, member, count)
            });
        result.map_err(|d| self.record(d))
    }
    fn complete_projection(
        &mut self,
        binding: Option<crate::ied::scl_values::ObservedReportBinding>,
        context: OperationContext<'_>,
    ) -> Result<SclInputProjectionEvent, IedError<E>> {
        self.stage = Stage::Compile;
        if self.report_id.is_some() && binding.is_none() {
            return Err(self.record(D::new(
                Stage::Compile,
                R::Internal,
                "SCL report binding observation missing",
            )));
        }
        let schemas = self
            .column_types
            .as_ref()
            .ok_or(IedError::Invalid("missing checked SCL schemas"))?
            .schemas();
        let mut projection =
            InputValueProjection::new_detailed(&self.plan.inputs, schemas, self.limits)
                .map_err(|d| self.record(d))?;
        context
            .checkpoint()
            .map_err(crate::client::MmsClientError::Stopped)?;
        projection.admit(crate::ied::scl_values::InputProjectionAdmission::new(
            self.identity.clone(),
            self.association.clone(),
            &self.plan,
            binding,
        ));
        self.discard();
        Ok(SclInputProjectionEvent::Complete(projection))
    }
    fn advance<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<SclInputProjectionEvent, IedError<E>> {
        let after = matches!(self.phase, Phase::After(_));
        if let Phase::Before(operation) | Phase::After(operation) = &mut self.phase {
            self.stage = preflight_stage(operation.stage(), after);
            let event = match operation.poll(client, context, now) {
                Ok(event) => event,
                Err(error) => {
                    self.diagnostic = operation.diagnostic().cloned().map(|mut diagnostic| {
                        diagnostic.stage = preflight_stage(diagnostic.stage, after);
                        diagnostic
                    });
                    return Err(error);
                }
            };
            match event {
                SclReportPreflightEvent::WouldBlock => {
                    return Ok(SclInputProjectionEvent::WouldBlock);
                }
                SclReportPreflightEvent::Progress => return Ok(SclInputProjectionEvent::Progress),
                SclReportPreflightEvent::InformationReport(report) => {
                    return Ok(SclInputProjectionEvent::InformationReport(report));
                }
                SclReportPreflightEvent::Complete(()) => {
                    let members = operation
                        .take_members()
                        .ok_or(IedError::Invalid("SCL projection missing checked members"))?;
                    if after {
                        let binding = operation.take_binding();
                        return self.complete_projection(binding, context);
                    }
                    self.column_types = Some(
                        ColumnSchemas::new(
                            &members,
                            self.limits.types,
                            self.limits.max_schema_octets,
                        )
                        .map_err(|d| self.record(d))?,
                    );
                    self.stage = Stage::MemberType;
                    self.phase = Phase::Types;
                    self.queue_type(client)?;
                    return Ok(SclInputProjectionEvent::Progress);
                }
            }
        }
        self.stage = self
            .column_types
            .as_ref()
            .map_or(Stage::MemberType, ColumnSchemas::stage);
        let event = client.poll(context, now)?;
        context
            .checkpoint()
            .map_err(crate::client::MmsClientError::Stopped)?;
        match event {
            MmsClientEvent::WouldBlock => return Ok(SclInputProjectionEvent::WouldBlock),
            MmsClientEvent::Progress => return Ok(SclInputProjectionEvent::Progress),
            MmsClientEvent::InformationReport(report) => {
                return Ok(SclInputProjectionEvent::InformationReport(report));
            }
            MmsClientEvent::Negative { invoke_id, result } if invoke_id == self.invoke_id => {
                return Err(IedError::Negative(result));
            }
            MmsClientEvent::Service {
                invoke_id,
                result: ServiceResult::VariableAttributes(attributes),
            } if invoke_id == self.invoke_id => {
                self.accept_type(&attributes.description)?;
            }
            _ => {
                client.disconnect();
                return Err(self.record(D::new(
                    self.stage,
                    R::Protocol,
                    "unexpected SCL projection type response",
                )));
            }
        }
        if self
            .column_types
            .as_ref()
            .is_some_and(ColumnSchemas::is_complete)
        {
            self.stage = Stage::RevisionAfter;
            let after = match self.report_id.as_deref() {
                Some(id) => self
                    .plan
                    .begin_binding_preflight(client, id, self.deadline)?,
                None => self.plan.begin_preflight(client, self.deadline)?,
            };
            self.phase = Phase::After(after);
        } else {
            self.queue_type(client)?;
        }
        Ok(SclInputProjectionEvent::Progress)
    }
}

fn preflight_stage(stage: Stage, after: bool) -> Stage {
    if !after {
        return stage;
    }
    match stage {
        Stage::RevisionBefore => Stage::RevisionAfter,
        Stage::MembersBefore => Stage::MembersAfter,
        Stage::RevisionBeforeAgain => Stage::RevisionAfterAgain,
        Stage::DataSetBefore => Stage::DataSetAfter,
        Stage::ReportIdBefore => Stage::ReportIdAfter,
        other => other,
    }
}

fn check_indexed_inputs(
    plan: &SclReportInputs,
    member: usize,
    indexed_count: Option<u32>,
) -> Result<(), D> {
    for (index, input) in plan
        .inputs
        .iter()
        .enumerate()
        .filter(|(_, input)| input.member == member)
    {
        if let Some(expected) = input.indexed_array_count
            && indexed_count != Some(expected)
        {
            let mut d = D::new(
                Stage::MemberType,
                R::ArrayCardinality,
                "SCL indexed source cardinality mismatch",
            )
            .at_input(index, member);
            d.detail.expected_count = Some(expected as usize);
            d.detail.observed_count = indexed_count.map(|n| n as usize);
            return Err(d);
        }
    }
    Ok(())
}
