//! Caller-owned control collection, per-member wire results and bounded fair device work.
use super::{
    BorrowedAccessResult, BorrowedData, CallerControlOperation, CallerMmsControlService,
    CallerMmsModel, CallerMmsReportAssociation, ControlDispatch, ControlInformationToken,
    ControlOutcome, ControlServiceError, ControlServicePolicy, ObjectName, VariableAccessLimits,
    WriteResult,
};
use crate::runner::{BorrowedMmsRequest, MmsOperation};
mod attributes;
mod batch;
mod composition;
pub(in crate::server) use composition::ControlDataBridge;
mod completion;
mod reengineering;
pub(in crate::server) use reengineering::owns as owns_control_binding;
mod work;
pub use attributes::{ControlGroupAttributesAccess, ControlGroupAttributesPolicy};

/// Target-aware application actuator for a collection of original controls.
/// The target is always the original CO.Oper, including scheduled activation; no dispatch
/// order, shared ctlNum or value is used to infer the physical output being controlled.
pub trait CallerControlGroupHandler {
    /// Application execution/check error (the current CO endpoint profile uses u16 causes).
    type Error;
    /// Execute the exact original control with the admitted original operation metadata.
    /// # Errors
    /// Application interlock/synchrocheck/actuator refusal.
    fn operate(
        &mut self,
        target: ObjectName<'_>,
        operation: CallerControlOperation<'_>,
    ) -> Result<(), Self::Error>;
    /// Execute with the retained original transport generation. The default preserves existing
    /// target-aware actuators; native adapters can also expose exact association provenance.
    /// Scheduled polling supplies the admitted owner, independently of the polling caller.
    /// # Errors
    /// The same application refusal as `operate`.
    fn operate_associated(
        &mut self,
        _association: CallerMmsReportAssociation,
        target: ObjectName<'_>,
        operation: CallerControlOperation<'_>,
    ) -> Result<(), Self::Error> {
        self.operate(target, operation)
    }
}
impl<F, E> CallerControlGroupHandler for F
where
    F: for<'name, 'operation> FnMut(
        ObjectName<'name>,
        CallerControlOperation<'operation>,
    ) -> Result<(), E>,
{
    type Error = E;
    fn operate(
        &mut self,
        target: ObjectName<'_>,
        operation: CallerControlOperation<'_>,
    ) -> Result<(), E> {
        self(target, operation)
    }
}
/// Explicit collection and complete response quotas; buffers remain caller-owned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlGroupLimits {
    /// Maximum original control endpoints.
    pub max_controls: usize,
    /// Batch cardinality, identifier and nested Read response Data quotas.
    pub variables: VariableAccessLimits,
}
impl Default for ControlGroupLimits {
    fn default() -> Self {
        Self {
            max_controls: 64,
            variables: VariableAccessLimits::default(),
        }
    }
}
/// Independent temporary result and singleton dispatch buffers. Scratch may change on refusal.
pub struct ControlGroupWorkspace<'work, 'name> {
    /// One slot per Write member.
    pub writes: &'work mut [WriteResult],
    /// One slot per Read(SBO) member; successful tokens borrow original immutable configuration.
    pub reads: &'work mut [BorrowedAccessResult<'name>],
    /// Complete singleton reply scratch, reused without transmitting intermediate replies.
    pub reply: &'work mut [u8],
}
/// Exact per-member local refusal for the application's explicit MMS DataAccessError mapping.
#[derive(Clone, Copy, Debug)]
pub struct ControlGroupFailure<'a> {
    /// Original Read or Write operation.
    pub operation: MmsOperation,
    /// Original member index, including repeated controls.
    pub index: usize,
    /// Exact original requested attribute.
    pub attribute: ObjectName<'a>,
    /// Local endpoint refusal, which may include an actuator additional cause.
    pub error: &'a ControlServiceError,
}
/// Explicit per-member negative mapping; no normative error integers are guessed.
pub trait ControlGroupErrorPolicy {
    /// Return the declared MMS failure integer for this exact member/refusal.
    fn failure(&mut self, failure: ControlGroupFailure<'_>) -> i64;
}
impl<F> ControlGroupErrorPolicy for F
where
    F: for<'a> FnMut(ControlGroupFailure<'a>) -> i64,
{
    fn failure(&mut self, failure: ControlGroupFailure<'_>) -> i64 {
        self(failure)
    }
}
/// Group-bound output token. An endpoint-local token cannot acknowledge another endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlGroupInformationToken {
    table: (*const (), usize),
    index: usize,
    inner: ControlInformationToken,
}
/// Original pending output selected by bounded round-robin inspection.
pub struct ControlGroupInformation<'a> {
    /// Original control index in the caller table.
    pub index: usize,
    /// Exact group/endpoint/original-association output token.
    pub token: ControlGroupInformationToken,
    /// Complete retained InformationReport, not proof of remote receipt.
    pub encoded: &'a [u8],
}
/// One timer attempt; cursor advances even if the original actuator refuses.
#[derive(Debug, Eq, PartialEq)]
pub struct ControlGroupPoll {
    /// Original control index.
    pub index: usize,
    /// Original association, including a retained scheduled command after disconnect.
    pub association: CallerMmsReportAssociation,
    /// Expiry produces None; scheduled activation returns the shared lifecycle outcome/error.
    pub result: Result<Option<ControlOutcome>, ControlServiceError>,
}
/// Original endpoints sharing one model. Construction/reborrow never clones lifecycle state.
/// Do not replace/rebind the original model or endpoint table at the same address while tokens
/// remain live. This is a local singleton/batch profile, not an independent conformance claim.
pub struct CallerMmsControlGroup<'table, 'name, 'memory> {
    controls: &'table mut [CallerMmsControlService<'name, 'memory>],
    limits: ControlGroupLimits,
    poll_cursor: usize,
    information_cursor: usize,
}
impl<'t, 'n, 'm> CallerMmsControlGroup<'t, 'n, 'm> {
    /// Validate original stores, declared control count and unique Oper bindings without mutation.
    /// Empty collections are supported; ordinary requests delegate to protected services.
    /// # Errors
    /// Duplicate/over-limit bindings or an endpoint not bound to the supplied original model.
    pub fn new(
        model: &CallerMmsModel<'_, '_, '_, '_>,
        controls: &'t mut [CallerMmsControlService<'n, 'm>],
        limits: ControlGroupLimits,
    ) -> Result<Self, ControlServiceError> {
        let group = Self {
            controls,
            limits,
            poll_cursor: 0,
            information_cursor: 0,
        };
        group.validate(model)?;
        Ok(group)
    }
    pub(in crate::server) fn validate(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
    ) -> Result<(), ControlServiceError> {
        self.validate_table(model, true)
    }
    /// Atomically revalidate all original CO endpoints after local model publication.
    /// Uses the singleton rebind rules and original transport leases. Every endpoint must be
    /// idle, have no pending output, retain the same ctlModel/bindings and target an identical
    /// model or a strictly newer generation in its existing explicit namespace. A late refusal
    /// leaves every endpoint unchanged. Replay guards, association owners, output sequences
    /// and fair scheduling cursors survive; stale scratch lengths are retired on success.
    /// No allocation, I/O, callbacks, cancellation or output discard occurs. Complete source
    /// coverage and physical drain remain the application's responsibility.
    /// # Errors
    /// Source/table bounds, busy/pending endpoint, model lineage or any binding/schema mismatch.
    pub fn rebind_drained(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        transports: &[crate::runner::CallerMmsEngineeringLease<'_, '_, '_>],
        maximum_sources: usize,
    ) -> Result<(), ControlServiceError> {
        super::reengineering::sources(transports, maximum_sources)?;
        self.preflight_rebind_to(model, model.storage_identity())?;
        self.commit_rebind(model);
        Ok(())
    }
    pub(in crate::server) fn preflight_rebind_to(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        identity: crate::server::model::ModelStorageIdentity,
    ) -> Result<(), ControlServiceError> {
        if self.controls.len() > self.limits.max_controls {
            return Err(ControlServiceError::GroupConfiguration);
        }
        for control in self.controls.iter() {
            control.preflight_rebind_to(model, identity)?;
        }
        Ok(())
    }
    pub(in crate::server) fn commit_rebind(&mut self, model: &CallerMmsModel<'_, '_, '_, '_>) {
        for control in self.controls.iter_mut() {
            control.commit_rebind(model);
        }
    }
    pub(in crate::server) fn owns_binding(&self, name: ObjectName<'_>) -> bool {
        self.controls
            .iter()
            .any(|control| reengineering::owns(control.binding, name))
    }
    pub(in crate::server) fn validate_read_identity(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
    ) -> Result<(), ControlServiceError> {
        self.validate_table(model, false)
    }
    fn validate_table(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        bindings: bool,
    ) -> Result<(), ControlServiceError> {
        if self.controls.len() > self.limits.max_controls {
            return Err(ControlServiceError::GroupConfiguration);
        }
        for (index, control) in self.controls.iter().enumerate() {
            if bindings {
                control.model(model)?;
            } else if control.identity != model.storage_identity() {
                return Err(ControlServiceError::ModelIdentity);
            }
            if self.controls[..index]
                .iter()
                .any(|other| other.binding.oper == control.binding.oper)
            {
                return Err(ControlServiceError::GroupConfiguration);
            }
        }
        Ok(())
    }
    fn table(&self) -> (*const (), usize) {
        (self.controls.as_ptr().cast(), self.controls.len())
    }
    fn index(&self, attribute: ObjectName<'_>) -> Option<usize> {
        self.controls
            .iter()
            .position(|c| c.binding.command(attribute).is_some())
    }
    fn oper(
        &mut self,
        oper: ObjectName<'_>,
    ) -> Result<&mut CallerMmsControlService<'n, 'm>, ControlServiceError> {
        self.controls
            .iter_mut()
            .find(|c| c.binding.oper == oper)
            .ok_or(ControlServiceError::UnknownControl)
    }
    /// Observe original endpoints without permitting replacement or bypassing group routing.
    pub fn control(&self, index: usize) -> Option<&CallerMmsControlService<'n, 'm>> {
        self.controls.get(index)
    }
    /// Original control count.
    pub fn len(&self) -> usize {
        self.controls.len()
    }
    /// Whether the original table is empty.
    pub fn is_empty(&self) -> bool {
        self.controls.is_empty()
    }
    pub(in crate::server) fn limits(&self) -> ControlGroupLimits {
        self.limits
    }
    pub(in crate::server) fn routes(&self, attribute: ObjectName<'_>, read: bool) -> bool {
        self.index(attribute)
            .is_some_and(|i| !read || self.controls[i].binding.sbo == Some(attribute))
    }
    pub(in crate::server) fn selection_token(&self, attribute: ObjectName<'_>) -> Option<&'n [u8]> {
        self.controls
            .iter()
            .find(|c| c.binding.sbo == Some(attribute))
            .map(|c| c.binding.selection_token)
    }
    pub(in crate::server) fn dispatch_member<
        P: ControlServicePolicy,
        H: CallerControlGroupHandler<Error = u16>,
    >(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        invoke: u32,
        request: BorrowedMmsRequest<'_>,
        dispatch: &mut ControlDispatch<'_, '_, P, H>,
        output: &mut [u8],
    ) -> Result<Option<usize>, ControlServiceError> {
        let (access, read) = match request {
            BorrowedMmsRequest::Read(r) => (r.variables, true),
            BorrowedMmsRequest::Write(w) => (w.variables, false),
            _ => return Ok(None),
        };
        let crate::variable_access::BorrowedVariableAccess::ListOfVariables(variables) = access
        else {
            return Ok(None);
        };
        if variables.len() != 1 {
            return Err(ControlServiceError::RequestProfile);
        }
        let variable = variables
            .iter()
            .next()
            .ok_or(ControlServiceError::RequestProfile)?;
        if !self.routes(variable.name, read) {
            return Ok(None);
        }
        let index = self
            .index(variable.name)
            .ok_or(ControlServiceError::UnknownControl)?;
        batch::dispatch_one(
            &mut self.controls[index],
            model,
            invoke,
            request,
            dispatch,
            output,
        )
    }
}
