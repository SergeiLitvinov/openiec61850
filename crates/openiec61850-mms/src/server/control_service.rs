//! Caller-owned CO endpoints and bounded groups over the original model and shared lifecycle.
//! No clock conversion, network I/O or physical feedback is implicit. PROVISIONAL mapping.
use super::{
    CallerMmsModel, CallerMmsModelError, CallerMmsReportAssociation, CallerMmsValue,
    CallerMmsWriteBuffer, CallerMmsWriteLimits,
    control::{
        AssociationId, CallerControlHandler, CallerControlObject, CallerControlOperation,
        CheckOptions, CommandTermination, ControlError, ControlModel, ControlOrigin,
        ControlOutcome, ControlRequest, ControlState,
    },
};
use crate::{
    caller_ied::control::validate_control_schema,
    data::{self, BorrowedData, BorrowedDataValues, DataError, DataLimits},
    runner::BorrowedMmsRequest,
    variable_access::{
        self, BorrowedAccessResult, BorrowedAccessResults, BorrowedReadRequest,
        BorrowedVariableAccess, BorrowedVariables, BorrowedWriteResults, ObjectName,
        VariableAccessError, VariableAccessLimits, WriteResult,
        information_report::{self, BorrowedInformationReport, InformationReportLimits},
        type_description::{BorrowedType, BorrowedTypeDescription, TypeLimits},
    },
    writer,
};
mod binding;
mod plan;
pub use plan::{
    ControlBindingPlan, ControlBindingPlanAttribute, ControlBindingPlanError,
    ControlBindingPlanLimits, ControlBindingRole, ControlPlanInstallation,
    ControlPlansStartupFailure, install_control_plans,
};
mod completion;
pub use completion::ControlCompletion;
mod group;
pub(in crate::server) use group::ControlDataBridge;
pub(in crate::server) use group::owns_control_binding;
pub use group::{
    CallerControlGroupHandler, CallerMmsControlGroup, ControlGroupAttributesAccess,
    ControlGroupAttributesPolicy, ControlGroupErrorPolicy, ControlGroupFailure,
    ControlGroupInformation, ControlGroupInformationToken, ControlGroupLimits, ControlGroupPoll,
    ControlGroupWorkspace,
};
mod lifecycle;
mod reengineering;
mod wire;
pub use binding::ControlBinding;

/// Local refusal; normative negative-response mapping remains an application decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlServiceError {
    /// Names, permissions, ctlModel, schema or command fields do not match.
    Schema,
    /// Another original model store was supplied.
    ModelIdentity,
    /// Empty original transport leases, zero maximum or too many supplied sources.
    EngineeringSources,
    /// Request outside the declared singleton/group control profile.
    RequestProfile,
    /// Duplicate/over-limit controls or a mismatched original model in a group.
    GroupConfiguration,
    /// No original Oper binding exists in this group.
    UnknownControl,
    /// Original retained named-list lookup/visibility failed.
    NamedList(super::CallerNamedListError),
    /// Caller batch result workspace has too few elements.
    BatchStorage {
        /// Required result slots (not bytes).
        required: usize,
    },
    /// Explicit authorization denied the command.
    AccessDenied,
    /// Wrong original association or generation.
    Association,
    /// Retained output must first be admitted or abandoned on disconnect.
    PendingInformation,
    /// Nonzero UTC activation requires explicit clock conversion.
    ActivationTime,
    /// SBOw/Cancel metadata do not match the original command.
    CommandMismatch,
    /// The requesting association already owns a live enhanced selection.
    AlreadySelected,
    /// Caller capacity is insufficient.
    Capacity {
        /// Complete required bytes.
        required: usize,
    },
    /// Output token counter cannot advance safely.
    SequenceOverflow,
    /// Original model staging failed.
    Model(CallerMmsModelError),
    /// Original RCB/event/history admission failed; retained completion is still pending.
    Publication(super::CallerMmsReportRuntimeError),
    /// Shared Data validation/encoding failed.
    Data(DataError),
    /// Shared MMS codec failed.
    Wire(VariableAccessError),
    /// Shared lifecycle or explicit application additional cause.
    Control(ControlError<u16>),
}
impl core::fmt::Display for ControlServiceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "caller CO: {self:?}")
    }
}
impl core::error::Error for ControlServiceError {}
impl From<CallerMmsModelError> for ControlServiceError {
    fn from(e: CallerMmsModelError) -> Self {
        Self::Model(e)
    }
}
impl From<DataError> for ControlServiceError {
    fn from(e: DataError) -> Self {
        Self::Data(e)
    }
}
impl From<openiec61850_ber::SliceEncodeError> for ControlServiceError {
    fn from(error: openiec61850_ber::SliceEncodeError) -> Self {
        DataError::from(error).into()
    }
}
impl From<VariableAccessError> for ControlServiceError {
    fn from(e: VariableAccessError) -> Self {
        Self::Wire(e)
    }
}
/// Operation exposed to explicit control authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlAccess {
    /// Read SBO.
    Select,
    /// Write SBOw.
    SelectWithValue,
    /// Write Oper.
    Operate,
    /// Write Cancel.
    Cancel,
}
/// Trusted connection policy. Numeric association IDs are not authentication credentials.
#[derive(Clone, Copy)]
pub struct ControlAccessRequest<'a> {
    /// Authenticated original association and generation.
    pub association: CallerMmsReportAssociation,
    /// Exact original model attribute being accessed.
    pub attribute: ObjectName<'a>,
    /// Requested control operation.
    pub operation: ControlAccess,
    /// Complete schema-validated Write value; absent for normal-SBO selection Read.
    pub value: Option<BorrowedData<'a>>,
}

impl core::fmt::Debug for ControlAccessRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ControlAccessRequest")
            .field("association", &self.association)
            .field("operation", &self.operation)
            .finish_non_exhaustive()
    }
}
/// Explicit authorization and optional clock conversion for the bound control endpoint.
pub trait ControlServicePolicy {
    /// Explicit disclosure of an original registered Oper/SBOw/Cancel snapshot in the common
    /// IED handler. This is retained command data, not physical feedback or a new command.
    /// The original ordinary Read batch/member policy must independently allow disclosure.
    fn authorize_ied_read(
        &mut self,
        _association: CallerMmsReportAssociation,
        _index: usize,
        _variable: crate::variable_access::BorrowedVariableSpecification<'_>,
        _current: BorrowedData<'_>,
    ) -> bool {
        false
    }
    /// Opt in to a complete expanded batch in the common IED data handler only.
    /// Standalone CO dispatch retains its existing per-command policy contract.
    fn authorize_ied_batch(
        &mut self,
        _association: CallerMmsReportAssociation,
        _write: bool,
        _count: usize,
    ) -> bool {
        false
    }
    /// Opt in to the original scoped list in the common IED data handler only.
    fn authorize_ied_named_list(
        &mut self,
        _association: CallerMmsReportAssociation,
        _write: bool,
        _list: super::CallerNamedList<'_>,
    ) -> bool {
        false
    }
    /// Deny by default; called after command schema, model candidate and reply preflight.
    fn authorize(&mut self, _request: ControlAccessRequest<'_>) -> bool {
        false
    }
    /// Convert a nonzero IEC UTC timestamp to caller monotonic units, or refuse it.
    fn activation_time(&mut self, _utc: [u8; 8], _now: u64) -> Option<u64> {
        None
    }
}
/// Default-deny policy.
pub struct DenyControl;
impl ControlServicePolicy for DenyControl {}
/// Paired candidate, schema, reply and unsolicited report bounds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ControlServiceLimits {
    /// Original model candidate validation bounds.
    pub write: CallerMmsWriteLimits,
    /// Command schema bounds.
    pub types: TypeLimits,
    /// Reply codecs and nested Data bounds.
    pub variables: VariableAccessLimits,
    /// Retained unsolicited outcome bounds.
    pub information: InformationReportLimits,
}
/// Application-selected failure mapping; no normative error values are invented.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlFailureProfile {
    /// LastApplError.error for actuator or scheduled execution failures.
    pub error: i64,
}
/// Temporary dispatch workspace; no reference is retained by the endpoint.
pub struct ControlDispatch<'a, 'memory, P, H> {
    /// Authenticated original connection identity and generation.
    pub association: CallerMmsReportAssociation,
    /// Monotonic time in shared lifecycle units.
    pub now: u64,
    /// Complete response cap paired with negotiated association bounds.
    pub max_response_bytes: usize,
    /// Explicit authorization and UTC conversion.
    pub policy: &'a mut P,
    /// Original application actuator; errors supply an additional cause.
    pub handler: &'a mut H,
    /// Canonical ctlVal encoding scratch.
    pub value: &'a mut [u8],
    /// Original model candidate workspace.
    pub candidates: &'a mut [CallerMmsWriteBuffer<'memory>],
}
/// Exact local queue-admission token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlInformationToken {
    output: (*const (), usize),
    association: CallerMmsReportAssociation,
    sequence: u64,
}
/// Retained output view. Acknowledge after local transport queue admission succeeds.
pub struct ControlInformation<'a> {
    /// Original output token.
    pub token: ControlInformationToken,
    /// Complete InformationReport; local admission is not proof of remote delivery.
    pub encoded: &'a [u8],
}
/// One CO endpoint in caller memory. Keep the bound row storage attached until drop or
/// successful explicit rebind;
/// versioned model publication invalidates old bindings even when row addresses are reused.
/// Unversioned same-address model replacement is not a supported transfer. Ordinary services use
/// the same model between calls. Register CO rows read-only to prevent peer Write bypass.
pub struct CallerMmsControlService<'name, 'memory> {
    binding: ControlBinding<'name>,
    identity: super::model::ModelStorageIdentity,
    core: CallerControlObject<'memory>,
    selection: &'memory mut [u8],
    selection_length: usize,
    accepted: &'memory mut [u8],
    accepted_length: usize,
    information: &'memory mut [u8],
    information_length: usize,
    pending: Option<ControlInformationToken>,
    deferred_failure: Option<u16>,
    sequence: u64,
    owner: Option<CallerMmsReportAssociation>,
    disconnected: bool,
    limits: ControlServiceLimits,
    failure: ControlFailureProfile,
}
/// Independent retained full-command and output buffers.
pub struct ControlServiceBuffers<'a> {
    /// Complete selected SBOw Data for metadata matching.
    pub selection: &'a mut [u8],
    /// Complete admitted Oper Data for termination.
    pub accepted: &'a mut [u8],
    /// Complete LastApplError/CommandTermination held across backpressure.
    pub information: &'a mut [u8],
}
impl<'n, 'm> CallerMmsControlService<'n, 'm> {
    /// Bind an idle shared lifecycle to exact original model rows without mutation or I/O.
    /// # Errors
    /// Names, schemas, permissions or ctlModel disagree with the selected control profile.
    pub fn new(
        binding: ControlBinding<'n>,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        core: CallerControlObject<'m>,
        buffers: ControlServiceBuffers<'m>,
        limits: ControlServiceLimits,
        failure: ControlFailureProfile,
    ) -> Result<Self, ControlServiceError> {
        if core.state() != ControlState::Idle {
            return Err(ControlServiceError::Schema);
        }
        binding.validate(model, core.policy().model, limits)?;
        let ControlServiceBuffers {
            selection,
            accepted,
            information,
        } = buffers;
        Ok(Self {
            binding,
            identity: model.storage_identity(),
            core,
            selection,
            selection_length: 0,
            accepted,
            accepted_length: 0,
            information,
            information_length: 0,
            pending: None,
            deferred_failure: None,
            sequence: 0,
            owner: None,
            disconnected: false,
            limits,
            failure,
        })
    }
    fn information_token(
        &self,
        association: CallerMmsReportAssociation,
    ) -> ControlInformationToken {
        ControlInformationToken {
            output: (self.information.as_ptr().cast(), self.information.len()),
            association,
            sequence: self.sequence,
        }
    }
    /// Shared lifecycle state.
    pub fn state(&self) -> ControlState {
        self.core.state()
    }
    /// Original registered CO.Oper name. This is binding metadata, not live authorization.
    pub fn oper_name(&self) -> ObjectName<'n> {
        self.binding.oper
    }
    /// Earliest selection expiry or activation. Zero requests an immediate
    /// poll to publish a deferred failure after the previous output is drained.
    pub fn wake_at(&self) -> Option<u64> {
        if self.deferred_failure.is_some() && self.pending.is_none() {
            Some(0)
        } else {
            self.core.wake_at()
        }
    }
    fn model(&self, model: &CallerMmsModel<'_, '_, '_, '_>) -> Result<(), ControlServiceError> {
        if self.identity != model.storage_identity() {
            return Err(ControlServiceError::ModelIdentity);
        }
        self.binding
            .validate(model, self.core.policy().model, self.limits)
    }
    fn connection(
        &self,
        association: CallerMmsReportAssociation,
    ) -> Result<(), ControlServiceError> {
        self.check_owner(association)?;
        if self.has_retained_information() {
            return Err(ControlServiceError::PendingInformation);
        }
        Ok(())
    }

    fn check_owner(
        &self,
        association: CallerMmsReportAssociation,
    ) -> Result<(), ControlServiceError> {
        if self.owner.is_some_and(|owner| {
            owner != association
                && (owner.id == association.id
                    || self.core.state() != ControlState::Idle
                    || self.has_retained_information())
        }) {
            return Err(ControlServiceError::Association);
        }
        Ok(())
    }
    fn has_retained_information(&self) -> bool {
        self.pending.is_some() || self.deferred_failure.is_some()
    }
    /// Route singleton explicit CO Read/Write; None delegates to existing protected services.
    /// Mixed CO batches and AlternateAccess are refused before callbacks. ctlModel and ordinary
    /// reads remain subject to original service policies. On error model/reply bytes survive;
    /// an authorized Oper without a live selection retains LastApplError. An inconsistent
    /// Oper also consumes its owner's selection.
    /// Actuator failure can also consume selection and retain LastApplError. Map local errors through
    /// the application's negative responder. Save a completed reply before transport retry;
    /// never rerun this method to retry queue admission.
    /// # Errors
    /// Profile, schema, ownership, policy, capacity or lifecycle refusal.
    pub fn handle<P: ControlServicePolicy, H: CallerControlHandler<Error = u16>>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        invoke: u32,
        request: BorrowedMmsRequest<'_>,
        dispatch: &mut ControlDispatch<'_, '_, P, H>,
        output: &mut [u8],
    ) -> Result<Option<usize>, ControlServiceError> {
        let access = match request {
            BorrowedMmsRequest::Read(r) => r.variables,
            BorrowedMmsRequest::Write(r) => r.variables,
            _ => return Ok(None),
        };
        let BorrowedVariableAccess::ListOfVariables(variables) = access else {
            return Ok(None);
        };
        if !variables
            .iter()
            .any(|v| self.binding.command(v.name).is_some())
        {
            return Ok(None);
        }
        if variables.len() != 1 {
            return Err(ControlServiceError::RequestProfile);
        }
        let variable = variables
            .iter()
            .next()
            .ok_or(ControlServiceError::RequestProfile)?;
        if variable.alternate_access.is_some() {
            return Err(ControlServiceError::RequestProfile);
        }
        let action = self
            .binding
            .command(variable.name)
            .ok_or(ControlServiceError::RequestProfile)?;
        if matches!(request, BorrowedMmsRequest::Read(_)) && action != ControlAccess::Select {
            return Ok(None);
        }
        self.model(model)?;
        if self.disconnected {
            return Err(ControlServiceError::Association);
        }
        self.expire(dispatch.now)?;
        self.connection(dispatch.association)?;
        match (request, action) {
            (BorrowedMmsRequest::Read(r), ControlAccess::Select) => {
                self.select(r, invoke, dispatch, output).map(Some)
            }
            (BorrowedMmsRequest::Read(_), _) => Ok(None),
            (BorrowedMmsRequest::Write(r), a) if a != ControlAccess::Select => {
                if r.values.len() != 1 {
                    return Err(ControlServiceError::RequestProfile);
                }
                let value = r
                    .values
                    .iter()
                    .next()
                    .ok_or(ControlServiceError::RequestProfile)?;
                self.write(model, variable.name, value, a, invoke, dispatch, output)
                    .map(Some)
            }
            _ => Err(ControlServiceError::RequestProfile),
        }
    }
    fn select<P: ControlServicePolicy, H>(
        &mut self,
        request: BorrowedReadRequest<'_>,
        invoke: u32,
        d: &mut ControlDispatch<'_, '_, P, H>,
        output: &mut [u8],
    ) -> Result<usize, ControlServiceError> {
        let value = BorrowedData::VisibleString(self.binding.selection_token);
        let length =
            writer::measured(|w| wire::read(invoke, request, value, self.limits.variables, w))?;
        wire::fit(length, output.len().min(d.max_response_bytes))?;
        if !d.policy.authorize(ControlAccessRequest {
            association: d.association,
            attribute: self.binding.sbo.ok_or(ControlServiceError::Schema)?,
            operation: ControlAccess::Select,
            value: None,
        }) {
            return Err(ControlServiceError::AccessDenied);
        }
        self.core
            .select(AssociationId(d.association.id), d.now)
            .map_err(infallible)?;
        self.owner = Some(d.association);
        Ok(writer::encode_into(output, |w| {
            wire::read(invoke, request, value, self.limits.variables, w)
        })?)
    }
    fn expire(&mut self, now: u64) -> Result<(), ControlServiceError> {
        if matches!(self.core.state(),ControlState::Selected{deadline,..} if now>=deadline) {
            self.core
                .poll(now, &mut |_: CallerControlOperation<'_>| Ok::<(), u16>(()))
                .map_err(ControlServiceError::Control)?;
            self.selection_length = 0;
        }
        Ok(())
    }
}
fn infallible(e: ControlError) -> ControlServiceError {
    let mapped = match e {
        ControlError::SelectionNotSupported => ControlError::SelectionNotSupported,
        ControlError::SelectedByAnotherAssociation => ControlError::SelectedByAnotherAssociation,
        ControlError::NotSelected => ControlError::NotSelected,
        ControlError::Busy => ControlError::Busy,
        ControlError::TimeOverflow => ControlError::TimeOverflow,
        ControlError::ActivationInPast => ControlError::ActivationInPast,
        ControlError::OriginLimit(n) => ControlError::OriginLimit(n),
        ControlError::DuplicateControlNumber(n) => ControlError::DuplicateControlNumber(n),
        ControlError::TerminationMismatch => ControlError::TerminationMismatch,
        ControlError::Data(e) => ControlError::Data(e),
        ControlError::Application(e) => match e {},
    };
    ControlServiceError::Control(mapped)
}
