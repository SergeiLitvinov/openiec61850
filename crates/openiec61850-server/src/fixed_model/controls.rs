//! Application-bound MMS control objects; actuation is always an explicit callback.
use super::{
    AccessResult, AssociationId, AuthorizedService, Data, FixedMmsModel, FixedModelError,
    OBJECT_ACCESS_DENIED, ObjectName, TYPE_INCONSISTENT, VariableAccess, VariableSpecification,
    WriteResult, decode_data, encode_data, object_reference,
};
use crate::control::{
    CheckOptions, CommandTermination, ControlError, ControlHandler, ControlModel, ControlObject,
    ControlOperation, ControlOrigin, ControlOutcome, ControlPolicy, ControlRequest, ControlState,
};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::variable_access::{
    information_report::{InformationReport, InformationReportLimits, encode_information_report},
    type_description::TypeDescription,
};

const COMMAND_ALREADY_IN_EXECUTION: u16 = 12;
const OBJECT_NOT_SELECTED: u16 = 18;
const OBJECT_ALREADY_SELECTED: u16 = 19;
const INCONSISTENT_PARAMETERS: u16 = 26;
const LOCKED_BY_OTHER_CLIENT: u16 = 27;

fn lifecycle_cause<E>(error: &ControlError<E>) -> u16 {
    match error {
        ControlError::Busy => COMMAND_ALREADY_IN_EXECUTION,
        ControlError::NotSelected => OBJECT_NOT_SELECTED,
        ControlError::DuplicateControlNumber(_) => INCONSISTENT_PARAMETERS,
        ControlError::SelectedByAnotherAssociation => LOCKED_BY_OTHER_CLIENT,
        _ => 0,
    }
}

/// One application-polled result for a command retained after its association disconnected.
pub struct DetachedControlEvent {
    /// Canonical control object reference.
    pub reference: String,
    /// Original association; never reassigned to a new connection.
    pub owner: AssociationId,
    /// Original control sequence number.
    pub number: u8,
    /// Handler outcome; enhanced acceptance still requires explicit completion.
    pub result: Result<ControlOutcome, crate::control::ControlError<u16>>,
}

impl core::fmt::Debug for DetachedControlEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DetachedControlEvent")
            .field("owner", &self.owner)
            .field("number", &self.number)
            .field("result", &self.result)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct Selection {
    value: Vec<u8>,
    origin: (u8, Vec<u8>),
    number: u8,
    test: bool,
    checks: CheckOptions,
    operate_at: Option<[u8; 8]>,
}

impl Selection {
    fn matches_operate(&self, request: &Self) -> bool {
        // Oper supplies the activation time independently of SBOw.
        self.value == request.value
            && self.origin == request.origin
            && self.number == request.number
            && self.test == request.test
            && self.checks == request.checks
    }
}
pub(super) struct WireControl {
    reference: String,
    operate_reference: String,
    oper: usize,
    model_field: usize,
    sbo: Option<usize>,
    sbow: Option<usize>,
    cancel: Option<usize>,
    model: ControlModel,
    core: ControlObject,
    handler: Box<dyn ControlHandler<Error = u16> + Send>,
    selected: Option<Selection>,
    accepted: Option<(AssociationId, Selection, Vec<u8>)>,
    output: Option<(AssociationId, Vec<u8>)>,
    rejection: Option<(AssociationId, String, Vec<u8>)>,
    detached: bool,
}
impl WireControl {
    pub(super) fn remap_variables(&mut self, mapping: &[usize]) {
        self.oper = mapping[self.oper];
        self.model_field = mapping[self.model_field];
        for index in [&mut self.sbo, &mut self.sbow, &mut self.cancel]
            .into_iter()
            .flatten()
        {
            *index = mapping[*index];
        }
    }
    pub(super) fn binds_variable(&self, index: usize) -> bool {
        self.oper == index
            || self.model_field == index
            || [self.sbo, self.sbow, self.cancel].contains(&Some(index))
    }
    pub(super) fn configuration(&self) -> (usize, ControlPolicy) {
        (self.oper, self.core.policy())
    }

    fn reject(
        &mut self,
        owner: AssociationId,
        command: &str,
        selection: &Selection,
        cause: u16,
        error: i64,
    ) -> Result<WriteResult, FixedModelError> {
        // Keep the first pending diagnostic; never replace an accepted command's result.
        if self.rejection.is_none() {
            self.rejection = Some((
                owner,
                command.into(),
                application_error_named(command, selection, cause, None)?,
            ));
        }
        Ok(WriteResult::Failure(error))
    }

    fn disconnect(&mut self, owner: AssociationId) -> bool {
        let was_scheduled = matches!(self.core.state(),
            crate::control::ControlState::Scheduled { owner: scheduled, .. } if scheduled == owner);
        // Repeated disconnect notifications must not release detached enhanced completion.
        if !self.detached {
            self.core.disconnect(owner);
        }
        if matches!(self.core.state(), crate::control::ControlState::Scheduled { owner: scheduled, .. } if scheduled == owner)
        {
            self.detached = true;
        }
        if self
            .rejection
            .as_ref()
            .is_some_and(|(association, _, _)| *association == owner)
        {
            self.rejection = None;
        }
        if self
            .accepted
            .as_ref()
            .is_some_and(|(association, _, _)| *association == owner)
            && !self.detached
        {
            self.accepted = None;
        }
        if self
            .output
            .as_ref()
            .is_some_and(|(association, _)| *association == owner)
        {
            self.output = None;
        }
        if matches!(self.core.state(), crate::control::ControlState::Idle) {
            self.selected = None;
            return was_scheduled;
        }
        false
    }
}
impl FixedMmsModel {
    pub(super) fn disconnect_controls(&mut self, owner: AssociationId) {
        for index in 0..self.controls.len() {
            let control = &mut self.controls[index];
            if control.disconnect(owner) && self.tracking.is_some() {
                let reference = control.operate_reference.clone();
                self.track_interrupted_control(owner, &reference);
            }
        }
    }

    /// Remove idle application-bound controls and their command/ctlModel declarations.
    /// Targets are domain-specific CO base names. Selections, scheduled/detached or
    /// enhanced commands and pending termination/LastApplError output reject removal.
    /// All targets and declaration dependencies are admitted before mutation. Surviving
    /// caches/policies are remapped; other process/status fields and data sets remain.
    /// No actuation callback runs. Successfully removed Rust handlers are dropped after
    /// admission (their destructors must not panic); C application contexts remain
    /// caller-owned. Synchronize engineering access and invalidate external metadata.
    /// # Errors
    /// More than 128 targets, unknown/duplicate names, busy controls or bound fields.
    /// Failure preserves every handler, command, process declaration and pending output.
    pub fn remove_controls(&mut self, names: &[ObjectName<'_>]) -> Result<(), FixedModelError> {
        if names.len() > 128 {
            return Err(FixedModelError::ResourceLimit("control removal batch"));
        }
        let mut removed = Vec::new();
        let mut fields = Vec::new();
        for name in names {
            let ObjectName::DomainSpecific { domain_id, item_id } = name else {
                return Err(FixedModelError::InvalidIdentifier);
            };
            let index = self
                .controls
                .iter()
                .position(|control| {
                    let oper = &self.variables[control.oper];
                    oper.domain == *domain_id && oper.item.strip_suffix(b"$Oper") == Some(*item_id)
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if removed.contains(&index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let control = &self.controls[index];
            if control.core.state() != crate::control::ControlState::Idle
                || control.selected.is_some()
                || control.accepted.is_some()
                || control.output.is_some()
                || control.rejection.is_some()
                || control.detached
            {
                return Err(FixedModelError::AccessDenied);
            }
            for field in [
                Some(control.oper),
                Some(control.model_field),
                control.sbo,
                control.sbow,
                control.cancel,
            ]
            .into_iter()
            .flatten()
            {
                if fields.contains(&field) {
                    return Err(FixedModelError::DuplicateVariable);
                }
                if self.declaration_binding_matches(&self.variables[field], true)
                    || self
                        .settings
                        .iter()
                        .any(|setting| setting.binds_variable(field))
                    || self.logs.iter().any(|log| log.fields.contains(&field))
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                fields.push(field);
            }
            removed.push(index);
        }
        if removed.is_empty() {
            return Ok(());
        }
        if self.controls.iter().enumerate().any(|(index, control)| {
            !removed.contains(&index) && fields.iter().any(|field| control.binds_variable(*field))
        }) {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        removed.sort_unstable();
        for index in removed.into_iter().rev() {
            self.controls.remove(index);
        }
        self.remove_declaration_indexes(fields);
        Ok(())
    }

    /// Attach actual application actuation to an existing typed CO model. The model must expose
    /// Oper and the SBO/SBOw/Cancel fields required by its configured mode. Callback errors are
    /// application additional-cause codes; a successful enhanced write still needs complete_control.
    /// # Errors
    /// Missing/duplicate object, absent control metadata, incompatible ctlModel,
    /// a substituted control field or resource bound.
    /// With cancel_scheduled_on_disconnect=false, the application must call
    /// poll_detached_control after disconnect and handle its results explicitly.
    pub fn attach_control(
        &mut self,
        domain: &[u8],
        base: &[u8],
        policy: ControlPolicy,
        handler: Box<dyn ControlHandler<Error = u16> + Send>,
    ) -> Result<(), FixedModelError> {
        if self.controls.len() >= 128 {
            return Err(FixedModelError::ResourceLimit("control objects"));
        }
        let fields: Vec<_> = base.split(|b| *b == b'$').collect();
        if fields.len() < 3 || fields[1] != b"CO" {
            return Err(FixedModelError::InvalidIdentifier);
        }
        let position = |suffix: &[u8]| {
            let mut item = base.to_vec();
            item.push(b'$');
            item.extend_from_slice(suffix);
            self.position(ObjectName::DomainSpecific {
                domain_id: domain,
                item_id: &item,
            })
        };
        let oper = position(b"Oper").ok_or(FixedModelError::InvalidIdentifier)?;
        let sbo = position(b"SBO");
        let sbow = position(b"SBOw");
        let cancel = position(b"Cancel");
        if !matches!(
            self.variable_types[oper],
            Some(TypeDescription::Structure(_))
        ) || self.controls.iter().any(|c| c.oper == oper)
        {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        let expected = match policy.model {
            ControlModel::Direct => 1,
            ControlModel::SelectBeforeOperate => 2,
            ControlModel::DirectEnhanced => 3,
            ControlModel::SelectBeforeOperateEnhanced => 4,
        };
        let mut cf = fields[0].to_vec();
        cf.extend_from_slice(b"$CF$");
        for (i, field) in fields[2..].iter().enumerate() {
            if i != 0 {
                cf.push(b'$');
            }
            cf.extend_from_slice(field);
        }
        cf.extend_from_slice(b"$ctlModel");
        let model = self
            .position(ObjectName::DomainSpecific {
                domain_id: domain,
                item_id: &cf,
            })
            .ok_or(FixedModelError::InvalidIdentifier)?;
        if [Some(oper), Some(model), sbo, sbow, cancel]
            .into_iter()
            .flatten()
            .any(|index| self.substitutions[index].is_some())
        {
            return Err(FixedModelError::AccessDenied);
        }
        if decode_data(&self.variables[model].encoded_value).map_err(FixedModelError::Data)?
            != Data::Integer(expected)
            || (policy.model == ControlModel::SelectBeforeOperate && sbo.is_none())
            || (policy.model == ControlModel::SelectBeforeOperateEnhanced && sbow.is_none())
            || (matches!(
                policy.model,
                ControlModel::SelectBeforeOperate | ControlModel::SelectBeforeOperateEnhanced
            ) && cancel.is_none())
        {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        let reference = format!(
            "{}/{}",
            String::from_utf8_lossy(domain),
            String::from_utf8_lossy(base)
        );
        self.controls.push(WireControl {
            operate_reference: format!("{reference}$Oper"),
            reference,
            oper,
            model_field: model,
            sbo,
            sbow,
            cancel,
            model: policy.model,
            core: ControlObject::new(policy),
            handler,
            selected: None,
            accepted: None,
            output: None,
            rejection: None,
            detached: false,
        });
        Ok(())
    }
    pub(super) fn control_read_requests<'a, 'spec>(
        &self,
        specs: impl Iterator<Item = &'spec VariableSpecification<'a>>,
    ) -> Vec<(usize, usize, String)>
    where
        'a: 'spec,
    {
        specs
            .filter_map(|spec| {
                if spec.alternate_access.is_some() {
                    return None;
                }
                let position = self.position(spec.name)?;
                let index = self.controls.iter().position(|control| {
                    control.sbo == Some(position)
                        && control.model == ControlModel::SelectBeforeOperate
                })?;
                let reference = object_reference(spec.name)?;
                Some((index, position, reference))
            })
            .collect()
    }

    pub(super) fn with_control_reads<T>(
        &mut self,
        owner: AssociationId,
        requests: Vec<(usize, usize, String)>,
        respond: impl FnOnce(&Self) -> Result<T, FixedModelError>,
    ) -> Result<T, FixedModelError> {
        let mut previous = Vec::with_capacity(requests.len());
        let result = (|| {
            for (index, position, reference) in requests {
                let control = &mut self.controls[index];
                previous.push((
                    index,
                    position,
                    control.core.clone(),
                    self.variables[position].encoded_value.clone(),
                ));
                let selected = !control.detached && control.core.select(owner, self.now).is_ok();
                if !selected {
                    continue;
                }
                let mut encoded = Vec::new();
                encode_data(&Data::VisibleString(reference.as_bytes()), &mut encoded)
                    .map_err(FixedModelError::Data)?;
                self.variables[position].encoded_value = encoded;
            }
            respond(self)
        })();
        if result.is_err() {
            for (index, position, core, bytes) in previous.into_iter().rev() {
                self.controls[index].core = core;
                self.variables[position].encoded_value = bytes;
            }
        }
        result
    }

    pub(super) fn read_sbo_for<'a>(
        &'a self,
        spec: &VariableSpecification<'_>,
        owner: AssociationId,
    ) -> Option<AccessResult<'a>> {
        let position = self.position(spec.name)?;
        let control = self.controls.iter().find(|control| {
            control.model == ControlModel::SelectBeforeOperate && control.sbo == Some(position)
        })?;
        if spec.alternate_access.is_some() {
            return Some(AccessResult::Failure(super::OBJECT_NON_EXISTENT));
        }
        let owns_selection = matches!(control.core.state(),
            ControlState::Selected { owner: selected, deadline } if selected == owner && self.now < deadline);
        Some(if owns_selection {
            decode_data(&self.variables[position].encoded_value).map_or(
                AccessResult::Failure(super::OBJECT_NON_EXISTENT),
                AccessResult::Success,
            )
        } else {
            AccessResult::Success(Data::VisibleString(b""))
        })
    }
    pub(super) fn write_control(
        &mut self,
        spec: &VariableSpecification<'_>,
        value: &Data<'_>,
        owner: AssociationId,
    ) -> Option<Result<WriteResult, FixedModelError>> {
        let position = self.position(spec.name)?;
        let index = self.controls.iter().position(|c| {
            c.oper == position
                || c.sbow == Some(position)
                || c.cancel == Some(position)
                || c.sbo == Some(position)
        })?;
        Some(self.control_command(index, position, spec, value, owner))
    }
    #[allow(
        clippy::too_many_lines,
        reason = "one command transaction validates ownership before committing state"
    )]
    fn control_command(
        &mut self,
        index: usize,
        position: usize,
        spec: &VariableSpecification<'_>,
        value: &Data<'_>,
        owner: AssociationId,
    ) -> Result<WriteResult, FixedModelError> {
        if spec.alternate_access.is_some() || self.controls[index].sbo == Some(position) {
            return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
        }
        let Some(schema) = &self.variable_types[position] else {
            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
        };
        if !schema.accepts_value(value) {
            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
        }
        let Some(selection) = selection(schema, value)? else {
            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
        };
        let command = object_reference(spec.name).ok_or(FixedModelError::InvalidIdentifier)?;
        let mut encoded = Vec::new();
        encode_data(value, &mut encoded).map_err(FixedModelError::Data)?;
        let control = &mut self.controls[index];
        if control.detached {
            return control.reject(
                owner,
                &command,
                &selection,
                COMMAND_ALREADY_IN_EXECUTION,
                OBJECT_ACCESS_DENIED,
            );
        }
        if control.cancel == Some(position) {
            let state = control.core.state();
            let selected_owner = match state {
                ControlState::Selected { owner, deadline } if self.now < deadline => Some(owner),
                ControlState::Scheduled { owner, .. } => Some(owner),
                ControlState::AwaitingTermination { .. } => {
                    return control.reject(
                        owner,
                        &command,
                        &selection,
                        COMMAND_ALREADY_IN_EXECUTION,
                        OBJECT_ACCESS_DENIED,
                    );
                }
                _ => None,
            };
            if let Some(selected_owner) = selected_owner
                && selected_owner != owner
            {
                return control.reject(
                    owner,
                    &command,
                    &selection,
                    LOCKED_BY_OTHER_CLIENT,
                    OBJECT_ACCESS_DENIED,
                );
            }
            if selected_owner.is_some()
                && control
                    .selected
                    .as_ref()
                    .or_else(|| control.accepted.as_ref().map(|(_, s, _)| s))
                    .is_some_and(|s| s.origin != selection.origin || s.number != selection.number)
            {
                return control.reject(
                    owner,
                    &command,
                    &selection,
                    INCONSISTENT_PARAMETERS,
                    OBJECT_ACCESS_DENIED,
                );
            }
            if control.core.cancel(owner, self.now).is_ok() {
                control.selected = None;
                control.accepted = None;
                if self.tracking.is_some() && matches!(state, ControlState::Scheduled { .. }) {
                    let reference = control.operate_reference.clone();
                    self.track_interrupted_control(owner, &reference);
                }
                return Ok(WriteResult::Success);
            }
            if matches!(control.core.state(), ControlState::Idle) {
                control.selected = None;
            }
            return control.reject(
                owner,
                &command,
                &selection,
                OBJECT_NOT_SELECTED,
                OBJECT_ACCESS_DENIED,
            );
        }
        if control.sbow == Some(position) {
            if control.model != ControlModel::SelectBeforeOperateEnhanced {
                return control.reject(owner, &command, &selection, 0, OBJECT_ACCESS_DENIED);
            }
            if control.output.is_some() {
                return control.reject(
                    owner,
                    &command,
                    &selection,
                    COMMAND_ALREADY_IN_EXECUTION,
                    OBJECT_ACCESS_DENIED,
                );
            }
            if matches!(control.core.state(), ControlState::Selected { owner: selected, deadline }
                if owner == selected && self.now < deadline)
            {
                return control.reject(
                    owner,
                    &command,
                    &selection,
                    OBJECT_ALREADY_SELECTED,
                    OBJECT_ACCESS_DENIED,
                );
            }
            return match control.core.select(owner, self.now) {
                Ok(()) => {
                    control.selected = Some(selection);
                    Ok(WriteResult::Success)
                }
                Err(error) => control.reject(
                    owner,
                    &command,
                    &selection,
                    lifecycle_cause(&error),
                    OBJECT_ACCESS_DENIED,
                ),
            };
        }
        if control.output.is_some() {
            return control.reject(
                owner,
                &command,
                &selection,
                COMMAND_ALREADY_IN_EXECUTION,
                OBJECT_ACCESS_DENIED,
            );
        }
        if matches!(
            control.model,
            ControlModel::SelectBeforeOperate | ControlModel::SelectBeforeOperateEnhanced
        ) {
            let state = control.core.state();
            let cause = match state {
                ControlState::Selected {
                    owner: selected,
                    deadline,
                } if self.now < deadline => {
                    if owner != selected {
                        Some(LOCKED_BY_OTHER_CLIENT)
                    } else if control.model == ControlModel::SelectBeforeOperateEnhanced
                        && !control
                            .selected
                            .as_ref()
                            .is_some_and(|s| s.matches_operate(&selection))
                    {
                        Some(INCONSISTENT_PARAMETERS)
                    } else {
                        None
                    }
                }
                ControlState::Scheduled { .. } | ControlState::AwaitingTermination { .. } => {
                    Some(COMMAND_ALREADY_IN_EXECUTION)
                }
                _ => Some(OBJECT_NOT_SELECTED),
            };
            if let Some(cause) = cause {
                let result =
                    control.reject(owner, &command, &selection, cause, OBJECT_ACCESS_DENIED)?;
                if cause == INCONSISTENT_PARAMETERS
                    || matches!(state, ControlState::Selected { deadline, .. } if self.now >= deadline)
                {
                    let _ = control.core.cancel(owner, self.now);
                    control.selected = None;
                }
                return Ok(result);
            }
        }
        let operate_at = if let Some(time) = selection.operate_at {
            let current = super::usable_utc_millis(self.utc_time);
            let requested = super::usable_utc_millis(time);
            let Some(deadline) = current
                .zip(requested)
                .and_then(|(current, requested)| requested.checked_sub(current))
                .and_then(|delay| self.now.checked_add(delay))
            else {
                return control.reject(owner, &command, &selection, 0, TYPE_INCONSISTENT);
            };
            Some(deadline)
        } else {
            None
        };
        let request = ControlRequest {
            association: owner,
            encoded_value: &selection.value,
            origin: ControlOrigin {
                category: selection.origin.0,
                identifier: &selection.origin.1,
            },
            control_number: selection.number,
            test: selection.test,
            checks: selection.checks,
            operate_at,
        };
        let mut callback = |operation: ControlOperation<'_>| control.handler.operate(operation);
        let result = control.core.operate(request, self.now, &mut callback);
        match result {
            Ok(outcome) => {
                control.selected = None;
                control.accepted = (outcome != ControlOutcome::Completed)
                    .then(|| (owner, selection, encoded.clone()));
                self.variables[position].encoded_value = encoded;
                Ok(WriteResult::Success)
            }
            Err(error) => {
                if matches!(control.core.state(), crate::control::ControlState::Idle) {
                    control.selected = None;
                }
                let cause = match error {
                    crate::control::ControlError::Application(cause) => cause,
                    other => lifecycle_cause(&other),
                };
                control.reject(owner, &command, &selection, cause, OBJECT_ACCESS_DENIED)
            }
        }
    }
    /// Execute at most one due retained command without a connected client or hidden thread.
    /// Time is caller-owned monotonic milliseconds. Merely setting time never invokes handlers.
    /// The application owns authorization/shutdown policy for retained commands and must consume
    /// each result. No result is sent over a new association. Enhanced success remains pending
    /// until complete_control; cancellation before execution uses cancel_detached_control.
    pub fn poll_detached_control(&mut self, now: u64) -> Option<DetachedControlEvent> {
        self.set_time(now);
        for control in &mut self.controls {
            if !control.detached {
                continue;
            }
            let crate::control::ControlState::Scheduled { owner, operate_at } =
                control.core.state()
            else {
                continue;
            };
            if self.now < operate_at {
                continue;
            }
            let (_, selection, _) = control.accepted.as_ref()?;
            let number = selection.number;
            let mut callback = |operation: ControlOperation<'_>| control.handler.operate(operation);
            let result = match control.core.poll(self.now, &mut callback) {
                Ok(Some(outcome)) => Ok(outcome),
                Ok(None) => continue,
                Err(error) => Err(error),
            };
            if !matches!(result, Ok(ControlOutcome::AwaitingTermination)) {
                control.accepted = None;
                control.detached = false;
            }
            let termination = match &result {
                Ok(ControlOutcome::Completed) => Some(CommandTermination::Success),
                Err(_) => Some(CommandTermination::Failure {
                    additional_cause: 0,
                }),
                _ => None,
            };
            let audit = termination
                .filter(|_| self.tracking.is_some())
                .map(|termination| (control.operate_reference.clone(), termination));
            let event = DetachedControlEvent {
                reference: control.reference.clone(),
                owner,
                number,
                result,
            };
            if let Some((reference, termination)) = audit {
                self.track_scheduled_termination(owner, &reference, termination);
            }
            return Some(event);
        }
        None
    }

    /// Cancel a retained command before application actuation, e.g. on shutdown or revoked policy.
    /// # Errors
    /// Unknown object, mismatched identity, connected command or already executed operation.
    pub fn cancel_detached_control(
        &mut self,
        reference: &str,
        owner: AssociationId,
        number: u8,
    ) -> Result<(), FixedModelError> {
        let control = self
            .controls
            .iter_mut()
            .find(|c| c.reference == reference)
            .ok_or(FixedModelError::InvalidIdentifier)?;
        if !control.detached
            || !control
                .accepted
                .as_ref()
                .is_some_and(|(accepted, selection, _)| {
                    *accepted == owner && selection.number == number
                })
        {
            return Err(FixedModelError::AccessDenied);
        }
        control
            .core
            .cancel(owner, self.now)
            .map_err(|_| FixedModelError::AccessDenied)?;
        control.accepted = None;
        control.selected = None;
        control.detached = false;
        if self.tracking.is_some() {
            let reference = control.operate_reference.clone();
            self.track_interrupted_control(owner, &reference);
        }
        Ok(())
    }

    fn track_interrupted_control(&mut self, owner: AssociationId, reference: &str) {
        use crate::service_tracking::{ServiceResult, TrackedService};
        self.track_record(
            owner,
            TrackedService::Control,
            reference,
            ServiceResult::Failure {
                error_class: 10,
                error_code: 0,
            },
        );
    }

    /// Publish enhanced command completion only after the application knows the physical result.
    /// # Errors
    /// Unknown object, owner/number mismatch, full notification slot or invalid encoding.
    pub fn complete_control(
        &mut self,
        reference: &str,
        owner: AssociationId,
        number: u8,
        termination: CommandTermination,
    ) -> Result<(), FixedModelError> {
        let index = self
            .controls
            .iter()
            .position(|c| c.reference == reference)
            .ok_or(FixedModelError::InvalidIdentifier)?;
        let control = &mut self.controls[index];
        if control.output.is_some() {
            return Err(FixedModelError::ResourceLimit("control termination"));
        }
        let (accepted_owner, selection, encoded) = control
            .accepted
            .as_ref()
            .ok_or(FixedModelError::InvalidIdentifier)?;
        if *accepted_owner != owner || selection.number != number {
            return Err(FixedModelError::AccessDenied);
        }
        let audit_reference = (self.tracking.is_some() && selection.operate_at.is_some())
            .then(|| control.operate_reference.clone());
        if control.detached {
            control
                .core
                .terminate(owner, number, termination)
                .map_err(|_| FixedModelError::AccessDenied)?;
            control.accepted = None;
            control.detached = false;
            if let Some(reference) = audit_reference {
                self.track_scheduled_termination(owner, &reference, termination);
            }
            return Ok(());
        }
        let variable = &self.variables[control.oper];
        let oper_name = ObjectName::DomainSpecific {
            domain_id: &variable.domain,
            item_id: &variable.item,
        };
        let bytes = match termination {
            CommandTermination::Success => {
                let mut value = decode_data(encoded).map_err(FixedModelError::Data)?;
                if let (Some(TypeDescription::Structure(schema)), Data::Structure(fields)) =
                    (&self.variable_types[control.oper], &mut value)
                    && let Some(index) = schema
                        .iter()
                        .position(|field| field.name.as_deref() == Some(b"operTm"))
                {
                    // IEC Tissue 143 distinguishes termination from scheduled acknowledgement.
                    *fields
                        .get_mut(index)
                        .ok_or(FixedModelError::InvalidComponentSchema)? = Data::UtcTime(&[0; 8]);
                }
                let mut bytes = Vec::new();
                encode_information_report(
                    &InformationReport {
                        variables: VariableAccess::ListOfVariables(vec![oper_name]),
                        results: vec![AccessResult::Success(value)],
                    },
                    InformationReportLimits::default(),
                    &mut bytes,
                )
                .map_err(FixedModelError::VariableAccess)?;
                bytes
            }
            CommandTermination::Failure { additional_cause } => application_error_named(
                &control.operate_reference,
                selection,
                additional_cause,
                Some((oper_name, encoded)),
            )?,
        };
        control
            .core
            .terminate(owner, number, termination)
            .map_err(|_| FixedModelError::AccessDenied)?;
        control.output = Some((owner, bytes));
        control.accepted = None;
        if let Some(reference) = audit_reference {
            self.track_scheduled_termination(owner, &reference, termination);
        }
        Ok(())
    }

    fn track_scheduled_termination(
        &mut self,
        owner: AssociationId,
        reference: &str,
        termination: CommandTermination,
    ) {
        use crate::service_tracking::{ServiceResult, TrackedService};
        let result = match termination {
            CommandTermination::Success => ServiceResult::Success,
            CommandTermination::Failure { .. } => ServiceResult::Failure {
                error_class: 7,
                error_code: 3,
            },
        };
        self.track_record(owner, TrackedService::Control, reference, result);
    }
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    pub(super) fn control_output(
        &mut self,
        owner: AssociationId,
        permit: &mut impl FnMut(AuthorizedService, &str) -> bool,
    ) -> Option<Vec<u8>> {
        use crate::service_tracking::{ServiceResult, TrackedService};
        let mut completed = Vec::new();
        for control in &mut self.controls {
            if !control.detached
                && matches!(control.core.state(), crate::control::ControlState::Scheduled { owner: scheduled, .. } if scheduled == owner)
            {
                if !permit(AuthorizedService::Control, &control.reference)
                    || !permit(AuthorizedService::Control, &control.operate_reference)
                {
                    let _ = control.core.cancel(owner, self.now);
                    control.disconnect(owner);
                    if self.tracking.is_some() {
                        completed.push((control.operate_reference.clone(), false));
                    }
                    continue;
                }
                let mut callback =
                    |operation: ControlOperation<'_>| control.handler.operate(operation);
                let outcome = control.core.poll(self.now, &mut callback);
                if matches!(outcome, Ok(Some(ControlOutcome::Completed))) {
                    control.accepted = None;
                    if self.tracking.is_some() {
                        completed.push((control.operate_reference.clone(), true));
                    }
                }
                if let Err(error) = outcome {
                    if self.tracking.is_some() {
                        completed.push((control.operate_reference.clone(), false));
                    }
                    let cause = match error {
                        crate::control::ControlError::Application(cause) => cause,
                        _ => 0,
                    };
                    if let Some((_, selection, encoded)) = control.accepted.take()
                        && let Ok(bytes) = application_error_named(
                            &control.operate_reference,
                            &selection,
                            cause,
                            matches!(
                                control.model,
                                ControlModel::DirectEnhanced
                                    | ControlModel::SelectBeforeOperateEnhanced
                            )
                            .then(|| {
                                let variable = &self.variables[control.oper];
                                (
                                    ObjectName::DomainSpecific {
                                        domain_id: &variable.domain,
                                        item_id: &variable.item,
                                    },
                                    encoded.as_slice(),
                                )
                            }),
                        )
                    {
                        control.output = Some((owner, bytes));
                    }
                }
            }
        }
        for (reference, success) in completed {
            self.track_record(
                owner,
                TrackedService::Control,
                &reference,
                if success {
                    ServiceResult::Success
                } else {
                    ServiceResult::Failure {
                        error_class: 7,
                        error_code: 3,
                    }
                },
            );
        }
        // Service every due connected object before selecting one outbound notification.
        // The object registry is bounded; queued diagnostics cannot starve accepted operations.
        let count = self.controls.len();
        for offset in 0..count {
            let index = (self.control_output_cursor % count + offset) % count;
            let control = &mut self.controls[index];
            if let Some((association, reference, bytes)) = &control.rejection
                && *association == owner
            {
                if permit(AuthorizedService::Control, &control.reference)
                    && permit(AuthorizedService::Control, reference)
                {
                    return Some(bytes.clone());
                }
                control.rejection = None;
            }
            if control
                .output
                .as_ref()
                .is_some_and(|(association, _)| *association == owner)
            {
                if permit(AuthorizedService::Control, &control.reference)
                    && permit(AuthorizedService::Control, &control.operate_reference)
                {
                    return control.output.as_ref().map(|(_, bytes)| bytes.clone());
                }
                control.output = None;
            }
        }
        None
    }
    pub(super) fn control_output_queued(&mut self, owner: AssociationId) -> bool {
        let count = self.controls.len();
        for offset in 0..count {
            let index = (self.control_output_cursor % count + offset) % count;
            let control = &mut self.controls[index];
            if control
                .rejection
                .as_ref()
                .is_some_and(|(association, _, _)| *association == owner)
            {
                control.rejection = None;
                self.control_output_cursor = (index + 1) % count;
                return true;
            }
            if control
                .output
                .as_ref()
                .is_some_and(|(association, _)| *association == owner)
            {
                control.output = None;
                self.control_output_cursor = (index + 1) % count;
                return true;
            }
        }
        false
    }
}
fn selection(
    schema: &TypeDescription,
    value: &Data<'_>,
) -> Result<Option<Selection>, FixedModelError> {
    let (TypeDescription::Structure(types), Data::Structure(values)) = (schema, value) else {
        return Ok(None);
    };
    let field = |name: &[u8]| {
        types
            .iter()
            .position(|t| t.name.as_deref() == Some(name))
            .and_then(|i| values.get(i))
    };
    let operate_at = match field(b"operTm") {
        None => None,
        Some(Data::UtcTime(time)) if time.len() == 8 => {
            let time: [u8; 8] = (*time).try_into().expect("UTC length");
            // The final octet carries quality; only seconds and fraction mark activation.
            (time[..7] != [0; 7]).then_some(time)
        }
        _ => return Ok(None),
    };
    let Some(Data::Structure(origin)) = field(b"origin") else {
        return Ok(None);
    };
    let [Data::Integer(category), Data::OctetString(identifier)] = origin.as_slice() else {
        return Ok(None);
    };
    if !(0..=8).contains(category) || identifier.len() > 64 {
        return Ok(None);
    }
    let Some(Data::Unsigned(number)) = field(b"ctlNum") else {
        return Ok(None);
    };
    let Ok(number) = u8::try_from(*number) else {
        return Ok(None);
    };
    let Some(Data::Boolean(test)) = field(b"Test") else {
        return Ok(None);
    };
    if !matches!(field(b"T"), Some(Data::UtcTime(_))) {
        return Ok(None);
    }
    let checks = match field(b"Check") {
        None => CheckOptions::default(),
        Some(Data::BitString(bits)) if bits.unused_bits == 6 && bits.bytes.len() == 1 => {
            CheckOptions::new(bits.bytes[0] & 0x40 != 0, bits.bytes[0] & 0x80 != 0)
        }
        _ => return Ok(None),
    };
    let Some(value) = field(b"ctlVal") else {
        return Ok(None);
    };
    let mut encoded = Vec::new();
    encode_data(value, &mut encoded).map_err(FixedModelError::Data)?;
    Ok(Some(Selection {
        value: encoded,
        origin: (
            u8::try_from(*category).map_err(|_| FixedModelError::InvalidIdentifier)?,
            identifier.to_vec(),
        ),
        number,
        test: *test,
        checks,
        operate_at,
    }))
}

fn application_error_named(
    name: &str,
    selection: &Selection,
    cause: u16,
    oper: Option<(ObjectName<'_>, &[u8])>,
) -> Result<Vec<u8>, FixedModelError> {
    let value = Data::Structure(vec![
        Data::VisibleString(name.as_bytes()),
        Data::Integer(1),
        Data::Structure(vec![
            Data::Integer(i64::from(selection.origin.0)),
            Data::OctetString(&selection.origin.1),
        ]),
        Data::Unsigned(u64::from(selection.number)),
        Data::Integer(i64::from(cause)),
    ]);
    let mut names = vec![ObjectName::VmdSpecific(b"LastApplError")];
    let mut results = vec![AccessResult::Success(value)];
    if let Some((name, encoded)) = oper {
        names.push(name);
        results.push(AccessResult::Success(
            decode_data(encoded).map_err(FixedModelError::Data)?,
        ));
    }
    let mut bytes = Vec::new();
    encode_information_report(
        &InformationReport {
            variables: VariableAccess::ListOfVariables(names),
            results,
        },
        InformationReportLimits::default(),
        &mut bytes,
    )
    .map_err(FixedModelError::VariableAccess)?;
    Ok(bytes)
}

#[cfg(test)]
pub(super) mod tests;
