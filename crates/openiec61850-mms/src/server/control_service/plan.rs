//! Immutable declaration plans shared by offline engineering and freestanding target binding.
use super::{
    BorrowedData, CallerMmsModel, CallerMmsValue, ControlBinding, ControlModel,
    ControlServiceError, ControlServiceLimits, ObjectName, VariableAccessError,
};
use crate::{
    caller_ied::control::validate_control_schema,
    variable_access::type_description::{self, BorrowedTypeDescription, decode_type_borrowed},
    writer,
};
mod startup;
pub use startup::{ControlPlansStartupFailure, install_control_plans};
/// Exact role within one original control configuration; no current command is retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlBindingRole {
    /// CO.Oper.
    Operate,
    /// CF.ctlModel.
    Model,
    /// Normal CO.SBO.
    Select,
    /// Enhanced CO.SBOw.
    SelectWithValue,
    /// Optional CO.Cancel.
    Cancel,
}
/// One immutable original declaration, suitable for static storage on a no-heap target.
#[derive(Clone, Copy, Debug)]
pub struct ControlBindingPlanAttribute<'a> {
    /// Role, independent of table position.
    pub role: ControlBindingRole,
    /// Exact original domain-specific name.
    pub name: ObjectName<'a>,
    /// Complete resolved declaration type, not a type inferred from a current value.
    pub encoded_type: &'a [u8],
}
/// Explicit bounded plan validation and original endpoint profile.
#[derive(Clone, Copy, Debug)]
pub struct ControlBindingPlanLimits {
    /// Original CO schema/Data/output profile used for endpoint binding.
    pub service: ControlServiceLimits,
    /// Aggregate domain/item/schema bytes; zero refuses attachment.
    pub maximum_encoded_bytes: usize,
}
impl Default for ControlBindingPlanLimits {
    fn default() -> Self {
        Self {
            service: ControlServiceLimits::default(),
            maximum_encoded_bytes: 1_048_576,
        }
    }
}
/// Structural engineering or target-binding refusal; no peer error mapping is implied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlBindingPlanError {
    /// Missing/duplicate/extra role or inconsistent control topology/configuration.
    Configuration,
    /// Aggregate byte quota, identifier/type quota or checked size overflow.
    Limits,
    /// Missing/different complete original target schema for this role.
    TargetSchema(ControlBindingRole),
    /// Original raw peer-write protection is absent for this role.
    TargetPermission(ControlBindingRole),
    /// Shared immutable name/type codec refused the source table.
    Codec(VariableAccessError),
    /// Original model, configuration/value, reference storage or endpoint profile refused.
    Endpoint(ControlServiceError),
}
impl core::fmt::Display for ControlBindingPlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Configuration => f.write_str("inconsistent control binding plan"),
            Self::Limits => f.write_str("control plan quota exceeded"),
            Self::TargetSchema(role) => {
                write!(f, "different or missing target schema for {role:?}")
            }
            Self::TargetPermission(role) => {
                write!(f, "unprotected target control attribute {role:?}")
            }
            Self::Codec(e) => e.fmt(f),
            Self::Endpoint(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for ControlBindingPlanError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            Self::Endpoint(e) => Some(e),
            _ => None,
        }
    }
}
impl From<VariableAccessError> for ControlBindingPlanError {
    fn from(e: VariableAccessError) -> Self {
        Self::Codec(e)
    }
}
impl From<ControlServiceError> for ControlBindingPlanError {
    fn from(e: ControlServiceError) -> Self {
        Self::Endpoint(e)
    }
}
/// Borrowed declaration table. Attachment/binding allocate nothing and import no live state.
#[derive(Clone, Copy, Debug)]
pub struct ControlBindingPlan<'a> {
    attributes: &'a [ControlBindingPlanAttribute<'a>],
    mode: ControlModel,
    limits: ControlBindingPlanLimits,
}
impl<'a> ControlBindingPlan<'a> {
    /// Validate a complete immutable table before it can verify a runtime model.
    /// Exactly Oper/ctlModel, the selected mode's SBO/SBOw and optional Cancel are accepted.
    /// Every name/type and aggregate byte quota is checked; source tables contain no values,
    /// authorization grants, handler, owner, selection or pending command. This does not
    /// establish normative IEC conformance, source authenticity or SCL-file identity.
    /// # Errors
    /// Incomplete/duplicate roles, invalid names/types, unsupported CO schema or exceeded quotas.
    pub fn attach(
        attributes: &'a [ControlBindingPlanAttribute<'a>],
        mode: ControlModel,
        limits: ControlBindingPlanLimits,
    ) -> Result<Self, ControlBindingPlanError> {
        if !(2..=4).contains(&attributes.len()) || limits.maximum_encoded_bytes == 0 {
            return Err(ControlBindingPlanError::Configuration);
        }
        let mut total = 0usize;
        for (index, attribute) in attributes.iter().enumerate() {
            if attributes[..index]
                .iter()
                .any(|other| other.role == attribute.role || other.name == attribute.name)
            {
                return Err(ControlBindingPlanError::Configuration);
            }
            let ObjectName::DomainSpecific { domain_id, item_id } = attribute.name else {
                return Err(ControlBindingPlanError::Configuration);
            };
            for size in [domain_id.len(), item_id.len(), attribute.encoded_type.len()] {
                total = total
                    .checked_add(size)
                    .filter(|n| *n <= limits.maximum_encoded_bytes)
                    .ok_or(ControlBindingPlanError::Limits)?;
            }
            writer::measured(|w| {
                type_description::encode_name_request(0, attribute.name, limits.service.types, w)
            })?;
            let schema = decode_type_borrowed(attribute.encoded_type, limits.service.types)?;
            match attribute.role {
                ControlBindingRole::Select
                    if !matches!(schema.node(), BorrowedTypeDescription::VisibleString(_)) =>
                {
                    return Err(ControlBindingPlanError::Configuration);
                }
                ControlBindingRole::Model
                    if !schema
                        .check_value(
                            BorrowedData::Integer(mode_number(mode)),
                            limits.service.types,
                            limits.service.write.data,
                        )
                        .map_err(|_| ControlBindingPlanError::Configuration)? =>
                {
                    return Err(ControlBindingPlanError::Configuration);
                }
                ControlBindingRole::Operate
                | ControlBindingRole::SelectWithValue
                | ControlBindingRole::Cancel => {
                    validate_control_schema(
                        schema,
                        limits.service.types,
                        limits.service.write.data,
                    )
                    .map_err(|_| ControlBindingPlanError::Configuration)?;
                }
                _ => {}
            }
        }
        let has = |role| attributes.iter().any(|a| a.role == role);
        if !has(ControlBindingRole::Operate)
            || !has(ControlBindingRole::Model)
            || has(ControlBindingRole::Select) != (mode == ControlModel::SelectBeforeOperate)
            || has(ControlBindingRole::SelectWithValue)
                != (mode == ControlModel::SelectBeforeOperateEnhanced)
        {
            return Err(ControlBindingPlanError::Configuration);
        }
        Ok(Self {
            attributes,
            mode,
            limits,
        })
    }
    /// Original immutable source declarations in their exported order.
    pub const fn attributes(&self) -> &'a [ControlBindingPlanAttribute<'a>] {
        self.attributes
    }
    /// Expected source control model, read by the offline producer from original CF.ctlModel.
    pub const fn mode(&self) -> ControlModel {
        self.mode
    }
    /// Declared endpoint/resource profile used by this plan.
    pub const fn limits(&self) -> ControlBindingPlanLimits {
        self.limits
    }
    /// Check every full original target schema, raw write protection and current ctlModel,
    /// then return a binding through the ordinary original-model resolver. Names in the
    /// result borrow target registration, never this plan; only canonical references borrow
    /// caller `references`. No values/permissions/owners or control state change. Quiesce
    /// engineering before installing a new endpoint; this is not a live control rebind.
    /// Schema/permission/ctlModel refusal preserves reference bytes; later topology/endpoint
    /// validation may use reference scratch. Source type equality does not compare live values.
    /// # Errors
    /// Original target schema, protection, mode/topology or endpoint/storage validation fails.
    pub fn bind<'out, 'name: 'out>(
        &self,
        model: &CallerMmsModel<'_, 'name, '_, '_>,
        references: &'out mut [u8],
    ) -> Result<ControlBinding<'out>, ControlBindingPlanError> {
        for attribute in self.attributes {
            let expected = decode_type_borrowed(attribute.encoded_type, self.limits.service.types)?;
            if model.get(attribute.name).and_then(CallerMmsValue::schema) != Some(expected) {
                return Err(ControlBindingPlanError::TargetSchema(attribute.role));
            }
            if model.writable(attribute.name) != Some(false) {
                return Err(ControlBindingPlanError::TargetPermission(attribute.role));
            }
            if attribute.role == ControlBindingRole::Model
                && model.get(attribute.name).and_then(|v| v.value().ok())
                    != Some(BorrowedData::Integer(mode_number(self.mode)))
            {
                return Err(ControlBindingPlanError::Configuration);
            }
        }
        let oper = self
            .attributes
            .iter()
            .find(|a| a.role == ControlBindingRole::Operate)
            .ok_or(ControlBindingPlanError::Configuration)?
            .name;
        let (binding, mode) =
            ControlBinding::from_model(model, oper, references, self.limits.service)?;
        if mode != self.mode {
            return Err(ControlBindingPlanError::Configuration);
        }
        for role in [
            ControlBindingRole::Operate,
            ControlBindingRole::Model,
            ControlBindingRole::Select,
            ControlBindingRole::SelectWithValue,
            ControlBindingRole::Cancel,
        ] {
            let expected = self
                .attributes
                .iter()
                .find(|a| a.role == role)
                .map(|a| a.name);
            let actual = match role {
                ControlBindingRole::Operate => Some(binding.oper),
                ControlBindingRole::Model => Some(binding.model),
                ControlBindingRole::Select => binding.sbo,
                ControlBindingRole::SelectWithValue => binding.sbow,
                ControlBindingRole::Cancel => binding.cancel,
            };
            if expected != actual {
                return Err(ControlBindingPlanError::Configuration);
            }
        }
        Ok(binding)
    }
}
pub(super) const fn mode_number(mode: ControlModel) -> i64 {
    match mode {
        ControlModel::Direct => 1,
        ControlModel::SelectBeforeOperate => 2,
        ControlModel::DirectEnhanced => 3,
        ControlModel::SelectBeforeOperateEnhanced => 4,
    }
}

/// Explicit application resources for a fresh SCL-derived control endpoint.
/// No resource or lifecycle policy is inferred from current process values.
pub struct ControlPlanInstallation<'a> {
    /// Monotonic timeout, retained-command limits and disconnect behavior; model must match plan.
    pub policy: crate::server::control::ControlPolicy,
    /// Retained scheduled ctlVal encoding.
    pub scheduled_value: &'a mut [u8],
    /// Retained scheduled origin identifier.
    pub scheduled_origin: &'a mut [u8],
    /// Independent selection, admitted-command and outcome storage.
    pub buffers: super::ControlServiceBuffers<'a>,
    /// Explicit actuator-failure mapping.
    pub failure: super::ControlFailureProfile,
}
impl ControlBindingPlan<'_> {
    /// Install a fresh idle endpoint over the actual original target model and common lifecycle.
    /// Checks the entire source/target binding and explicit mode before constructing the service.
    /// No raw write grant, handler, connection, implicit clock or I/O is installed. Returned
    /// endpoints compose with CallerMmsControlGroup and CallerMmsLocalDataServices as usual.
    /// Scratch reference bytes may change on refusal; retained command/output bytes do not.
    /// # Errors
    /// Explicit policy mode mismatch or original binding/service validation failure.
    pub fn install<'out, 'name: 'out, 'memory>(
        &self,
        model: &CallerMmsModel<'_, 'name, '_, '_>,
        references: &'out mut [u8],
        installation: ControlPlanInstallation<'memory>,
    ) -> Result<super::CallerMmsControlService<'out, 'memory>, ControlBindingPlanError> {
        if installation.policy.model != self.mode {
            return Err(ControlBindingPlanError::Configuration);
        }
        let binding = self.bind(model, references)?;
        let core = crate::server::control::CallerControlObject::new(
            installation.policy,
            installation.scheduled_value,
            installation.scheduled_origin,
        );
        Ok(super::CallerMmsControlService::new(
            binding,
            model,
            core,
            installation.buffers,
            self.limits.service,
            installation.failure,
        )?)
    }
}
