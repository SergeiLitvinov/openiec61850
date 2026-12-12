//! Bounded bridge from an owned SCL hierarchy to the fixed MMS server model.
//!
//! Standard baseline: IEC 61850-6:2009+A1:2018+A2:2024 CSV, Edition 2.2, and IEC
//! 61850-8-1:2011+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Display, Formatter};

use openiec61850_mms::data::{Data, encode_data};
use openiec61850_mms::variable_access::{ObjectName, type_description::TypeDescription};
mod caller_control;
mod caller_data_set;
pub use caller_control::{
    SclCallerControlPlanError, SclCallerControlPlanRequest, caller_control_plan_from_document,
    caller_control_plan_from_engineering,
};
mod configuration;
mod enum_rule;
mod materialized;
pub(crate) use enum_rule::EnumRule;
type SclDeclaration = (TypeDescription, Data<'static>, Option<EnumRule>);
mod object_arrays;
mod source_generation;
pub use caller_data_set::{
    SclCallerDataSetPlanError, SclCallerDataSetPlanRequest, caller_data_set_plan_from_document,
    caller_data_set_plan_from_engineering,
};
pub use configuration::{
    PreparedSclModel, SclBuildError, SclBuildLimits, SclEngineeringBuildRequest,
    fixed_model_from_document, fixed_model_from_engineering,
};
pub use source_generation::{
    StaticModelGeneration, StaticModelGenerationError, generate_static_model_from_document,
};
mod triggers;
mod type_metadata;
use materialized::MaterializedData;
use openiec61850_scl::instance_model::{
    AttributeOverride, DataObjectInstance, InstanceModel, LogicalNodeInstance, PathComponent,
};
use openiec61850_scl::type_model::{DataAttribute, DataObjectMember, TypeModel};

use crate::fixed_model::{FixedMmsModel, FixedModelError, FixedModelLimits, FixedVariable};

/// IED and access point selected from one owned SCL runtime hierarchy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SclServerSelection<'a> {
    /// Exact `IED/@name`.
    pub ied_name: &'a str,
    /// Exact `AccessPoint/@name` within the IED.
    pub access_point_name: &'a str,
}

/// Initialize a domain variable with the four L2 PhyComAddr fields from an
/// explicitly selected SCL GSE/SMV destination. Call during model setup.
/// Absent VLAN fields take the model's zero defaults. The destination retains
/// its original VLAN presence for publisher configuration.
///
/// # Errors
/// Rejects invalid address parameters, incompatible target schemas and failed
/// local updates. The model retains its previous value on failure.
pub fn initialize_phycomaddr(
    model: &mut FixedMmsModel,
    domain: &[u8],
    item: &[u8],
    source: &openiec61850_scl::engineering::CommunicationControl,
) -> Result<(), SclModelError> {
    use openiec61850_mms::ied::scl_values::PHYCOMADDR_FIELDS;
    use openiec61850_mms::variable_access::{VariableSpecification, WriteResult};
    use openiec61850_scl::engineering::ControlBlockKind;
    if !matches!(
        source.kind,
        ControlBlockKind::Goose | ControlBlockKind::SampledValue
    ) {
        return Err(SclModelError::UnsupportedShape(
            "expected GSE or SMV destination".into(),
        ));
    }
    let address = source
        .ethernet_destination()
        .map_err(|error| SclModelError::InvalidValue(format!("{error}")))?;
    let schema = model
        .declarations()
        .find(|(v, _)| v.domain == domain && v.item == item)
        .and_then(|(_, schema)| schema);
    if !matches!(schema, Some(TypeDescription::Structure(fields)) if fields.len() == PHYCOMADDR_FIELDS.len()
        && fields.iter().zip(PHYCOMADDR_FIELDS).all(|(field, (name, ty))| field.name.as_deref() == Some(name) && field.description == ty))
    {
        return Err(SclModelError::UnsupportedShape(
            "expected L2 PhyComAddr variable".into(),
        ));
    }
    let selection = VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: domain,
            item_id: item,
        },
        alternate_access: None,
    };
    let value = Data::Structure(vec![
        Data::OctetString(&address.mac),
        Data::Unsigned(u64::from(address.vlan_priority.unwrap_or(0))),
        Data::Unsigned(u64::from(address.vlan_id.unwrap_or(0))),
        Data::Unsigned(u64::from(address.app_id)),
    ]);
    match model
        .update_local(&selection, &value)
        .map_err(SclModelError::Fixed)?
    {
        WriteResult::Success => Ok(()),
        WriteResult::Failure(code) => Err(SclModelError::InvalidValue(format!(
            "PhyComAddr Write failed ({code})"
        ))),
    }
}

/// SCL-to-fixed-model construction failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SclModelError {
    /// The selected IED is absent.
    UnknownIed,
    /// The selected access point is absent below the IED.
    UnknownAccessPoint,
    /// A selected runtime logical node has no matching checked instance/type model.
    UnknownLogicalNode,
    /// The selected SCL model contains a shape not yet mapped to a fixed MMS named variable.
    UnsupportedShape(String),
    /// A scalar SCL basic type is not yet materialized as MMS Data.
    UnsupportedBasicType(String),
    /// A checked lexical value could not be converted to its MMS representation.
    InvalidValue(String),
    /// The resulting bounded fixed model is invalid.
    Fixed(FixedModelError),
}

impl Display for SclModelError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIed => formatter.write_str("selected SCL IED does not exist"),
            Self::UnknownAccessPoint => {
                formatter.write_str("selected SCL access point does not exist")
            }
            Self::UnknownLogicalNode => {
                formatter.write_str("selected SCL logical node type does not exist")
            }
            Self::UnsupportedShape(path) => write!(formatter, "unsupported SCL shape {path}"),
            Self::UnsupportedBasicType(kind) => {
                write!(formatter, "unsupported SCL basic type {kind}")
            }
            Self::InvalidValue(path) => write!(formatter, "invalid SCL runtime value {path}"),
            Self::Fixed(error) => error.fmt(formatter),
        }
    }
}

/// Materializes supported DA declarations below one selected IED/AP.
///
/// Supported values are BOOLEAN, signed/unsigned integers, finite FLOAT32/FLOAT64 initial values,
/// Octet64 binary strings, Enum, and visible strings. Instance DAI
/// values override template `Val`; absent values receive deterministic type-safe defaults. Nested
/// SDO paths are flattened into MMS item identifiers, while structured DA/BDA declarations retain
/// their declaration order in MMS `Structure` values. DA/BDA arrays become bounded MMS `Array`
/// values; SDO arrays and other unmapped basic types fail closed. Each variable also receives a
/// declaration-derived type schema, including integer precision and string capacity. Type-tree
/// limits are checked before materializing values. Generated schemas constrain subsequent writes.
/// Enum uses the smallest of 8/16/32 bits fitting all declared ordinals (provisional profile);
/// complete CDC semantics and enumeration membership are not inferred from this wire schema.
///
/// # Errors
///
/// Returns [`SclModelError`] for an unknown selection, unsupported shape/type, invalid value, or
/// fixed-model validation failure.
#[allow(
    clippy::too_many_arguments,
    reason = "identity, selection, model and explicit resource policy are independent inputs"
)]
pub fn fixed_model_from_instances(
    scl: &InstanceModel,
    selection: SclServerSelection<'_>,
    vendor: &[u8],
    model: &[u8],
    revision: &[u8],
    limits: FixedModelLimits,
) -> Result<FixedMmsModel, SclModelError> {
    materialize_instances(scl, selection, None, vendor, model, revision, limits)
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn materialize_instances(
    scl: &InstanceModel,
    selection: SclServerSelection<'_>,
    setting_scope: Option<(&str, u32)>,
    vendor: &[u8],
    model: &[u8],
    revision: &[u8],
    limits: FixedModelLimits,
) -> Result<FixedMmsModel, SclModelError> {
    let mut ieds = scl
        .runtime
        .ieds
        .iter()
        .filter(|ied| ied.name == selection.ied_name);
    let ied = ieds.next().ok_or(SclModelError::UnknownIed)?;
    if ieds.next().is_some() {
        return Err(SclModelError::UnsupportedShape(format!(
            "ambiguous IED {}",
            selection.ied_name
        )));
    }
    let mut access_points = ied
        .access_points
        .iter()
        .filter(|access_point| access_point.name == selection.access_point_name);
    let access_point = access_points
        .next()
        .ok_or(SclModelError::UnknownAccessPoint)?;
    if access_points.next().is_some() {
        return Err(SclModelError::UnsupportedShape(format!(
            "ambiguous access point {}",
            selection.access_point_name
        )));
    }
    let mut variables = Vec::new();
    let mut descriptions = Vec::new();
    let mut device_instances = BTreeSet::new();
    for device in &access_point.logical_devices {
        if setting_scope.is_some_and(|(selected, _)| device.inst != selected) {
            continue;
        }
        if !device_instances.insert(device.inst.as_str()) {
            return Err(SclModelError::UnsupportedShape(format!(
                "ambiguous logical device {}",
                device.inst
            )));
        }
        let domain = device.ld_name.clone().unwrap_or_else(|| {
            let mut value = ied.name.clone();
            value.push_str(&device.inst);
            value
        });
        for node in &device.logical_nodes {
            let node_name = format!("{}{}{}", node.prefix, node.class, node.inst);
            let mut node_instances = scl.logical_nodes.iter().filter(|instance| {
                instance.ied_name == ied.name
                    && instance.access_point_name == access_point.name
                    && instance.logical_device_inst == device.inst
                    && instance.name == node_name
            });
            let node_instance = node_instances.next();
            if node_instances.next().is_some()
                || node_instance.is_some_and(|instance| instance.type_id != node.ln_type)
            {
                return Err(SclModelError::UnsupportedShape(format!(
                    "invalid instance identity {domain}/{node_name}"
                )));
            }
            append_node_variables(
                &scl.types,
                node_instance,
                &node.ln_type,
                &domain,
                &node_name,
                &mut variables,
                &mut descriptions,
                limits,
                setting_scope.map(|(_, group)| group),
            )?;
        }
    }
    if let Some((device, _)) = setting_scope
        && !device_instances.contains(device)
    {
        return Err(SclModelError::UnsupportedShape(format!(
            "missing logical device {device}"
        )));
    }
    let declarations: Vec<_> = variables
        .iter()
        .map(|variable| (variable.domain.clone(), variable.item.clone()))
        .zip(descriptions)
        .collect();
    let mut result = FixedMmsModel::new_variables(vendor, model, revision, variables, limits)
        .map_err(SclModelError::Fixed)?;
    for (index, ((domain, item), (description, policy, rule))) in
        declarations.into_iter().enumerate()
    {
        result
            .set_variable_type(
                ObjectName::DomainSpecific {
                    domain_id: &domain,
                    item_id: &item,
                },
                description,
            )
            .map_err(SclModelError::Fixed)?;
        result.trigger_policies[index] = Some(policy);
        result.enum_rules[index] = rule;
    }
    Ok(result)
}

#[allow(
    clippy::too_many_arguments,
    reason = "SCL selection, parallel value/schema output and resource policy are independent"
)]
fn append_node_variables(
    types: &TypeModel,
    instance: Option<&LogicalNodeInstance>,
    type_id: &str,
    domain: &str,
    node_name: &str,
    variables: &mut Vec<FixedVariable>,
    descriptions: &mut Vec<SclDeclaration>,
    limits: FixedModelLimits,
    setting_group: Option<u32>,
) -> Result<(), SclModelError> {
    let node_type = types
        .logical_node_types
        .iter()
        .find(|kind| kind.id == type_id)
        .ok_or(SclModelError::UnknownLogicalNode)?;
    if let Some(instance) = instance {
        for object in &instance.data_objects {
            if object.index.is_some()
                || !node_type
                    .data_objects
                    .iter()
                    .any(|item| item.name == object.name)
            {
                return Err(SclModelError::UnsupportedShape(format!(
                    "invalid DOI {node_name}/{}",
                    object.name
                )));
            }
        }
    }
    for object in &node_type.data_objects {
        let object_type = types
            .data_object_types
            .iter()
            .find(|kind| kind.id == object.type_id)
            .ok_or_else(|| SclModelError::UnsupportedShape(object.name.clone()))?;
        let mut instance_objects = instance
            .into_iter()
            .flat_map(|node| &node.data_objects)
            .filter(|item| item.name == object.name && item.index.is_none());
        let instance_object = instance_objects.next();
        if instance_objects.next().is_some() {
            return Err(SclModelError::UnsupportedShape(format!(
                "ambiguous DOI {node_name}/{}",
                object.name
            )));
        }
        let projected = instance_object.map(|o| o.effective_type(object_type));
        let object_type = projected.as_deref().unwrap_or(object_type);
        if let Some(instance_object) = instance_object {
            for item in &instance_object.overrides {
                instance_object
                    .validate_path(types, object_type, &item.path)
                    .map_err(|_| {
                        SclModelError::UnsupportedShape(format!(
                            "invalid DAI {node_name}/{}${}",
                            object.name,
                            path_text(&item.path)
                        ))
                    })?;
            }
        }
        let mut object_names = vec![object.name.clone()];
        let mut instance_path = Vec::new();
        append_data_object_variables(
            types,
            instance_object,
            object_type,
            domain,
            node_name,
            &mut object_names,
            &mut instance_path,
            variables,
            descriptions,
            limits,
            setting_group,
        )?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "recursive SCL path and bounded MMS output are separate state"
)]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn append_data_object_variables(
    types: &TypeModel,
    instance: Option<&DataObjectInstance>,
    object_type: &openiec61850_scl::type_model::DataObjectType,
    domain: &str,
    node_name: &str,
    object_names: &mut Vec<String>,
    instance_path: &mut Vec<PathComponent>,
    variables: &mut Vec<FixedVariable>,
    descriptions: &mut Vec<SclDeclaration>,
    limits: FixedModelLimits,
    setting_group: Option<u32>,
) -> Result<(), SclModelError> {
    for member in &object_type.members {
        match member {
            DataObjectMember::Structured(reference, count) => {
                let nested_type = types
                    .data_object_types
                    .iter()
                    .find(|kind| kind.id == reference.type_id)
                    .ok_or_else(|| SclModelError::UnsupportedShape(reference.name.clone()))?;
                object_names.push(reference.name.clone());
                let count = instance.map_or(*count, |o| {
                    o.member_count(instance_path, &reference.name, *count)
                });
                if count != 0 {
                    object_arrays::append(
                        types,
                        instance,
                        nested_type,
                        count,
                        domain,
                        node_name,
                        object_names,
                        instance_path,
                        variables,
                        descriptions,
                        limits,
                        setting_group,
                    )?;
                    object_names.pop();
                    continue;
                }
                instance_path.push(PathComponent {
                    name: reference.name.clone(),
                    index: None,
                });
                append_data_object_variables(
                    types,
                    instance,
                    nested_type,
                    domain,
                    node_name,
                    object_names,
                    instance_path,
                    variables,
                    descriptions,
                    limits,
                    setting_group,
                )?;
                instance_path.pop();
                object_names.pop();
            }
            DataObjectMember::Attribute(attribute) => {
                let Some(fc) = &attribute.functional_constraint else {
                    return Err(SclModelError::UnsupportedShape(attribute.name.clone()));
                };
                if setting_group.is_some() && !matches!(fc.as_str(), "SG" | "SE") {
                    continue;
                }
                if variables.len() >= limits.max_variables {
                    return Err(SclModelError::Fixed(FixedModelError::ResourceLimit(
                        "variable",
                    )));
                }
                instance_path.push(PathComponent {
                    name: attribute.name.clone(),
                    index: None,
                });
                let description =
                    type_metadata::describe(types, attribute, instance, instance_path, limits)?;
                let mut remaining_values = openiec61850_mms::data::DataLimits::default().max_values;
                let data = attribute_data(
                    types,
                    attribute,
                    &description,
                    instance,
                    instance_path,
                    &mut remaining_values,
                    setting_group,
                )?;
                instance_path.pop();
                let mut encoded_value = Vec::new();
                encode_data(&data.as_data(), &mut encoded_value)
                    .map_err(|_| SclModelError::InvalidValue(attribute.name.clone()))?;
                variables.push(FixedVariable {
                    domain: domain.as_bytes().to_vec(),
                    item: format!(
                        "{node_name}${fc}${}${}",
                        object_names.join("$"),
                        attribute.name
                    )
                    .into_bytes(),
                    encoded_value,
                });
                let rule =
                    enum_rule::Declaration::Attribute(attribute).rule(types, &description)?;
                descriptions.push((
                    description,
                    triggers::attribute_policy(&data.as_data(), attribute),
                    rule,
                ));
            }
        }
    }
    Ok(())
}

fn exact_override<'a>(
    overrides: &'a [AttributeOverride],
    path: &[PathComponent],
) -> Result<Option<&'a AttributeOverride>, SclModelError> {
    let mut matching = overrides.iter().filter(|item| item.path == path);
    let selected = matching.next();
    if matching.next().is_some() {
        return Err(SclModelError::UnsupportedShape(format!(
            "ambiguous DAI {}",
            path_text(path)
        )));
    }
    Ok(selected)
}

// Call only after describing this declaration tree against the same immutable TypeModel.
// In particular, describe validates enum declarations before any array values are expanded.
fn attribute_data<'a>(
    types: &'a TypeModel,
    attribute: &'a DataAttribute,
    description: &TypeDescription,
    instance: Option<&'a DataObjectInstance>,
    path: &mut Vec<PathComponent>,
    remaining_values: &mut usize,
    setting_group: Option<u32>,
) -> Result<MaterializedData<'a>, SclModelError> {
    let template_value = select_initial(
        &attribute.initial_values,
        |value| (value.setting_group, value.lexical.as_str()),
        types,
        attribute,
        path,
        setting_group,
    )?;
    let size = instance.map_or(attribute.count, |o| {
        o.member_count(&path[..path.len() - 1], &attribute.name, attribute.count)
    });
    let (expected, element_type) = match description {
        TypeDescription::Array { count, element } => (*count, element.as_ref()),
        scalar => (0, scalar),
    };
    if size != expected {
        return Err(SclModelError::UnsupportedShape(format!(
            "{} has count {size}, expected {expected}",
            path_text(path)
        )));
    }
    if size != 0 {
        if attribute.basic_type == "Struct"
            && exact_override(instance.map_or(&[], |item| item.overrides.as_slice()), path)?
                .is_some_and(|item| !item.values.is_empty())
        {
            return Err(SclModelError::InvalidValue(path_text(path)));
        }
        let count =
            usize::try_from(size).map_err(|_| SclModelError::UnsupportedShape(path_text(path)))?;
        claim_value(remaining_values, path)?;
        if count > *remaining_values {
            return Err(SclModelError::UnsupportedShape(path_text(path)));
        }
        let mut values = Vec::with_capacity(count);
        for index in 0..size {
            path.last_mut().expect("attribute path").index = Some(index);
            values.push(attribute_element_data(
                types,
                attribute,
                element_type,
                template_value,
                instance,
                path,
                remaining_values,
                setting_group,
            )?);
        }
        path.last_mut().expect("attribute path").index = None;
        return Ok(MaterializedData::Array(values));
    }
    attribute_element_data(
        types,
        attribute,
        element_type,
        template_value,
        instance,
        path,
        remaining_values,
        setting_group,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "materialize a selected value against its declaration and shared MMS element type"
)]
fn attribute_element_data<'a>(
    types: &'a TypeModel,
    attribute: &'a DataAttribute,
    description: &TypeDescription,
    template_value: Option<&'a str>,
    instance: Option<&'a DataObjectInstance>,
    path: &mut Vec<PathComponent>,
    remaining_values: &mut usize,
    setting_group: Option<u32>,
) -> Result<MaterializedData<'a>, SclModelError> {
    claim_value(remaining_values, path)?;
    let overrides = exact_override(instance.map_or(&[], |item| item.overrides.as_slice()), path)?;
    if attribute.basic_type == "Struct" {
        if overrides.is_some_and(|item| !item.values.is_empty()) {
            return Err(SclModelError::InvalidValue(path_text(path)));
        }
        let structure = attribute
            .type_id
            .as_ref()
            .and_then(|id| {
                types
                    .data_attribute_types
                    .iter()
                    .find(|kind| &kind.id == id)
            })
            .ok_or_else(|| SclModelError::UnsupportedShape(path_text(path)))?;
        let TypeDescription::Structure(fields) = description else {
            return Err(SclModelError::UnsupportedShape(path_text(path)));
        };
        if fields.len() != structure.attributes.len() {
            return Err(SclModelError::UnsupportedShape(path_text(path)));
        }
        let mut values = Vec::with_capacity(fields.len());
        for (member, field) in structure.attributes.iter().zip(fields) {
            path.push(PathComponent {
                name: member.name.clone(),
                index: None,
            });
            values.push(attribute_data(
                types,
                member,
                &field.description,
                instance,
                path,
                remaining_values,
                setting_group,
            )?);
            path.pop();
        }
        return Ok(MaterializedData::Structure(values));
    }
    let override_value = select_initial(
        overrides.map_or(&[], |item| item.values.as_slice()),
        |value| (value.setting_group, value.lexical.as_str()),
        types,
        attribute,
        path,
        setting_group,
    )?;
    if attribute.basic_type == "PhyComAddr" {
        for _ in openiec61850_mms::ied::scl_values::PHYCOMADDR_FIELDS {
            claim_value(remaining_values, path)?;
        }
    }
    scalar_data(types, attribute, override_value.or(template_value))
}

fn select_initial<'a, T>(
    values: &'a [T],
    fields: impl Fn(&'a T) -> (Option<u32>, &'a str),
    types: &TypeModel,
    attribute: &DataAttribute,
    path: &[PathComponent],
    setting_group: Option<u32>,
) -> Result<Option<&'a str>, SclModelError> {
    use openiec61850_scl::type_model::{LexicalValueStatus, lexical_value_status};

    let mut groups = BTreeSet::new();
    let mut default = None;
    let mut selected = None;
    for value in values {
        let (group, lexical) = fields(value);
        if values.len() > 1 && !groups.insert(group) {
            return Err(SclModelError::InvalidValue(format!(
                "duplicate Val group at {}",
                path_text(path)
            )));
        }
        match lexical_value_status(types, attribute, lexical) {
            LexicalValueStatus::Valid => {}
            LexicalValueStatus::Unsupported if attribute.basic_type != "Struct" => {
                return Err(SclModelError::UnsupportedBasicType(
                    attribute.basic_type.clone(),
                ));
            }
            _ => return Err(SclModelError::InvalidValue(path_text(path))),
        }
        if group.is_none() {
            default = Some(lexical);
        } else if group == setting_group {
            selected = Some(lexical);
        }
    }
    Ok(selected.or(default))
}

fn claim_value(remaining_values: &mut usize, path: &[PathComponent]) -> Result<(), SclModelError> {
    if *remaining_values == 0 {
        return Err(SclModelError::UnsupportedShape(path_text(path)));
    }
    *remaining_values -= 1;
    Ok(())
}

fn path_text(path: &[PathComponent]) -> String {
    path.iter()
        .map(|component| match component.index {
            Some(index) => format!("{}[{index}]", component.name),
            None => component.name.clone(),
        })
        .collect::<Vec<_>>()
        .join("$")
}

fn scalar_data<'a>(
    types: &'a TypeModel,
    attribute: &'a DataAttribute,
    lexical: Option<&'a str>,
) -> Result<MaterializedData<'a>, SclModelError> {
    let lexical = lexical
        .map(|value| openiec61850_scl::lexical::normalize_value(&attribute.basic_type, value));
    if openiec61850_scl::lexical::bit_string_width(&attribute.basic_type).is_some() {
        return openiec61850_scl::lexical::SclBitString::from_lexical(
            &attribute.basic_type,
            lexical,
        )
        .map(MaterializedData::Bits)
        .ok_or_else(|| SclModelError::InvalidValue(attribute.name.clone()));
    }
    let value = lexical.unwrap_or_default();
    if openiec61850_scl::lexical::visible_string_max(&attribute.basic_type).is_some() {
        return Ok(MaterializedData::Scalar(Data::VisibleString(
            value.as_bytes(),
        )));
    }
    let scalar = match attribute.basic_type.as_str() {
        "PhyComAddr" if lexical.is_none() => {
            return Ok(MaterializedData::Structure(vec![
                MaterializedData::Octets(vec![0; 6]),
                MaterializedData::Scalar(Data::Unsigned(0)),
                MaterializedData::Scalar(Data::Unsigned(0)),
                MaterializedData::Scalar(Data::Unsigned(0)),
            ]));
        }
        "Timestamp" => {
            return lexical
                .map_or(Some([0; 8]), openiec61850_scl::lexical::decode_timestamp)
                .map(MaterializedData::Utc)
                .ok_or_else(|| SclModelError::InvalidValue(attribute.name.clone()));
        }
        "EntryTime" => {
            return lexical
                .map_or(Some([0; 6]), openiec61850_scl::lexical::decode_entry_time)
                .map(MaterializedData::EntryTime)
                .ok_or_else(|| SclModelError::InvalidValue(attribute.name.clone()));
        }
        "EntryID" => {
            return lexical
                .map_or(Some([0; 8]), openiec61850_scl::lexical::decode_entry_id)
                .map(MaterializedData::EntryId)
                .ok_or_else(|| SclModelError::InvalidValue(attribute.name.clone()));
        }
        "Unicode255" => Ok(Data::MmsString(value.as_bytes())),
        "ObjRef" => Ok(Data::VisibleString(value.as_bytes())),
        "Currency" if value.len() <= 3 => Ok(Data::VisibleString(value.as_bytes())),
        "Octet64" => {
            return openiec61850_scl::lexical::decode_octet64(value)
                .map(MaterializedData::Octets)
                .ok_or_else(|| SclModelError::InvalidValue(attribute.name.clone()));
        }
        "FLOAT32" => return MaterializedData::float32(lexical.unwrap_or("0"), &attribute.name),
        "FLOAT64" => return MaterializedData::float64(lexical.unwrap_or("0"), &attribute.name),
        kind @ ("BOOLEAN" | "INT8" | "INT16" | "INT24" | "INT32" | "INT64" | "INT8U" | "INT16U"
        | "INT24U" | "INT32U") => {
            openiec61850_mms::ied::scl_values::parse_discrete_val(kind, lexical.unwrap_or("0"))
                .ok_or_else(|| SclModelError::InvalidValue(attribute.name.clone()))
        }
        "Enum" => {
            let entry = openiec61850_scl::type_model::initial_enum_entry(types, attribute, lexical)
                .ok_or_else(|| SclModelError::InvalidValue(attribute.name.clone()))?;
            return Ok(MaterializedData::Scalar(Data::Integer(i64::from(
                entry.ordinal,
            ))));
        }
        kind => Err(SclModelError::UnsupportedBasicType(kind.to_owned())),
    }?;
    Ok(MaterializedData::Scalar(scalar))
}

impl Error for SclModelError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Fixed(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openiec61850_mms::variable_access::{
        ObjectName, ReadRequest, VariableAccess, VariableAccessLimits,
        decode_read_response_with_limits, encode_read_request_with_limits,
    };
    use openiec61850_scl::instance_model::{InstanceLimits, generate as generate_instances};
    use openiec61850_scl::model::DocumentKind;
    use openiec61850_scl::runtime::RuntimeLimits;
    use openiec61850_scl::version::{CompatibilityPolicy, SclEdition};

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the SCL fixture and its MMS readback in one test"
    )]
    fn materializes_scalar_mms_values_from_checked_instances() {
        let input = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="server"/><IED name="IED1"><AccessPoint name="AP1"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="T0"><DOI name="Beh"><DAI name="stVal"><Val>&#160;on</Val></DAI></DOI></LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="T0" lnClass="LLN0"><DO name="Beh" type="D0"/><DO name="Health" type="D1"/></LNodeType><DOType id="D0" cdc="ENS"><DA name="stVal" bType="Enum" type="E" fc="ST"/></DOType><DOType id="D1" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"><Val>true</Val></DA><DA name="dst" bType="PhyComAddr" fc="CF"/></DOType><EnumType id="E"><EnumVal ord="1">&#160;on</EnumVal><EnumVal ord="2">off</EnumVal></EnumType></DataTypeTemplates></SCL>"#;
        let mut instances = generate_instances(
            input,
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            RuntimeLimits::default(),
            openiec61850_scl::type_model::TypeModelLimits::default(),
            InstanceLimits::default(),
        )
        .expect("instances");
        let set_health = |instances: &mut InstanceModel, value: &str| {
            let attribute = &mut instances.types.data_object_types[1].members[0];
            let openiec61850_scl::type_model::DataObjectMember::Attribute(attribute) = attribute
            else {
                panic!("expected Health attribute");
            };
            attribute.initial_values[0].lexical = value.into();
        };
        let build = |instances: &InstanceModel| {
            fixed_model_from_instances(
                instances,
                SclServerSelection {
                    ied_name: "IED1",
                    access_point_name: "AP1",
                },
                b"open-libiec61850",
                b"scl-scalars",
                env!("CARGO_PKG_VERSION").as_bytes(),
                FixedModelLimits::default(),
            )
        };
        let mut grouped = instances.clone();
        let openiec61850_scl::type_model::DataObjectMember::Attribute(grouped_attribute) =
            &mut grouped.types.data_object_types[1].members[0]
        else {
            panic!("expected Health attribute");
        };
        grouped_attribute.initial_values[0].setting_group = Some(2);
        let grouped_model = build(&grouped).expect("unscoped model with group-only initial value");
        let health = grouped_model
            .declarations()
            .find(|(variable, _)| variable.item == b"LLN0$ST$Health$stVal")
            .unwrap()
            .0;
        assert_eq!(health.encoded_value, [0x83, 1, 0]);
        set_health(&mut instances, "not-a-boolean");
        assert!(matches!(
            build(&instances),
            Err(SclModelError::InvalidValue(_))
        ));
        set_health(&mut instances, " true ");
        let mut edited = instances.clone();
        let openiec61850_scl::type_model::DataObjectMember::Attribute(attribute) =
            &mut edited.types.data_object_types[1].members[0]
        else {
            panic!("expected Health attribute");
        };
        attribute
            .initial_values
            .push(openiec61850_scl::type_model::InitialValue {
                setting_group: Some(2),
                lexical: "not-a-boolean".into(),
            });
        assert!(matches!(
            build(&edited),
            Err(SclModelError::InvalidValue(_))
        ));
        let mut edited = instances.clone();
        edited.logical_nodes[0].data_objects[0].overrides[0]
            .values
            .push(openiec61850_scl::instance_model::InstanceValue {
                setting_group: Some(2),
                lexical: "undefined-enum-label".into(),
            });
        assert!(matches!(
            build(&edited),
            Err(SclModelError::InvalidValue(_))
        ));
        let mut conflict = instances.types.enum_types[0].values[0].clone();
        conflict.value = " third-label ".into();
        instances.types.enum_types[0].values.push(conflict);
        assert!(build(&instances).is_err());
        instances.types.enum_types[0].values.pop();

        let mut edited = instances.clone();
        edited.runtime.ieds.push(edited.runtime.ieds[0].clone());
        assert!(
            matches!(build(&edited), Err(SclModelError::UnsupportedShape(reason)) if reason == "ambiguous IED IED1")
        );
        edited.runtime.ieds.pop();
        let access_points = &mut edited.runtime.ieds[0].access_points;
        access_points.push(access_points[0].clone());
        assert!(
            matches!(build(&edited), Err(SclModelError::UnsupportedShape(reason)) if reason == "ambiguous access point AP1")
        );
        edited.runtime.ieds[0].access_points.pop();
        let devices = &mut edited.runtime.ieds[0].access_points[0].logical_devices;
        let mut duplicate_device = devices[0].clone();
        duplicate_device.ld_name = Some("DifferentDomain".into());
        devices.push(duplicate_device);
        assert!(
            matches!(build(&edited), Err(SclModelError::UnsupportedShape(reason)) if reason == "ambiguous logical device LD0")
        );
        edited.runtime.ieds[0].access_points[0]
            .logical_devices
            .pop();
        let objects = &mut edited.logical_nodes[0].data_objects;
        objects.push(objects[0].clone());
        assert!(
            matches!(build(&edited), Err(SclModelError::UnsupportedShape(reason)) if reason == "ambiguous DOI LLN0/Beh")
        );
        edited.logical_nodes[0].data_objects.pop();
        let overrides = &mut edited.logical_nodes[0].data_objects[0].overrides;
        overrides.push(overrides[0].clone());
        assert!(
            matches!(build(&edited), Err(SclModelError::UnsupportedShape(reason)) if reason == "ambiguous DAI stVal")
        );
        edited.logical_nodes[0].data_objects[0].overrides.pop();
        let values = &mut edited.logical_nodes[0].data_objects[0].overrides[0].values;
        values.push(values[0].clone());
        assert!(
            matches!(build(&edited), Err(SclModelError::InvalidValue(reason)) if reason == "duplicate Val group at stVal")
        );
        edited.logical_nodes[0].data_objects[0].overrides[0]
            .values
            .pop();
        edited.logical_nodes.push(edited.logical_nodes[0].clone());
        assert!(
            matches!(build(&edited), Err(SclModelError::UnsupportedShape(reason)) if reason == "invalid instance identity IED1LD0/LLN0")
        );
        edited.logical_nodes.pop();
        edited.logical_nodes[0].type_id = "different".into();
        assert!(
            matches!(build(&edited), Err(SclModelError::UnsupportedShape(reason)) if reason == "invalid instance identity IED1LD0/LLN0")
        );

        let mut model = build(&instances).expect("scalar model");
        let mut request = Vec::new();
        encode_read_request_with_limits(
            1,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![
                    ObjectName::DomainSpecific {
                        domain_id: b"IED1LD0",
                        item_id: b"LLN0$ST$Beh$stVal",
                    },
                    ObjectName::DomainSpecific {
                        domain_id: b"IED1LD0",
                        item_id: b"LLN0$ST$Health$stVal",
                    },
                    ObjectName::DomainSpecific {
                        domain_id: b"IED1LD0",
                        item_id: b"LLN0$CF$Health$dst",
                    },
                ]),
            },
            VariableAccessLimits::default(),
            &mut request,
        )
        .expect("Read request");
        let response = model.dispatch(&request).expect("Read");
        let (_, response) =
            decode_read_response_with_limits(&response, VariableAccessLimits::default())
                .expect("Read response");
        assert!(matches!(
            response.results.as_slice(),
            [
                openiec61850_mms::variable_access::AccessResult::Success(Data::Integer(1)),
                openiec61850_mms::variable_access::AccessResult::Success(Data::Boolean(true)),
                openiec61850_mms::variable_access::AccessResult::Success(Data::Structure(fields))
            ] if fields.as_slice() == [
                Data::OctetString(&[0; 6]),
                Data::Unsigned(0),
                Data::Unsigned(0),
                Data::Unsigned(0),
            ]
        ));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one SCL fixture verifies the full nested data shape"
    )]
    fn materializes_structured_attributes_and_nested_data_objects() {
        let input = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="server"/><IED name="IED1"><AccessPoint name="AP1"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="T0"><DOI name="Cfg"><SDI name="set"><DAI name="enabled"><Val>true</Val></DAI></SDI></DOI><DOI name="Nested"><SDI name="sub"><DAI name="stVal"><Val>true</Val></DAI></SDI></DOI></LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="T0" lnClass="LLN0"><DO name="Cfg" type="D0"/><DO name="Nested" type="D1"/></LNodeType><DOType id="D0" cdc="INC"><DA name="set" bType="Struct" type="A0" fc="CF"/></DOType><DOType id="D1" cdc="ORG"><SDO name="sub" type="D2"/></DOType><DOType id="D2" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"><Val>false</Val></DA></DOType><DAType id="A0"><BDA name="enabled" bType="BOOLEAN"><Val>false</Val></BDA><BDA name="level" bType="INT16"><Val>3</Val></BDA></DAType></DataTypeTemplates></SCL>"#;
        let instances = generate_instances(
            input,
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            RuntimeLimits::default(),
            openiec61850_scl::type_model::TypeModelLimits::default(),
            InstanceLimits::default(),
        )
        .expect("instances");
        let build = |instances: &InstanceModel| {
            fixed_model_from_instances(
                instances,
                SclServerSelection {
                    ied_name: "IED1",
                    access_point_name: "AP1",
                },
                b"open-libiec61850",
                b"scl-structures",
                env!("CARGO_PKG_VERSION").as_bytes(),
                FixedModelLimits::default(),
            )
        };
        let mut edited = instances.clone();
        let override_value = &mut edited.logical_nodes[0].data_objects[0].overrides[0];
        override_value.path.pop();
        assert!(matches!(build(&edited), Err(SclModelError::InvalidValue(path)) if path == "set"));
        let mut edited = instances.clone();
        let openiec61850_scl::type_model::DataObjectMember::Attribute(attribute) =
            &mut edited.types.data_object_types[0].members[0]
        else {
            panic!("expected structured attribute");
        };
        attribute
            .initial_values
            .push(openiec61850_scl::type_model::InitialValue {
                setting_group: None,
                lexical: "true".into(),
            });
        assert!(matches!(build(&edited), Err(SclModelError::InvalidValue(path)) if path == "set"));
        let mut model = build(&instances).expect("structured model");
        let mut request = Vec::new();
        encode_read_request_with_limits(
            1,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![
                    ObjectName::DomainSpecific {
                        domain_id: b"IED1LD0",
                        item_id: b"LLN0$CF$Cfg$set",
                    },
                    ObjectName::DomainSpecific {
                        domain_id: b"IED1LD0",
                        item_id: b"LLN0$ST$Nested$sub$stVal",
                    },
                ]),
            },
            VariableAccessLimits::default(),
            &mut request,
        )
        .expect("Read request");
        let response = model.dispatch(&request).expect("Read");
        let (_, response) =
            decode_read_response_with_limits(&response, VariableAccessLimits::default())
                .expect("Read response");
        assert!(matches!(
            response.results.as_slice(),
            [
                openiec61850_mms::variable_access::AccessResult::Success(Data::Structure(
                    members
                )),
                openiec61850_mms::variable_access::AccessResult::Success(Data::Boolean(true))
            ] if matches!(members.as_slice(), [Data::Boolean(true), Data::Integer(3)])
        ));

        request.clear();
        encode_read_request_with_limits(
            2,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariableSpecifications(vec![
                    openiec61850_mms::variable_access::VariableSpecification {
                        name: ObjectName::DomainSpecific {
                            domain_id: b"IED1LD0",
                            item_id: b"LLN0$CF$Cfg$set",
                        },
                        alternate_access: Some(
                            openiec61850_mms::variable_access::AlternateAccess::Component(b"level"),
                        ),
                    },
                ]),
            },
            VariableAccessLimits::default(),
            &mut request,
        )
        .expect("component Read request");
        let response = model.dispatch(&request).expect("component Read");
        let (_, response) =
            decode_read_response_with_limits(&response, VariableAccessLimits::default())
                .expect("component Read response");
        assert!(matches!(
            response.results.as_slice(),
            [openiec61850_mms::variable_access::AccessResult::Success(
                Data::Integer(3)
            )]
        ));
    }

    #[test]
    fn materializes_indexed_scl_array_values() {
        let input = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="server"/><IED name="IED1"><AccessPoint name="AP1"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="T0"><DOI name="Samples"><DAI name="value" ix="1"><Val>7</Val></DAI></DOI></LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="T0" lnClass="LLN0"><DO name="Samples" type="D0"/></LNodeType><DOType id="D0" cdc="VSD"><DA name="value" bType="INT16" fc="MX" count="3"><Val>2</Val></DA></DOType></DataTypeTemplates></SCL>"#;
        let instances = generate_instances(
            input,
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            RuntimeLimits::default(),
            openiec61850_scl::type_model::TypeModelLimits::default(),
            InstanceLimits::default(),
        )
        .expect("array instances");
        let build = |instances: &InstanceModel| {
            fixed_model_from_instances(
                instances,
                SclServerSelection {
                    ied_name: "IED1",
                    access_point_name: "AP1",
                },
                b"open-libiec61850",
                b"scl-arrays",
                env!("CARGO_PKG_VERSION").as_bytes(),
                FixedModelLimits::default(),
            )
        };
        for (index, path) in [(None, "value"), (Some(3), "value[3]")] {
            let mut edited = instances.clone();
            edited.logical_nodes[0].data_objects[0].overrides[0].path[0].index = index;
            assert!(
                matches!(build(&edited), Err(SclModelError::UnsupportedShape(reason))
                    if reason == format!("invalid DAI LLN0/Samples${path}"))
            );
        }
        let mut edited = instances.clone();
        edited.logical_nodes[0].data_objects[0].index = Some(0);
        assert!(
            matches!(build(&edited), Err(SclModelError::UnsupportedShape(reason))
                if reason == "invalid DOI LLN0/Samples")
        );
        let mut model = build(&instances).expect("array model");
        let mut request = Vec::new();
        encode_read_request_with_limits(
            1,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                    domain_id: b"IED1LD0",
                    item_id: b"LLN0$MX$Samples$value",
                }]),
            },
            VariableAccessLimits::default(),
            &mut request,
        )
        .expect("Read request");
        let response = model.dispatch(&request).expect("Read");
        let response = decode_read_response_with_limits(&response, VariableAccessLimits::default())
            .expect("Read response")
            .1;
        assert!(matches!(
            response.results.as_slice(),
            [openiec61850_mms::variable_access::AccessResult::Success(Data::Array(values))]
                if matches!(values.as_slice(), [Data::Integer(2), Data::Integer(7), Data::Integer(2)])
        ));
    }
}

mod caller_ied;
pub use caller_ied::{
    SclCallerIedPlanError, SclCallerIedPlanRequest, caller_ied_plan_from_document,
    caller_ied_plan_from_engineering,
};
