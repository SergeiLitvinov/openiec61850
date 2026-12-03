//! Owned and reference-checked SCL data type templates.
//!
//! Standard baseline: IEC 61850-6:2009 `SCL_DataTypeTemplates.xsd`, Edition 2.0.
//! Verification: `PROVISIONAL`; later-edition deltas and value constraints remain separate.

#![allow(
    missing_docs,
    reason = "public field names directly mirror documented SCL element and attribute names"
)]

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Display, Formatter};

use crate::SourceSpan;
use crate::information_model::IEC_61850_6_2009_BASIC_TYPES;
use crate::model::{self, DocumentKind, ModelError};
use crate::namespace::{ExpandedAttribute, NamespaceError, NamespaceEvent, NamespaceReader};
use crate::validation::ValidationLimits;
use crate::version::{CompatibilityPolicy, SclEdition};

mod inspection;
pub mod navigation;
mod symbolic_count;
pub use inspection::{
    TypeInspection, TypeInspectionLimits, TypeInspectionProfile, TypeInspectionSource,
    inspect_cancellable, inspect_with_profile_cancellable, inspect_with_profiles_cancellable,
};
/// Whether an FC belongs to the shared supported SCL functional-constraint profile.
pub fn is_functional_constraint(value: &str) -> bool {
    FUNCTIONAL_CONSTRAINTS.contains(&value)
}

/// Whether a DA or FCDA selector uses an FC supported by this source edition.
/// Unversioned legacy sources admit only predefined constraints.
pub fn accepts_functional_constraint(value: &str, edition: Option<SclEdition>) -> bool {
    match edition {
        Some(SclEdition::Edition2_2) => {
            (1..=2).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_uppercase())
        }
        Some(SclEdition::Edition1) => {
            is_functional_constraint(value) && !matches!(value, "SR" | "BL" | "OR")
        }
        _ => is_functional_constraint(value),
    }
}

const FUNCTIONAL_CONSTRAINTS: &[&str] = &[
    "ST", "MX", "CO", "SP", "SG", "SE", "SV", "CF", "DC", "EX", "SR", "BL", "OR",
];

/// Resource limits for type-template ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TypeModelLimits {
    /// XML and core semantic limits.
    pub validation: ValidationLimits,
    /// Maximum declarations of each template kind.
    pub max_types_per_kind: usize,
    /// Maximum children across all template declarations.
    pub max_members: usize,
    /// Maximum array cardinality accepted from `@count`.
    pub max_array_count: u32,
    /// Maximum initial `Val` entries across all attributes.
    pub max_initial_values: usize,
}

impl Default for TypeModelLimits {
    fn default() -> Self {
        Self {
            validation: ValidationLimits::default(),
            max_types_per_kind: 1_048_576,
            max_members: 4_194_304,
            max_array_count: 1_048_576,
            max_initial_values: 4_194_304,
        }
    }
}

/// Owned, validated SCL type-template graph.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypeModel {
    /// Explicit supported/legacy declaration policy used during construction.
    pub profile: TypeProfile,
    /// Logical-node type declarations.
    pub logical_node_types: Vec<LogicalNodeType>,
    /// Data-object type declarations.
    pub data_object_types: Vec<DataObjectType>,
    /// Structured data-attribute type declarations.
    pub data_attribute_types: Vec<DataAttributeType>,
    /// Enumeration declarations.
    pub enum_types: Vec<EnumType>,
}

/// Library declaration policy, independent of document edition or normative acceptance.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TypeProfile {
    /// Supported declaration profile; INT128 requires an explicit legacy choice.
    #[default]
    Supported,
    /// Retain and validate INT128 engineering values. This does not enable 128-bit MMS data.
    LegacyInt128,
}

/// Whether the library can verify one lexical value in the selected declaration profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LexicalValueStatus {
    /// The implemented bounded lexical checks accept it.
    Valid,
    /// A supported lexical representation failed validation.
    Invalid,
    /// The representation/profile is not implemented; no validity is inferred.
    Unsupported,
}

/// One `LNodeType` declaration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogicalNodeType {
    pub id: String,
    pub class: String,
    pub data_objects: Vec<DataObjectReference>,
}

/// One `DO` reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataObjectReference {
    pub name: String,
    pub type_id: String,
    pub transient: bool,
}

/// One `DOType` declaration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataObjectType {
    pub id: String,
    pub cdc: String,
    pub members: Vec<DataObjectMember>,
}

/// Direct member of a `DOType`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataObjectMember {
    /// Nested data object.
    Structured(DataObjectReference, u32),
    /// Data attribute.
    Attribute(DataAttribute),
}

/// One `DA` or `BDA` declaration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataAttribute {
    pub name: String,
    pub basic_type: String,
    pub type_id: Option<String>,
    pub count: u32,
    /// Present for `DA`, absent for `BDA`.
    pub functional_constraint: Option<String>,
    pub trigger_options: TriggerOptions,
    pub value_kind: ValueKind,
    pub value_import: bool,
    pub initial_values: Vec<InitialValue>,
}

/// Data-change trigger flags declared on a data attribute.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TriggerOptions {
    pub data_change: bool,
    pub quality_change: bool,
    pub data_update: bool,
}

/// SCL ownership rule for an attribute value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValueKind {
    Spec,
    Conf,
    ReadOnly,
    Set,
}

/// One lexical initial value from a type-template `Val` element.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitialValue {
    pub setting_group: Option<u32>,
    pub lexical: String,
}

/// One `DAType` declaration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataAttributeType {
    pub id: String,
    pub attributes: Vec<DataAttribute>,
}

/// One `EnumType` declaration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnumType {
    pub id: String,
    pub values: Vec<EnumValue>,
}

/// One ordered enumeration value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnumValue {
    pub ordinal: i32,
    pub value: String,
}

impl EnumValue {
    fn register_label<'a>(
        &'a mut self,
        ordinals: &mut BTreeSet<i32>,
        labels: &mut BTreeSet<&'a str>,
    ) -> bool {
        let label = self.label();
        if label.len() != self.value.len() {
            self.value = label.to_owned();
        }
        let new_ordinal = ordinals.insert(self.ordinal);
        let new_label = labels.insert(self.value.as_str());
        new_ordinal && new_label
    }

    /// Normalized label used to match an SCL Enum assignment against this entry.
    pub fn label(&self) -> &str {
        crate::lexical::normalize_value("Enum", &self.value)
    }
}

impl EnumType {
    /// Smallest and largest declared ordinal, including unselected entries.
    pub fn ordinal_range(&self) -> Option<(i32, i32)> {
        let (first, rest) = self.values.split_first()?;
        Some(
            rest.iter()
                .fold((first.ordinal, first.ordinal), |(min, max), entry| {
                    (min.min(entry.ordinal), max.max(entry.ordinal))
                }),
        )
    }

    /// Look up a literal in an already validated catalog.
    pub fn entry(&self, lexical: &str) -> Option<&EnumValue> {
        let label = crate::lexical::normalize_value("Enum", lexical);
        self.values.iter().find(|entry| entry.label() == label)
    }

    /// Look up a signed ordinal in an already validated catalog.
    pub fn entry_by_ordinal(&self, ordinal: i32) -> Option<&EnumValue> {
        self.values.iter().find(|entry| entry.ordinal == ordinal)
    }
}

/// Type-template parsing or graph-validation failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypeModelError {
    pub span: SourceSpan,
    pub kind: TypeModelErrorKind,
}

/// Type-template failure category.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TypeModelErrorKind {
    Model(ModelError),
    Namespace(NamespaceError),
    InvalidAttribute(&'static str),
    InvalidPlacement(&'static str),
    DuplicateIdentifier(&'static str, String),
    InvalidBasicType(String),
    LegacyTypeRequiresProfile(String),
    UnsupportedInitialValue(String),
    /// Explicitly unverified no-namespace inspection; does not select any IEC edition.
    UnverifiedInspectionNamespace,
    InvalidFunctionalConstraint(String),
    InvalidReference {
        kind: &'static str,
        id: String,
    },
    InvalidTypeReference {
        basic_type: String,
        type_id: Option<String>,
    },
    InvalidEnumValue,
    InvalidInitialValue {
        basic_type: String,
        value: String,
    },
    ResourceLimit(&'static str, usize),
}

impl Display for TypeModelError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SCL bytes {}..{}: ",
            self.span.start, self.span.end
        )?;
        match &self.kind {
            TypeModelErrorKind::Model(error) => error.fmt(formatter),
            TypeModelErrorKind::Namespace(error) => error.fmt(formatter),
            TypeModelErrorKind::InvalidAttribute(name) => write!(formatter, "invalid {name}"),
            TypeModelErrorKind::InvalidPlacement(name) => {
                write!(formatter, "invalid {name} placement")
            }
            TypeModelErrorKind::DuplicateIdentifier(kind, id) => {
                write!(formatter, "duplicate {kind} {id:?}")
            }
            TypeModelErrorKind::InvalidBasicType(value) => {
                write!(formatter, "invalid basic type {value:?}")
            }
            TypeModelErrorKind::LegacyTypeRequiresProfile(value) => {
                write!(
                    formatter,
                    "basic type {value:?} requires the explicit legacy profile"
                )
            }
            TypeModelErrorKind::UnsupportedInitialValue(value) => {
                write!(formatter, "lexical validation is unsupported for {value:?}")
            }
            TypeModelErrorKind::UnverifiedInspectionNamespace => formatter
                .write_str("no-namespace inspection has unverified source and unknown edition"),
            TypeModelErrorKind::InvalidFunctionalConstraint(value) => {
                write!(formatter, "invalid FC {value:?}")
            }
            TypeModelErrorKind::InvalidReference { kind, id } => {
                write!(formatter, "unknown {kind} {id:?}")
            }
            TypeModelErrorKind::InvalidTypeReference {
                basic_type,
                type_id,
            } => write!(
                formatter,
                "invalid type reference for {basic_type:?}: {type_id:?}"
            ),
            TypeModelErrorKind::InvalidEnumValue => {
                formatter.write_str("missing, invalid or duplicate EnumVal")
            }
            TypeModelErrorKind::InvalidInitialValue { basic_type, value } => {
                write!(formatter, "invalid {basic_type} initial value {value:?}")
            }
            TypeModelErrorKind::ResourceLimit(resource, limit) => {
                write!(formatter, "{resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for TypeModelError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.kind {
            TypeModelErrorKind::Model(error) => Some(error),
            TypeModelErrorKind::Namespace(error) => Some(error),
            _ => None,
        }
    }
}

fn fail(span: SourceSpan, kind: TypeModelErrorKind) -> TypeModelError {
    TypeModelError { span, kind }
}

fn attribute<'a>(attributes: &[ExpandedAttribute<'a>], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|item| item.name.namespace_uri.is_none() && item.name.local_name == name)
        .map(|item| item.value)
}

fn required(
    attributes: &[ExpandedAttribute<'_>],
    name: &'static str,
    span: SourceSpan,
) -> Result<String, TypeModelError> {
    attribute(attributes, name)
        .filter(|value| !value.is_empty() && !value.contains('&'))
        .map(str::to_owned)
        .ok_or_else(|| fail(span, TypeModelErrorKind::InvalidAttribute(name)))
}

fn boolean(
    attributes: &[ExpandedAttribute<'_>],
    name: &'static str,
    span: SourceSpan,
) -> Result<bool, TypeModelError> {
    crate::lexical::xml_boolean(attribute(attributes, name).unwrap_or("false"))
        .ok_or_else(|| fail(span, TypeModelErrorKind::InvalidAttribute(name)))
}

fn count(
    attributes: &[ExpandedAttribute<'_>],
    limits: TypeModelLimits,
    span: SourceSpan,
) -> Result<u32, TypeModelError> {
    let value =
        crate::lexical::unsigned_int_attribute(attribute(attributes, "count").unwrap_or("0"))
            .map_err(|_| fail(span, TypeModelErrorKind::InvalidAttribute("count")))?;
    if value > limits.max_array_count {
        return Err(fail(
            span,
            TypeModelErrorKind::ResourceLimit("array count", limits.max_array_count as usize),
        ));
    }
    Ok(value)
}

#[derive(Default)]
pub(crate) struct Locations {
    pub(crate) doi_counts: BTreeMap<usize, crate::instance_model::ScopedCounts>,
    edition: Option<SclEdition>,
    pub(crate) ln: Vec<TemplateLocation>,
    pub(crate) object: Vec<TemplateLocation>,
    pub(crate) attribute: Vec<TemplateLocation>,
    pub(crate) enumeration: Vec<TemplateLocation>,
}
pub(crate) struct TemplateLocation {
    pub(crate) span: SourceSpan,
    pub(crate) members: Vec<MemberLocation>,
}
pub(crate) struct MemberLocation {
    pub(crate) span: SourceSpan,
    pub(crate) values: Vec<SourceSpan>,
}
impl Locations {
    fn record(&mut self, name: &str, parent: Option<&str>, span: SourceSpan) {
        let declarations = match (name, parent) {
            ("LNodeType", Some("DataTypeTemplates")) => Some(&mut self.ln),
            ("DOType", Some("DataTypeTemplates")) => Some(&mut self.object),
            ("DAType", Some("DataTypeTemplates")) => Some(&mut self.attribute),
            ("EnumType", Some("DataTypeTemplates")) => Some(&mut self.enumeration),
            _ => None,
        };
        if let Some(declarations) = declarations {
            declarations.push(TemplateLocation {
                span,
                members: Vec::new(),
            });
            return;
        }
        let declarations = match (name, parent) {
            ("DO", Some("LNodeType")) => &mut self.ln,
            ("SDO" | "DA", Some("DOType")) | ("Val", Some("DA")) => &mut self.object,
            ("BDA", Some("DAType")) | ("Val", Some("BDA")) => &mut self.attribute,
            ("EnumVal", Some("EnumType")) => &mut self.enumeration,
            _ => return,
        };
        // Recorded only after a successfully appended model declaration/member.
        if let Some(template) = declarations.last_mut() {
            if name == "Val" {
                if let Some(member) = template.members.last_mut() {
                    member.values.push(span);
                }
            } else {
                template.members.push(MemberLocation {
                    span,
                    values: Vec::new(),
                });
            }
        }
    }
}

struct Builder<'a> {
    path: Vec<Option<&'a str>>,
    model: TypeModel,
    locations: Locations,
    limits: TypeModelLimits,
    members: usize,
    initial_values: usize,
}

impl<'a> Builder<'a> {
    fn new(limits: TypeModelLimits) -> Self {
        Self {
            path: Vec::new(),
            model: TypeModel {
                profile: TypeProfile::Supported,
                logical_node_types: Vec::new(),
                data_object_types: Vec::new(),
                data_attribute_types: Vec::new(),
                enum_types: Vec::new(),
            },
            locations: Locations::default(),
            limits,
            members: 0,
            initial_values: 0,
        }
    }

    fn parent(&self) -> Option<&str> {
        self.path.last().copied().flatten()
    }
    fn lexical_span(&self) -> Option<SourceSpan> {
        if self.parent() == Some("EnumVal") {
            return self
                .locations
                .enumeration
                .last()?
                .members
                .last()
                .map(|member| member.span);
        }
        if self.parent() != Some("Val") {
            return None;
        }
        let members = match self
            .path
            .iter()
            .rev()
            .flatten()
            .find(|name| matches!(**name, "DA" | "BDA"))?
        {
            &"DA" => &self.locations.object.last()?.members,
            _ => &self.locations.attribute.last()?.members,
        };
        members.last()?.values.last().copied()
    }

    fn declaration_limit(&self, count: usize, span: SourceSpan) -> Result<(), TypeModelError> {
        if count >= self.limits.max_types_per_kind {
            Err(fail(
                span,
                TypeModelErrorKind::ResourceLimit(
                    "type declarations",
                    self.limits.max_types_per_kind,
                ),
            ))
        } else {
            Ok(())
        }
    }

    fn member(&mut self, span: SourceSpan) -> Result<(), TypeModelError> {
        if self.members >= self.limits.max_members {
            return Err(fail(
                span,
                TypeModelErrorKind::ResourceLimit("type members", self.limits.max_members),
            ));
        }
        self.members += 1;
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one exhaustive match keeps SCL placement rules visible and auditable"
    )]
    fn element(
        &mut self,
        name: &'a str,
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
    ) -> Result<(), TypeModelError> {
        match (name, self.parent()) {
            ("SCL", Some(_)) => {
                return Err(fail(span, TypeModelErrorKind::InvalidPlacement("SCL")));
            }
            ("DataTypeTemplates", parent) if parent != Some("SCL") => {
                return Err(fail(
                    span,
                    TypeModelErrorKind::InvalidPlacement("DataTypeTemplates"),
                ));
            }
            ("LNodeType", Some("DataTypeTemplates")) => {
                self.declaration_limit(self.model.logical_node_types.len(), span)?;
                self.model.logical_node_types.push(LogicalNodeType {
                    id: required(attributes, "id", span)?,
                    class: required(attributes, "lnClass", span)?,
                    data_objects: Vec::new(),
                });
            }
            ("DOType", Some("DataTypeTemplates")) => {
                self.declaration_limit(self.model.data_object_types.len(), span)?;
                self.model.data_object_types.push(DataObjectType {
                    id: required(attributes, "id", span)?,
                    cdc: required(attributes, "cdc", span)?,
                    members: Vec::new(),
                });
            }
            ("DAType", Some("DataTypeTemplates")) => {
                self.declaration_limit(self.model.data_attribute_types.len(), span)?;
                self.model.data_attribute_types.push(DataAttributeType {
                    id: required(attributes, "id", span)?,
                    attributes: Vec::new(),
                });
            }
            ("EnumType", Some("DataTypeTemplates")) => {
                self.declaration_limit(self.model.enum_types.len(), span)?;
                self.model.enum_types.push(EnumType {
                    id: required(attributes, "id", span)?,
                    values: Vec::new(),
                });
            }
            ("DO", Some("LNodeType")) => {
                self.member(span)?;
                let item = DataObjectReference {
                    name: required(attributes, "name", span)?,
                    type_id: required(attributes, "type", span)?,
                    transient: boolean(attributes, "transient", span)?,
                };
                self.model
                    .logical_node_types
                    .last_mut()
                    .ok_or_else(|| fail(span, TypeModelErrorKind::InvalidPlacement("DO")))?
                    .data_objects
                    .push(item);
            }
            ("SDO", Some("DOType")) => {
                self.member(span)?;
                let item = DataObjectReference {
                    name: required(attributes, "name", span)?,
                    type_id: required(attributes, "type", span)?,
                    transient: false,
                };
                let amount = count(attributes, self.limits, span)?;
                self.model
                    .data_object_types
                    .last_mut()
                    .ok_or_else(|| fail(span, TypeModelErrorKind::InvalidPlacement("SDO")))?
                    .members
                    .push(DataObjectMember::Structured(item, amount));
            }
            ("DA", Some("DOType")) => {
                self.member(span)?;
                let item = data_attribute(
                    attributes,
                    Some(required(attributes, "fc", span)?),
                    self.limits,
                    span,
                )?;
                self.model
                    .data_object_types
                    .last_mut()
                    .ok_or_else(|| fail(span, TypeModelErrorKind::InvalidPlacement("DA")))?
                    .members
                    .push(DataObjectMember::Attribute(item));
            }
            ("BDA", Some("DAType")) => {
                self.member(span)?;
                let item = data_attribute(attributes, None, self.limits, span)?;
                self.model
                    .data_attribute_types
                    .last_mut()
                    .ok_or_else(|| fail(span, TypeModelErrorKind::InvalidPlacement("BDA")))?
                    .attributes
                    .push(item);
            }
            ("EnumVal", Some("EnumType")) => {
                self.member(span)?;
                let ordinal = attribute(attributes, "ord")
                    .and_then(crate::lexical::enum_ordinal)
                    .ok_or_else(|| fail(span, TypeModelErrorKind::InvalidAttribute("ord")))?;
                self.model
                    .enum_types
                    .last_mut()
                    .ok_or_else(|| fail(span, TypeModelErrorKind::InvalidPlacement("EnumVal")))?
                    .values
                    .push(EnumValue {
                        ordinal,
                        value: String::new(),
                    });
            }
            ("Val", Some("DA" | "BDA")) => {
                if self.initial_values >= self.limits.max_initial_values {
                    return Err(fail(
                        span,
                        TypeModelErrorKind::ResourceLimit(
                            "initial values",
                            self.limits.max_initial_values,
                        ),
                    ));
                }
                let setting_group = attribute(attributes, "sGroup")
                    .map(|value| {
                        crate::lexical::unsigned_int_attribute(value)
                            .map_err(|_| fail(span, TypeModelErrorKind::InvalidAttribute("sGroup")))
                    })
                    .transpose()?;
                self.last_attribute_mut(span)?
                    .initial_values
                    .push(InitialValue {
                        setting_group,
                        lexical: String::new(),
                    });
                self.initial_values += 1;
            }
            (
                "LNodeType" | "DOType" | "DAType" | "EnumType" | "DO" | "SDO" | "DA" | "BDA"
                | "EnumVal",
                _,
            ) => {
                let element = match name {
                    "LNodeType" => "LNodeType",
                    "DOType" => "DOType",
                    "DAType" => "DAType",
                    "EnumType" => "EnumType",
                    "DO" => "DO",
                    "SDO" => "SDO",
                    "DA" => "DA",
                    "BDA" => "BDA",
                    "EnumVal" => "EnumVal",
                    _ => unreachable!(),
                };
                return Err(fail(span, TypeModelErrorKind::InvalidPlacement(element)));
            }
            _ => {}
        }
        let parent = self.path.last().copied().flatten();
        self.locations.record(name, parent, span);
        Ok(())
    }

    fn text(&mut self, value: &str) {
        if self.parent() == Some("EnumVal") {
            if let Some(entry) = self
                .model
                .enum_types
                .last_mut()
                .and_then(|kind| kind.values.last_mut())
            {
                entry.value.push_str(value);
            }
        } else if self.parent() == Some("Val")
            && let Some(attribute) = self.last_attribute_mut_unchecked()
            && let Some(initial) = attribute.initial_values.last_mut()
        {
            initial.lexical.push_str(value);
        }
    }

    fn last_attribute_mut(
        &mut self,
        span: SourceSpan,
    ) -> Result<&mut DataAttribute, TypeModelError> {
        self.last_attribute_mut_unchecked()
            .ok_or_else(|| fail(span, TypeModelErrorKind::InvalidPlacement("Val")))
    }

    fn last_attribute_mut_unchecked(&mut self) -> Option<&mut DataAttribute> {
        match self
            .path
            .iter()
            .rev()
            .find_map(|entry| matches!(entry, Some("DA" | "BDA")).then_some(*entry))
            .flatten()
        {
            Some("DA") => self
                .model
                .data_object_types
                .last_mut()
                .and_then(|kind| kind.members.last_mut())
                .and_then(|member| match member {
                    DataObjectMember::Attribute(attribute) => Some(attribute),
                    DataObjectMember::Structured(_, _) => None,
                }),
            Some("BDA") => self
                .model
                .data_attribute_types
                .last_mut()
                .and_then(|kind| kind.attributes.last_mut()),
            _ => None,
        }
    }

    fn finish(
        mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(TypeModel, Locations), TypeModelError> {
        validate_unique(
            &self.model.logical_node_types,
            |item| &item.id,
            "LNodeType",
            &self.locations.ln,
            cancelled,
        )?;
        validate_unique(
            &self.model.data_object_types,
            |item| &item.id,
            "DOType",
            &self.locations.object,
            cancelled,
        )?;
        validate_unique(
            &self.model.data_attribute_types,
            |item| &item.id,
            "DAType",
            &self.locations.attribute,
            cancelled,
        )?;
        validate_unique(
            &self.model.enum_types,
            |item| &item.id,
            "EnumType",
            &self.locations.enumeration,
            cancelled,
        )?;
        for (type_index, kind) in self.model.enum_types.iter_mut().enumerate() {
            checkpoint(self.locations.enumeration[type_index].span, cancelled)?;
            if kind.values.is_empty() {
                return Err(fail(
                    self.locations.enumeration[type_index].span,
                    TypeModelErrorKind::InvalidEnumValue,
                ));
            }
            let mut ordinals = BTreeSet::new();
            let mut values = BTreeSet::new();
            for (value_index, value) in kind.values.iter_mut().enumerate() {
                checkpoint(
                    self.locations.enumeration[type_index].members[value_index].span,
                    cancelled,
                )?;
                if !value.register_label(&mut ordinals, &mut values) {
                    return Err(fail(
                        self.locations.enumeration[type_index].members[value_index].span,
                        TypeModelErrorKind::InvalidEnumValue,
                    ));
                }
            }
        }
        validate_graph(&mut self.model, &self.locations, cancelled)?;
        Ok((self.model, self.locations))
    }
}

fn data_attribute(
    attributes: &[ExpandedAttribute<'_>],
    functional_constraint: Option<String>,
    limits: TypeModelLimits,
    span: SourceSpan,
) -> Result<DataAttribute, TypeModelError> {
    let value_kind = match attribute(attributes, "valKind").unwrap_or("Set") {
        "Spec" => ValueKind::Spec,
        "Conf" => ValueKind::Conf,
        "RO" => ValueKind::ReadOnly,
        "Set" => ValueKind::Set,
        _ => return Err(fail(span, TypeModelErrorKind::InvalidAttribute("valKind"))),
    };
    Ok(DataAttribute {
        name: required(attributes, "name", span)?,
        basic_type: required(attributes, "bType", span)?,
        type_id: attribute(attributes, "type").map(str::to_owned),
        count: count(attributes, limits, span)?,
        functional_constraint,
        trigger_options: TriggerOptions {
            data_change: boolean(attributes, "dchg", span)?,
            quality_change: boolean(attributes, "qchg", span)?,
            data_update: boolean(attributes, "dupd", span)?,
        },
        value_kind,
        value_import: boolean(attributes, "valImport", span)?,
        initial_values: Vec::new(),
    })
}

fn validate_unique<T>(
    items: &[T],
    id: impl Fn(&T) -> &str,
    kind: &'static str,
    locations: &[TemplateLocation],
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), TypeModelError> {
    let mut ids = BTreeSet::new();
    for (index, item) in items.iter().enumerate() {
        checkpoint(locations[index].span, cancelled)?;
        if !ids.insert(id(item)) {
            return Err(fail(
                locations[index].span,
                TypeModelErrorKind::DuplicateIdentifier(kind, id(item).to_owned()),
            ));
        }
    }
    Ok(())
}

fn validate_graph(
    model: &mut TypeModel,
    locations: &Locations,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), TypeModelError> {
    let mut data_object_ids = BTreeSet::new();
    for (index, item) in model.data_object_types.iter().enumerate() {
        checkpoint(locations.object[index].span, cancelled)?;
        data_object_ids.insert(item.id.clone());
    }
    let mut attribute_type_ids = BTreeSet::new();
    for (index, item) in model.data_attribute_types.iter().enumerate() {
        checkpoint(locations.attribute[index].span, cancelled)?;
        attribute_type_ids.insert(item.id.clone());
    }
    let mut enum_values = BTreeMap::new();
    for (index, item) in model.enum_types.iter().enumerate() {
        checkpoint(locations.enumeration[index].span, cancelled)?;
        let mut values = BTreeSet::new();
        for (value_index, value) in item.values.iter().enumerate() {
            checkpoint(
                locations.enumeration[index].members[value_index].span,
                cancelled,
            )?;
            values.insert(value.value.as_str());
        }
        enum_values.insert(item.id.as_str(), values);
    }
    for (type_index, kind) in model.logical_node_types.iter().enumerate() {
        checkpoint(locations.ln[type_index].span, cancelled)?;
        validate_named_members(
            &kind.data_objects,
            &data_object_ids,
            "DOType",
            &locations.ln[type_index].members,
            cancelled,
        )?;
    }
    for (type_index, kind) in model.data_object_types.iter_mut().enumerate() {
        checkpoint(locations.object[type_index].span, cancelled)?;
        let mut names = BTreeSet::new();
        for (member_index, member) in kind.members.iter_mut().enumerate() {
            let location = &locations.object[type_index].members[member_index];
            checkpoint(location.span, cancelled)?;
            let name = match member {
                DataObjectMember::Structured(reference, _) => {
                    validate_reference(
                        &data_object_ids,
                        &reference.type_id,
                        "DOType",
                        location.span,
                    )?;
                    &reference.name
                }
                DataObjectMember::Attribute(attribute) => {
                    validate_attribute(
                        attribute,
                        &attribute_type_ids,
                        &enum_values,
                        location,
                        model.profile,
                        locations.edition,
                        cancelled,
                    )?;
                    &attribute.name
                }
            };
            if !names.insert(name) {
                return Err(fail(
                    location.span,
                    TypeModelErrorKind::DuplicateIdentifier("DOType member", name.clone()),
                ));
            }
        }
    }
    for (type_index, kind) in model.data_attribute_types.iter_mut().enumerate() {
        checkpoint(locations.attribute[type_index].span, cancelled)?;
        let mut names = BTreeSet::new();
        for (member_index, attribute) in kind.attributes.iter_mut().enumerate() {
            let location = &locations.attribute[type_index].members[member_index];
            checkpoint(location.span, cancelled)?;
            validate_attribute(
                attribute,
                &attribute_type_ids,
                &enum_values,
                location,
                model.profile,
                locations.edition,
                cancelled,
            )?;
            if !names.insert(&attribute.name) {
                return Err(fail(
                    location.span,
                    TypeModelErrorKind::DuplicateIdentifier(
                        "DAType member",
                        attribute.name.clone(),
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn validate_named_members(
    items: &[DataObjectReference],
    ids: &BTreeSet<String>,
    kind: &'static str,
    locations: &[MemberLocation],
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), TypeModelError> {
    let mut names = BTreeSet::new();
    for (index, item) in items.iter().enumerate() {
        checkpoint(locations[index].span, cancelled)?;
        validate_reference(ids, &item.type_id, kind, locations[index].span)?;
        if !names.insert(&item.name) {
            return Err(fail(
                locations[index].span,
                TypeModelErrorKind::DuplicateIdentifier("LNodeType DO", item.name.clone()),
            ));
        }
    }
    Ok(())
}

fn validate_reference(
    ids: &BTreeSet<String>,
    id: &str,
    kind: &'static str,
    span: SourceSpan,
) -> Result<(), TypeModelError> {
    if ids.contains(id) {
        Ok(())
    } else {
        Err(fail(
            span,
            TypeModelErrorKind::InvalidReference {
                kind,
                id: id.to_owned(),
            },
        ))
    }
}

fn validate_attribute<K: Ord + core::borrow::Borrow<str>>(
    attribute: &mut DataAttribute,
    da_ids: &BTreeSet<String>,
    enum_values: &BTreeMap<K, BTreeSet<K>>,
    location: &MemberLocation,
    profile: TypeProfile,
    edition: Option<SclEdition>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), TypeModelError> {
    if !IEC_61850_6_2009_BASIC_TYPES.contains(&attribute.basic_type.as_str()) {
        return Err(fail(
            location.span,
            TypeModelErrorKind::InvalidBasicType(attribute.basic_type.clone()),
        ));
    }
    if attribute.basic_type == "INT128" && profile != TypeProfile::LegacyInt128 {
        return Err(fail(
            location.span,
            TypeModelErrorKind::LegacyTypeRequiresProfile(attribute.basic_type.clone()),
        ));
    }
    if let Some(fc) = &attribute.functional_constraint
        && !accepts_functional_constraint(fc, edition)
    {
        return Err(fail(
            location.span,
            TypeModelErrorKind::InvalidFunctionalConstraint(fc.clone()),
        ));
    }
    let valid = match attribute.basic_type.as_str() {
        "Struct" => attribute
            .type_id
            .as_deref()
            .is_some_and(|id| da_ids.contains(id)),
        "Enum" => attribute
            .type_id
            .as_deref()
            .is_some_and(|id| enum_values.contains_key(id)),
        _ => attribute.type_id.is_none(),
    };
    if !valid {
        Err(fail(
            location.span,
            TypeModelErrorKind::InvalidTypeReference {
                basic_type: attribute.basic_type.clone(),
                type_id: attribute.type_id.clone(),
            },
        ))?;
    }
    let basic_type = attribute.basic_type.clone();
    let type_id = attribute.type_id.clone();
    let mut groups = BTreeSet::new();
    for (index, initial) in attribute.initial_values.iter_mut().enumerate() {
        checkpoint(location.values[index], cancelled)?;
        let normalized = crate::lexical::normalize_value(&basic_type, &initial.lexical);
        if normalized.len() != initial.lexical.len() {
            initial.lexical = normalized.to_owned();
        }
        let status = initial_value_status(
            profile,
            &basic_type,
            type_id.as_deref(),
            &initial.lexical,
            enum_values,
        );
        if status == LexicalValueStatus::Unsupported {
            return Err(fail(
                location.values[index],
                TypeModelErrorKind::UnsupportedInitialValue(basic_type.clone()),
            ));
        }
        if status == LexicalValueStatus::Invalid || !groups.insert(initial.setting_group) {
            return Err(fail(
                location.values[index],
                TypeModelErrorKind::InvalidInitialValue {
                    basic_type: attribute.basic_type.clone(),
                    value: initial.lexical.clone(),
                },
            ));
        }
    }
    Ok(())
}

fn initial_value_status<K: Ord + core::borrow::Borrow<str>>(
    profile: TypeProfile,
    basic_type: &str,
    type_id: Option<&str>,
    value: &str,
    enum_values: &BTreeMap<K, BTreeSet<K>>,
) -> LexicalValueStatus {
    if basic_type == "INT128" && profile != TypeProfile::LegacyInt128 {
        return LexicalValueStatus::Unsupported;
    }
    if crate::lexical::bit_string_width(basic_type).is_some() {
        let valid = crate::lexical::bit_string_digits(basic_type, value).is_some();
        return if valid {
            LexicalValueStatus::Valid
        } else {
            LexicalValueStatus::Invalid
        };
    }
    if let Some(max) = crate::lexical::visible_string_max(basic_type) {
        let valid = crate::lexical::valid_visible_string(value, max);
        return if valid {
            LexicalValueStatus::Valid
        } else {
            LexicalValueStatus::Invalid
        };
    }
    let valid = match basic_type {
        "BOOLEAN" => matches!(value, "true" | "false" | "1" | "0"),
        "INT8" => value.parse::<i8>().is_ok(),
        "INT16" => value.parse::<i16>().is_ok(),
        "INT24" => value
            .parse::<i32>()
            .is_ok_and(|v| (-(1 << 23)..(1 << 23)).contains(&v)),
        "INT32" => value.parse::<i32>().is_ok(),
        "INT64" => value.parse::<i64>().is_ok(),
        "INT128" => value.parse::<i128>().is_ok(),
        "INT8U" => value.parse::<u8>().is_ok(),
        "INT16U" => value.parse::<u16>().is_ok(),
        "INT24U" => value.parse::<u32>().is_ok_and(|v| v < (1 << 24)),
        "INT32U" => value.parse::<u32>().is_ok(),
        "FLOAT32" => crate::lexical::decode_float32(value).is_some(),
        "FLOAT64" => crate::lexical::decode_float64(value).is_some(),
        "Octet64" => crate::lexical::decode_octet64_scratch(value, &mut [0; 66]).is_some(),
        "Timestamp" => crate::lexical::decode_timestamp(value).is_some(),
        "EntryTime" => crate::lexical::decode_entry_time(value).is_some(),
        "EntryID" => crate::lexical::decode_entry_id(value).is_some(),
        "Unicode255" => value
            .chars()
            .enumerate()
            .all(|(index, ch)| index < 255 && crate::lexical::is_xml_character(ch)),
        "ObjRef" => value.len() <= 129 && value.bytes().all(|c| (0x20..=0x7e).contains(&c)),
        "Currency" => value.len() == 3 && value.bytes().all(|c| c.is_ascii_uppercase()),
        "Enum" => type_id
            .and_then(|id| enum_values.get(id))
            .is_some_and(|values| values.contains(value)),
        "Struct" => false,
        _ => return LexicalValueStatus::Unsupported,
    };
    if valid {
        LexicalValueStatus::Valid
    } else {
        LexicalValueStatus::Invalid
    }
}

/// Validates one lexical value against a resolved attribute declaration and this model's enums.
/// Validate a primitive lexical representation using the original scalar validator. Enum and
/// Struct require independently resolved declaration evidence and return Unsupported here.
#[must_use]
pub fn lexical_scalar_value_status(
    profile: TypeProfile,
    basic_type: &str,
    lexical: &str,
) -> LexicalValueStatus {
    if matches!(basic_type, "Enum" | "Struct") {
        return LexicalValueStatus::Unsupported;
    }
    let value = crate::lexical::normalize_value(basic_type, lexical);
    initial_value_status(
        profile,
        basic_type,
        None,
        value,
        &BTreeMap::<&str, BTreeSet<&str>>::new(),
    )
}

/// Validates one lexical value against a resolved attribute declaration and this model's enums.
#[must_use]
pub fn validates_lexical_value(
    model: &TypeModel,
    attribute: &DataAttribute,
    lexical: &str,
) -> bool {
    lexical_value_status(model, attribute, lexical) == LexicalValueStatus::Valid
}

/// Resolve one nonempty enumeration with unique ordinals and normalized labels.
/// Rechecks the declaration because callers may edit an owned type model.
pub fn checked_enum<'a>(model: &'a TypeModel, attribute: &DataAttribute) -> Option<&'a EnumType> {
    if attribute.basic_type != "Enum" {
        return None;
    }
    checked_enum_index(model, attribute.type_id.as_deref()?).map(|index| index.catalog)
}

/// Validated, indexed catalog borrowed from one SCL Enum declaration.
pub struct CheckedEnum<'a> {
    catalog: &'a EnumType,
    entries: BTreeMap<&'a str, &'a EnumValue>,
    ordinals: BTreeMap<i32, &'a EnumValue>,
}

impl<'a> CheckedEnum<'a> {
    /// Original catalog, including its type ID and entries in declaration order.
    pub fn declaration(&self) -> &'a EnumType {
        self.catalog
    }

    /// Iterate the declared signed ordinals in ascending order.
    pub fn ordinals(&self) -> impl DoubleEndedIterator<Item = i32> + '_ {
        self.ordinals.keys().copied()
    }

    /// Look up the normalized SCL literal, including an explicitly empty label.
    pub fn entry(&self, lexical: &str) -> Option<&'a EnumValue> {
        self.entries
            .get(crate::lexical::normalize_value("Enum", lexical))
            .copied()
    }

    /// Look up a signed ordinal without rescanning the declaration.
    pub fn entry_by_ordinal(&self, ordinal: i32) -> Option<&'a EnumValue> {
        self.ordinals.get(&ordinal).copied()
    }
}

pub(crate) fn checked_enum_index<'a>(model: &'a TypeModel, id: &str) -> Option<CheckedEnum<'a>> {
    let mut declarations = model.enum_types.iter().filter(|kind| kind.id == id);
    let kind = declarations.next()?;
    if declarations.next().is_some() {
        return None;
    }
    index_enum_declaration(kind)
}

pub(crate) fn index_enum_declaration(kind: &EnumType) -> Option<CheckedEnum<'_>> {
    if kind.values.is_empty() {
        return None;
    }
    let mut entries = BTreeMap::new();
    let mut ordinals = BTreeMap::new();
    kind.values
        .iter()
        .all(|entry| {
            let label = entry.label();
            label.chars().all(crate::lexical::is_xml_character)
                && entries.insert(label, entry).is_none()
                && ordinals.insert(entry.ordinal, entry).is_none()
        })
        .then_some(CheckedEnum {
            catalog: kind,
            entries,
            ordinals,
        })
}

/// Resolve an Enum attribute to its catalog entry for server initialization.
/// An explicit literal uses XML whitespace normalization, including for the empty
/// label. An unassigned value selects the first declaration in document order.
/// Returns None for a non-enum attribute, invalid catalog or unknown literal.
pub fn initial_enum_entry<'a>(
    model: &'a TypeModel,
    attribute: &DataAttribute,
    lexical: Option<&str>,
) -> Option<&'a EnumValue> {
    if attribute.basic_type != "Enum" {
        return None;
    }
    let index = checked_enum_index(model, attribute.type_id.as_deref()?)?;
    match lexical {
        Some(value) => index.entry(value),
        None => index.catalog.values.first(),
    }
}

/// Check lexical support explicitly; unsupported special forms are never treated as valid.
#[must_use]
pub fn lexical_value_status(
    model: &TypeModel,
    attribute: &DataAttribute,
    lexical: &str,
) -> LexicalValueStatus {
    let value = crate::lexical::normalize_value(&attribute.basic_type, lexical);
    if attribute.basic_type == "Enum" {
        let Some(kind) = attribute
            .type_id
            .as_deref()
            .and_then(|id| checked_enum_index(model, id))
        else {
            return LexicalValueStatus::Unsupported;
        };
        return if kind.entry(value).is_some() {
            LexicalValueStatus::Valid
        } else {
            LexicalValueStatus::Invalid
        };
    }
    initial_value_status(
        model.profile,
        &attribute.basic_type,
        attribute.type_id.as_deref(),
        value,
        &BTreeMap::<&str, BTreeSet<&str>>::new(),
    )
}

/// Builds and fully cross-references owned SCL data type templates.
///
/// # Errors
///
/// Returns [`TypeModelError`] for malformed XML/model input, invalid placement, duplicates,
/// unresolved or mistyped references, invalid FC/basic-type values, or exceeded limits.
pub fn generate(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    limits: TypeModelLimits,
) -> Result<TypeModel, TypeModelError> {
    generate_cancellable(input, document_kind, policy, limits, &mut || false)
}

/// Generate with cancellation across core/model passes, template events and graph checks.
/// # Errors
/// Ordinary template errors or nested Namespace(Cancelled). No partial model escapes.
/// Individual XML scans, scalar-value checks and memory cleanup are not interruptible.
pub fn generate_cancellable(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    limits: TypeModelLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<TypeModel, TypeModelError> {
    generate_cancellable_with_profile(
        input,
        document_kind,
        policy,
        TypeProfile::Supported,
        limits,
        cancelled,
    )
}

/// Build under an explicit supported/legacy declaration profile, independently of edition.
/// LegacyInt128 validates engineering literals but enables no 128-bit MMS/runtime representation.
/// # Errors
/// Normal strict model/reference/lexical/resource errors. No partial model is returned.
pub fn generate_with_profile(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    profile: TypeProfile,
    limits: TypeModelLimits,
) -> Result<TypeModel, TypeModelError> {
    generate_cancellable_with_profile(input, document_kind, policy, profile, limits, &mut || false)
}

/// Explicit declaration profile with the same cancellation checkpoints as ordinary generation.
/// # Errors
/// Strict generation failure or cancellation, without publishing an incomplete graph.
pub fn generate_cancellable_with_profile(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    profile: TypeProfile,
    limits: TypeModelLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<TypeModel, TypeModelError> {
    generate_with_source_edition(input, document_kind, policy, profile, limits, cancelled)
        .map(|(model, _)| model)
}

/// Generate the strict type graph together with the actual document edition.
///
/// # Errors
/// Returns the same diagnostics as strict generation with a declaration profile.
pub fn generate_with_source_edition(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    profile: TypeProfile,
    limits: TypeModelLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(TypeModel, SclEdition), TypeModelError> {
    let edition = model::parse_spanned_cancellable(
        input,
        document_kind,
        policy,
        limits.validation,
        cancelled,
    )
    .map_err(|error| fail(error.span, TypeModelErrorKind::Model(error.value)))?
    .model()
    .validation
    .fingerprint
    .edition();
    generate_validated_profile_cancellable(input, limits, profile, cancelled)
        .map(|model| (model, edition))
}

fn checkpoint(span: SourceSpan, cancelled: &mut dyn FnMut() -> bool) -> Result<(), TypeModelError> {
    crate::namespace::check_cancel(cancelled)
        .map_err(|cause| fail(span, TypeModelErrorKind::Namespace(cause)))
}

#[cfg(test)]
fn generate_validated_cancellable(
    input: &[u8],
    limits: TypeModelLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<TypeModel, TypeModelError> {
    generate_validated_profile_cancellable(input, limits, TypeProfile::Supported, cancelled)
}
fn generate_validated_profile_cancellable(
    input: &[u8],
    limits: TypeModelLimits,
    profile: TypeProfile,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<TypeModel, TypeModelError> {
    generate_located(input, limits, profile, CountMode::Shared, cancelled).map(|(model, _)| model)
}

pub(crate) fn generate_located(
    input: &[u8],
    limits: TypeModelLimits,
    profile: TypeProfile,
    count_mode: CountMode,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(TypeModel, Locations), TypeModelError> {
    generate_validated_inner(input, limits, profile, count_mode, cancelled).map_err(|mut error| {
        let attribute = match &error.kind {
            TypeModelErrorKind::InvalidAttribute(name) => Some(*name),
            TypeModelErrorKind::InvalidBasicType(_)
            | TypeModelErrorKind::LegacyTypeRequiresProfile(_) => Some("bType"),
            TypeModelErrorKind::InvalidFunctionalConstraint(_) => Some("fc"),
            TypeModelErrorKind::DuplicateIdentifier(
                "LNodeType" | "DOType" | "DAType" | "EnumType",
                _,
            ) => Some("id"),
            TypeModelErrorKind::DuplicateIdentifier(
                "DOType member" | "DAType member" | "LNodeType DO",
                _,
            ) => Some("name"),
            TypeModelErrorKind::InvalidReference { .. }
            | TypeModelErrorKind::InvalidTypeReference { .. } => Some("type"),
            _ => None,
        };
        if let Some(span) = attribute.and_then(|name| {
            crate::source::attribute_span(input, error.span, name, limits.validation.xml)
        }) {
            error.span = span;
        }
        if matches!(
            error.kind,
            TypeModelErrorKind::InvalidInitialValue { .. }
                | TypeModelErrorKind::UnsupportedInitialValue(_)
        ) && let Some(span) = crate::source::value_span(input, error.span, limits.validation.xml)
        {
            error.span = span;
        }
        error
    })
}
pub(crate) fn generate_validated_inner(
    input: &[u8],
    limits: TypeModelLimits,
    profile: TypeProfile,
    count_mode: CountMode,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(TypeModel, Locations), TypeModelError> {
    let (builder, _, _, _) = read_builder(
        input,
        limits,
        cancelled,
        None,
        0,
        ReadProfile {
            count_mode,
            partial_counts: false,
            declarations: profile,
            syntax: TypeInspectionProfile::SclNamespace,
        },
    )?;
    let model = builder.finish(cancelled)?;
    checkpoint(
        SourceSpan {
            start: input.len(),
            end: input.len(),
        },
        cancelled,
    )?;
    Ok(model)
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CountMode {
    Shared,
    Template,
    Instance,
}
#[derive(Clone, Copy)]
struct ReadProfile {
    count_mode: CountMode,
    partial_counts: bool,
    declarations: TypeProfile,
    syntax: TypeInspectionProfile,
}
#[allow(
    clippy::too_many_lines,
    reason = "One bounded XML event pass keeps root, namespace/Private isolation and omission scopes visible together"
)]
fn read_builder<'a>(
    input: &'a [u8],
    limits: TypeModelLimits,
    cancelled: &mut dyn FnMut() -> bool,
    inspection: Option<TypeInspectionLimits>,
    initial_work: usize,
    profile: ReadProfile,
) -> Result<(Builder<'a>, Vec<TypeModelError>, usize, Vec<SourceSpan>), TypeModelError> {
    checkpoint(SourceSpan { start: 0, end: 0 }, cancelled)?;
    let mut reader =
        NamespaceReader::with_limits(input, limits.validation.xml).map_err(|error| {
            fail(
                SourceSpan { start: 0, end: 0 },
                TypeModelErrorKind::Namespace(error),
            )
        })?;
    let mut builder = Builder::new(limits);
    let mut identifiers = inspection.map(|_| inspection::DeclarationIds::new());
    builder.model.profile = profile.declarations;
    let mut diagnostics = Vec::new();
    let mut incomplete = Vec::new();
    let mut skipped = 0usize;
    let mut work = initial_work;
    let mut collections = [0usize; 3];
    let mut root_seen = false;
    let mut fingerprint = None;
    let mut symbolic = symbolic_count::PendingCounts::default();
    let mut inspected_counts = None;
    while let Some(event) = reader
        .next_spanned_event_cancellable(cancelled)
        .map_err(|error| {
            fail(
                reader.diagnostic_span(),
                TypeModelErrorKind::Namespace(error),
            )
        })?
    {
        let empty = matches!(&event.value, NamespaceEvent::EmptyElement { .. });
        let cdata = matches!(&event.value, NamespaceEvent::Cdata(_));
        let semantic = skipped == 0
            && match &event.value {
                NamespaceEvent::StartElement { name, .. }
                | NamespaceEvent::EmptyElement { name, .. } => {
                    profile.syntax.accepts(name.namespace_uri) && name.local_name != "Private"
                }
                _ => false,
            };
        if let Some(limits) = inspection {
            checkpoint(event.span, cancelled)?;
            inspection::event_budget(&event, limits, &mut collections, &mut work, semantic)?;
        }
        match event.value {
            NamespaceEvent::StartElement { name, attributes }
            | NamespaceEvent::EmptyElement { name, attributes } => {
                if skipped == 0
                    && let Some(span) = builder.lexical_span()
                {
                    return Err(fail(
                        span,
                        TypeModelErrorKind::InvalidPlacement("lexical value markup"),
                    ));
                }
                if builder.path.is_empty() {
                    if root_seen
                        || name.local_name != "SCL"
                        || !profile.syntax.accepts(name.namespace_uri)
                    {
                        return Err(fail(
                            event.span,
                            TypeModelErrorKind::InvalidPlacement("SCL root"),
                        ));
                    }
                    if name.namespace_uri == Some(crate::version::SCL_NAMESPACE) {
                        fingerprint = crate::version::fingerprint(
                            attribute(&attributes, "version"),
                            attribute(&attributes, "revision"),
                            attribute(&attributes, "release"),
                        )
                        .ok();
                        builder.locations.edition =
                            fingerprint.map(super::version::SclFingerprint::edition);
                    }
                    root_seen = true;
                }
                let mut accepted = semantic;
                if skipped != 0 {
                    if !empty {
                        skipped += 1;
                    }
                    accepted = false;
                } else if !semantic {
                    if !empty {
                        skipped = 1;
                    }
                } else {
                    let result = crate::namespace::with_decoded_attributes(
                        &attributes,
                        || {
                            fail(
                                event.span,
                                TypeModelErrorKind::InvalidAttribute(
                                    "attribute character reference",
                                ),
                            )
                        },
                        |attributes| {
                            if builder.parent() == Some("DataTypeTemplates")
                                && let (Some(limits), Some(ids)) =
                                    (inspection, identifiers.as_mut())
                                && let Some(error) = ids.observe(
                                    name.local_name,
                                    attributes,
                                    event.span,
                                    limits.types,
                                )?
                            {
                                inspection::record(&mut diagnostics, error, limits)?;
                            }
                            if matches!(name.local_name, "DA" | "BDA" | "SDO")
                                && let Some(fp) = fingerprint
                                && let Some(token) = attribute(attributes, "count")
                                && let Ok(crate::engineering::ArrayCount::Reference(source)) =
                                    crate::engineering::array_count::parse_count(
                                        token,
                                        name.local_name == "SDO",
                                        fp,
                                    )
                            {
                                if let Some(limits) = inspection.filter(|_| !profile.partial_counts)
                                {
                                    if inspected_counts.is_none() {
                                        inspected_counts = Some(inspection::resolved_counts(
                                            input,
                                            profile.declarations,
                                            limits,
                                            &mut work,
                                            cancelled,
                                        )?);
                                    }
                                    if let Some(count) = inspected_counts
                                        .as_ref()
                                        .and_then(|counts| counts.get(&event.span.start))
                                    {
                                        use alloc::string::ToString;
                                        let number = count.to_string();
                                        let mut fields = attributes.to_vec();
                                        if let Some(field) = fields.iter_mut().find(|a| {
                                            a.name.namespace_uri.is_none()
                                                && a.name.local_name == "count"
                                        }) {
                                            field.value = &number;
                                        }
                                        return Ok(builder.element(
                                            name.local_name,
                                            &fields,
                                            event.span,
                                        ));
                                    }
                                    return Ok(Err(fail(
                                        event.span,
                                        TypeModelErrorKind::InvalidAttribute("count"),
                                    )));
                                }
                                return Ok(symbolic.declare(
                                    &mut builder,
                                    name.local_name,
                                    attributes,
                                    event.span,
                                    source,
                                ));
                            }
                            Ok(builder.element(name.local_name, attributes, event.span))
                        },
                    )?;
                    if let Err(error) = result {
                        let Some(limits) = inspection else {
                            return Err(error);
                        };
                        if let Some(span) = inspection::owner(&builder) {
                            incomplete.push(span);
                        }
                        inspection::record(&mut diagnostics, error, limits)?;
                        if !empty {
                            skipped = 1;
                        }
                        accepted = false;
                    }
                }
                if !empty {
                    builder.path.push(accepted.then_some(name.local_name));
                }
            }
            NamespaceEvent::EndElement { .. } => {
                builder.path.pop();
                skipped = skipped.saturating_sub(1);
            }
            NamespaceEvent::Text(value) | NamespaceEvent::Cdata(value) => {
                if builder.path.is_empty() && (cdata || !crate::lexical::is_xml_whitespace(value)) {
                    return Err(fail(
                        event.span,
                        TypeModelErrorKind::InvalidPlacement("SCL root text"),
                    ));
                }
                if skipped == 0 && matches!(builder.parent(), Some("Val" | "EnumVal")) {
                    let decoded = crate::lexical::decode_xml_text(value, cdata).map_err(|_| {
                        fail(
                            event.span,
                            TypeModelErrorKind::InvalidAttribute("text character reference"),
                        )
                    })?;
                    builder.text(&decoded);
                }
            }
        }
    }
    symbolic.resolve(
        &mut builder,
        input,
        profile.partial_counts.then_some(&mut incomplete),
        profile.count_mode,
        cancelled,
    )?;
    Ok((builder, diagnostics, work, incomplete))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::SclEdition;

    fn policy() -> CompatibilityPolicy {
        CompatibilityPolicy::Exact(SclEdition::Edition2_0)
    }
    fn document(templates: &str) -> String {
        format!(
            r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="types"/><DataTypeTemplates>{templates}</DataTypeTemplates></SCL>"#
        )
    }

    #[test]
    fn resolves_complete_template_graph() {
        let input = document(
            r#"<LNodeType id="LN" lnClass="XCBR"><DO name="Pos" type="DOT"/></LNodeType><DOType id="DOT" cdc="DPS"><DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true" valKind="Conf" valImport="true"><Val>true</Val><Val sGroup="2">false</Val></DA><DA name="detail" bType="Struct" type="DAT" fc="DC" count="2"/></DOType><DAType id="DAT"><BDA name="mode" bType="Enum" type="EN"><Val>two</Val></BDA></DAType><EnumType id="EN"><EnumVal ord="1">one</EnumVal><EnumVal ord="2">two</EnumVal></EnumType>"#,
        );
        let model = generate(
            input.as_bytes(),
            DocumentKind::Icd,
            policy(),
            TypeModelLimits::default(),
        )
        .expect("type model");
        assert_eq!(model.logical_node_types[0].data_objects[0].type_id, "DOT");
        assert_eq!(model.data_object_types[0].members.len(), 2);
        let DataObjectMember::Attribute(status) = &model.data_object_types[0].members[0] else {
            panic!("status DA");
        };
        assert_eq!(status.value_kind, ValueKind::Conf);
        assert!(status.value_import);
        assert_eq!(status.initial_values[1].setting_group, Some(2));
        assert_eq!(status.initial_values[1].lexical, "false");
        assert_eq!(model.enum_types[0].values[1].value, "two");
    }

    #[test]
    fn rejects_unknown_and_mistyped_references() {
        let unknown = document(
            r#"<LNodeType id="LN" lnClass="LLN0"><DO name="Beh" type="missing"/></LNodeType>"#,
        );
        assert!(matches!(
            generate(
                unknown.as_bytes(),
                DocumentKind::Icd,
                policy(),
                TypeModelLimits::default()
            ),
            Err(TypeModelError {
                kind: TypeModelErrorKind::InvalidReference { .. },
                ..
            })
        ));
        let mistyped = document(
            r#"<DOType id="D" cdc="SPS"><DA name="stVal" bType="Struct" fc="ST"/></DOType>"#,
        );
        assert!(matches!(
            generate(
                mistyped.as_bytes(),
                DocumentKind::Icd,
                policy(),
                TypeModelLimits::default()
            ),
            Err(TypeModelError {
                kind: TypeModelErrorKind::InvalidTypeReference { .. },
                ..
            })
        ));
    }

    #[test]
    fn constant_symbolic_bounds_import_across_all_declaration_kinds() {
        let source = document(r#"<DOType id="D" cdc="SPS"><SDO name="part" type="P" count="size"/><DA name="samples" fc="MX" bType="Struct" type="S" count="size"/><DA name="size" fc="CF" bType="INT8U"><Val>3</Val></DA></DOType><DOType id="P" cdc="SPS"/><DAType id="S"><BDA name="items" bType="INT32" count="size"/><BDA name="size" bType="INT16U"><Val>7</Val></BDA></DAType>"#).replace(r#"revision="A""#,r#"revision="B""#);
        let parse = |xml: &str| {
            generate(
                xml.as_bytes(),
                DocumentKind::Icd,
                policy(),
                TypeModelLimits::default(),
            )
        };
        let model = parse(&source).unwrap();
        assert!(
            matches!(&model.data_object_types[0].members[..], [DataObjectMember::Structured(_,3),DataObjectMember::Attribute(a),_] if a.count==3)
        );
        assert_eq!(model.data_attribute_types[0].attributes[0].count, 7);
        for changed in [
            source.replace("<Val>3", "<Val>256"),
            source.replace("count=\"size\"", "count=\"unknown\""),
            source.replace("<Val>7", "<Val sGroup=\"1\">7"),
        ] {
            assert!(parse(&changed).is_err());
        }
        let xml=include_str!("../tests/fixtures/v1/ed2_2.cid").replace("</DOType>",r#"<DA name="samples" fc="MX" bType="INT32" count="size"/><DA name="size" fc="CF" bType="INT8U"><Val>3</Val></DA></DOType>"#);
        let import = |xml: &str| {
            generate(
                xml.as_bytes(),
                DocumentKind::Cid,
                CompatibilityPolicy::Exact(SclEdition::Edition2_2),
                TypeModelLimits::default(),
            )
        };
        assert!(
            import(&xml.replace(
                "</LN0>",
                r#"<Private type="test"><DAI name="size"/></Private></LN0>"#
            ))
            .is_ok()
        );
        let unrelated = xml.replace("</LNodeType>",r#"<DO name="Other" type="other"/></LNodeType>"#)
            .replace("</DataTypeTemplates>",r#"<DOType id="other" cdc="INS"><DA name="size" bType="INT8U" fc="CF"/></DOType></DataTypeTemplates>"#)
            .replace("</LN0>",r#"<DOI name="Other"><DAI name="size"><Val>9</Val></DAI></DOI><DOI name="Mod"><DAI name="size"><Val>+0<![CDATA[03]]></Val></DAI></DOI></LN0>"#);
        assert!(import(&unrelated).is_ok());
        for bad in ["4", "", "3</Val><Val>3"] {
            assert!(import(&unrelated.replace("+0<![CDATA[03]]>", bad)).is_err());
        }
        assert!(matches!(
            import(&xml.replace(
                "</LN0>",
                r#"<DOI name="Mod"><DAI name="s&#105;ze"><Val>4</Val></DAI></DOI></LN0>"#
            ))
            .unwrap_err()
            .kind,
            TypeModelErrorKind::InvalidAttribute("count")
        ));
    }

    #[test]
    fn inspection_preserves_symbolic_bounds_and_omits_unresolved_members() {
        let xml=document(r#"<DOType id="D" cdc="SPS"><DA name="items" fc="MX" bType="INT32" count="size"/><DA name="size" fc="CF" bType="INT8U"><Val>5</Val></DA></DOType>"#).replace(r#"revision="A""#,r#"revision="B""#);
        let inspect = |text: &str, max_array_count| {
            inspect_cancellable(
                text.as_bytes(),
                policy(),
                TypeInspectionLimits {
                    types: TypeModelLimits {
                        max_array_count,
                        ..Default::default()
                    },
                    max_work: 100_000,
                    max_diagnostics: 10,
                },
                &mut || false,
            )
        };
        let result = inspect(&xml, 5).unwrap();
        assert_eq!(result.incomplete_templates, [] as [SourceSpan; 0]);
        assert!(
            matches!(&result.declarations.data_object_types[0].members[0],DataObjectMember::Attribute(a) if a.count==5)
        );
        assert!(matches!(
            inspect(&xml, 4).unwrap_err().kind,
            TypeModelErrorKind::ResourceLimit("array count", 4)
        ));
        for extra in [
            r#"<DOType id="Bad" cdc="SPS"/><DOType id="Bad" cdc="SPS"/>"#,
            r#"<DOType id="Bad"/><DOType id="Bad" cdc="SPS"/>"#,
            r#"<DOType id="Bad" cdc="SPS"><DA name="x" fc="MX"/></DOType>"#,
            r#"<DOType id="Bad" cdc="SPS"><DA name="x" fc="MX" bType="INT32"/><DA name="x" fc="MX" bType="INT32"/></DOType>"#,
            r#"<DOType id="Bad" cdc="SPS"><DA name="other" fc="MX" bType="INT32" count="missing"/></DOType>"#,
            r#"<DOType id="Bad" cdc="SPS"><SDO name="part" type="missing"/></DOType>"#,
            r#"<DOType id="Bad" cdc="SPS"><DA name="other" fc="MX" bType="INT8U"><Val>999</Val></DA></DOType>"#,
        ] {
            let partial = inspect(
                &xml.replace(
                    "</DataTypeTemplates>",
                    &format!("{extra}</DataTypeTemplates>"),
                ),
                5,
            )
            .unwrap();
            assert_ne!(
                partial.diagnostics,
                [] as [crate::type_model::TypeModelError; 0]
            );
            assert!(
                matches!(&partial.declarations.data_object_types[0].members[0],DataObjectMember::Attribute(a) if a.name=="items" && a.count==5)
            );
        }
        let duplicate_owner = xml.replace(
            "</DataTypeTemplates>",
            r#"<DOType id="D"/></DataTypeTemplates>"#,
        );
        assert!(
            inspect(&duplicate_owner, 5)
                .unwrap()
                .declarations
                .data_object_types[0]
                .members
                .iter()
                .all(|m| !matches!(m,DataObjectMember::Attribute(a) if a.name=="items"))
        );
        let broken = inspect(&xml.replace(r#"count="size""#, r#"count="missing""#), 5).unwrap();
        assert_eq!(broken.incomplete_templates.len(), 1);
        assert!(
            matches!(&broken.declarations.data_object_types[0].members[..],[DataObjectMember::Attribute(a)] if a.name=="size")
        );
    }

    #[test]
    fn inspection_tracks_possible_instance_overrides_under_ambiguous_owners() {
        let xml=include_str!("../tests/fixtures/v1/ed2_2.cid")
            .replace("</DOType>",r#"<DA name="samples" fc="MX" bType="INT32" count="size"/><DA name="size" fc="CF" bType="INT8U"><Val>3</Val></DA><DA name="flags" fc="CF" bType="INT8U" count="width"/><DA name="width" fc="CF" bType="INT8U"><Val>6</Val></DA></DOType>"#)
            .replace("</LNodeType>",r#"</LNodeType><LNodeType id="ln0" lnClass="LLN0"/>"#);
        let xml=xml.replace(r#"<LNodeType id="ln0" lnClass="LLN0"/>"#,r#"<LNodeType id="ln0" lnClass="LLN0"><DO name="Other" type="other"/></LNodeType>"#)
            .replace("</DataTypeTemplates>",r#"<DOType id="other" cdc="SPS"><DA name="cfg" fc="CF" bType="Struct" type="S"/><DA name="size" fc="CF" bType="INT8U"/></DOType><DAType id="S"><BDA name="size" bType="INT8U"/></DAType></DataTypeTemplates>"#);
        for (body, expected) in [
            (
                r#"<DOI name="Mod"><DAI name="s&#105;ze"><Val>8</Val></DAI></DOI>"#,
                false,
            ),
            (
                r#"<DOI name="Other"><DAI name="size"><Val>8</Val></DAI></DOI>"#,
                true,
            ),
            (
                r#"<DOI name="Other"><SDI name="cfg"><DAI name="size"><Val>8</Val></DAI></SDI></DOI>"#,
                true,
            ),
            (
                r#"<DOI name="Unknown"><DAI name="size"><Val>8</Val></DAI></DOI>"#,
                false,
            ),
            (r#"<Private type="test"><DAI name="size"/></Private>"#, true),
        ] {
            let source = xml.replace("</LN0>", &format!("{body}</LN0>"));
            let result = inspect_cancellable(
                source.as_bytes(),
                CompatibilityPolicy::Exact(SclEdition::Edition2_2),
                TypeInspectionLimits {
                    types: Default::default(),
                    max_work: 100_000,
                    max_diagnostics: 20,
                },
                &mut || false,
            )
            .unwrap();
            let members = &result.declarations.data_object_types[0].members;
            assert_eq!(members.iter().any(|m|matches!(m,DataObjectMember::Attribute(a) if a.name=="samples" && a.count==3)),expected);
            assert!(members.iter().any(
                |m| matches!(m,DataObjectMember::Attribute(a) if a.name=="flags" && a.count==6)
            ));
        }
    }

    #[test]
    fn inspection_isolates_provider_override_conflicts() {
        let xml=include_str!("../tests/fixtures/v1/ed2_2.cid")
            .replace("</DOType>",r#"<DA name="a" fc="MX" bType="INT32" count="size"/><DA name="b" fc="MX" bType="INT32" count="size"/><DA name="size" fc="CF" bType="INT8U"><Val>3</Val></DA><DA name="c" fc="MX" bType="INT32" count="width"/><DA name="width" fc="CF" bType="INT8U"><Val>6</Val></DA></DOType>"#);
        let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_2);
        for dai in [
            r#"<DAI name="size"><Val>4</Val></DAI>"#,
            r#"<DAI name="size"><Val>3</Val><Val>3</Val></DAI>"#,
            r#"<DAI name="size" ix="0"/>"#,
            r#"<DAI name="size"><Val sGroup="2">3</Val></DAI>"#,
        ] {
            let input = xml.replace("</LN0>", &format!(r#"<DOI name="Mod">{dai}</DOI></LN0>"#));
            let inspection = inspect_cancellable(
                input.as_bytes(),
                policy,
                TypeInspectionLimits {
                    types: Default::default(),
                    max_work: 100_000,
                    max_diagnostics: 20,
                },
                &mut || false,
            )
            .unwrap();
            assert_eq!(
                inspection
                    .diagnostics
                    .iter()
                    .filter(|e| matches!(e.kind, TypeModelErrorKind::InvalidAttribute("count")))
                    .count(),
                2
            );
            let members = &inspection.declarations.data_object_types[0].members;
            assert!(!members.iter().any(
                |m| matches!(m,DataObjectMember::Attribute(a) if matches!(a.name.as_str(),"a"|"b"))
            ));
            assert!(
                members.iter().any(
                    |m| matches!(m,DataObjectMember::Attribute(a) if a.name=="c" && a.count==6)
                )
            );
            assert!(
                generate(
                    input.as_bytes(),
                    DocumentKind::Cid,
                    policy,
                    TypeModelLimits::default()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn numeric_array_counts_share_the_same_limit_for_da_bda_and_sdo() {
        for template in [
            r#"<DOType id="Test" cdc="SPS"><DA name="field" bType="BOOLEAN" fc="ST" count="TOKEN"/></DOType>"#,
            r#"<DAType id="Test"><BDA name="field" bType="BOOLEAN" count="TOKEN"/></DAType>"#,
            r#"<DOType id="Test" cdc="SPS"><SDO name="part" type="Nested" count="TOKEN"/></DOType><DOType id="Nested" cdc="INS"/>"#,
        ] {
            for (token, expected) in [
                (" +0002 ", Ok(2)),
                ("-00", Ok(0)),
                (
                    "3",
                    Err(TypeModelErrorKind::ResourceLimit("array count", 2)),
                ),
                (
                    "4294967296",
                    Err(TypeModelErrorKind::InvalidAttribute("count")),
                ),
                ("-1", Err(TypeModelErrorKind::InvalidAttribute("count"))),
            ] {
                let input = document(&template.replace("TOKEN", token));
                let result = generate(
                    input.as_bytes(),
                    DocumentKind::Icd,
                    policy(),
                    TypeModelLimits {
                        max_array_count: 2,
                        ..Default::default()
                    },
                );
                let count = result
                    .map(|model| {
                        if let Some(ty) = model.data_attribute_types.first() {
                            return ty.attributes[0].count;
                        }
                        match &model.data_object_types[0].members[0] {
                            DataObjectMember::Attribute(a) => a.count,
                            DataObjectMember::Structured(_, count) => *count,
                        }
                    })
                    .map_err(|e| e.kind);
                assert_eq!(count, expected, "{template} {token}");
            }
        }
    }

    #[test]
    fn enforces_array_and_member_limits() {
        let input =
            document(r#"<DOType id="D" cdc="SPS"><SDO name="part" type="D" count="3"/></DOType>"#);
        let limits = TypeModelLimits {
            max_array_count: 2,
            ..TypeModelLimits::default()
        };
        assert!(matches!(
            generate(input.as_bytes(), DocumentKind::Icd, policy(), limits),
            Err(TypeModelError {
                kind: TypeModelErrorKind::ResourceLimit("array count", 2),
                ..
            })
        ));
    }

    #[test]
    fn enum_ordinals_accept_xml_whitespace_and_check_the_signed_range() {
        for (token, expected) in [
            (" \t+0007\n", Some(7)),
            ("-2147483648", Some(i32::MIN)),
            ("+2147483647", Some(i32::MAX)),
            ("-0", Some(0)),
            ("2147483648", None),
            ("-2147483649", None),
            ("1 2", None),
            ("\u{a0}1", None),
            (" ", None),
        ] {
            let input = document(&format!(
                r#"<EnumType id="E"><EnumVal ord="{token}">state</EnumVal></EnumType>"#
            ));
            let result = generate(
                input.as_bytes(),
                DocumentKind::Icd,
                policy(),
                Default::default(),
            );
            match expected {
                Some(ordinal) => {
                    assert_eq!(result.unwrap().enum_types[0].values[0].ordinal, ordinal);
                }
                None => assert_eq!(
                    result.unwrap_err().kind,
                    TypeModelErrorKind::InvalidAttribute("ord")
                ),
            }
        }
    }

    #[test]
    fn enum_import_reports_the_second_conflicting_declaration() {
        for (ordinal, label) in [("2", " \tready\n"), (" +001 ", "different")] {
            let duplicate = alloc::format!(r#"<EnumVal ord="{ordinal}">{label}</EnumVal>"#);
            let input = document(&alloc::format!(
                r#"<EnumType id="E"><EnumVal ord="1">ready</EnumVal>{duplicate}</EnumType>"#
            ));
            let error = generate(
                input.as_bytes(),
                DocumentKind::Icd,
                policy(),
                Default::default(),
            )
            .unwrap_err();
            assert_eq!(error.kind, TypeModelErrorKind::InvalidEnumValue);
            assert_eq!(error.span.start, input.find(&duplicate).unwrap());
        }
        let input = document(
            r#"<DOType id="D" cdc="ENS"><DA name="state" bType="Enum" type="E" fc="ST"><Val>second</Val></DA></DOType><EnumType id="E"><EnumVal ord="3"> first </EnumVal><EnumVal ord="-2"> second </EnumVal></EnumType>"#,
        );
        let model = generate(
            input.as_bytes(),
            DocumentKind::Icd,
            policy(),
            Default::default(),
        )
        .unwrap();
        let entries = &model.enum_types[0].values;
        assert_eq!((entries[0].label(), entries[0].ordinal), ("first", 3));
        assert_eq!((entries[1].label(), entries[1].ordinal), ("second", -2));
    }

    #[test]
    fn rejects_invalid_typed_initial_values() {
        let integer = document(
            r#"<DOType id="D" cdc="INS"><DA name="stVal" bType="INT8" fc="ST"><Val>128</Val></DA></DOType>"#,
        );
        assert!(matches!(
            generate(
                integer.as_bytes(),
                DocumentKind::Icd,
                policy(),
                TypeModelLimits::default()
            ),
            Err(TypeModelError {
                kind: TypeModelErrorKind::InvalidInitialValue { .. },
                ..
            })
        ));
        let enumeration = document(
            r#"<DOType id="D" cdc="ENS"><DA name="stVal" bType="Enum" type="E" fc="ST"><Val>missing</Val></DA></DOType><EnumType id="E"><EnumVal ord="1">valid</EnumVal></EnumType>"#,
        );
        assert!(matches!(
            generate(
                enumeration.as_bytes(),
                DocumentKind::Icd,
                policy(),
                TypeModelLimits::default()
            ),
            Err(TypeModelError {
                kind: TypeModelErrorKind::InvalidInitialValue { .. },
                ..
            })
        ));
    }
}

#[cfg(test)]
mod cancellation_tests;
