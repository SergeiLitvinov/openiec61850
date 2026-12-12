//! Owned DOI/SDI/DAI instance overrides checked against SCL type templates.
//!
//! Standard baseline: IEC 61850-6:2009 `SCL_IED.xsd`, Edition 2.0. Verification: `PROVISIONAL`.

#![allow(
    missing_docs,
    reason = "public fields mirror SCL DOI/SDI/DAI vocabulary"
)]

use alloc::borrow::{Cow, ToOwned};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Display, Formatter};

use crate::SourceSpan;
use crate::model::{self, DocumentKind, ModelError};
use crate::namespace::{ExpandedAttribute, NamespaceError, NamespaceEvent, NamespaceReader};
use crate::runtime::{self, RuntimeLimits, RuntimeModel};
use crate::type_model::{
    self, DataAttribute, DataObjectMember, DataObjectType, LexicalValueStatus, TypeModel,
    TypeModelLimits, ValueKind, lexical_value_status,
};
use crate::version::{CompatibilityPolicy, SCL_NAMESPACE};

mod enum_inventory;
pub use enum_inventory::{EnumDeclarationOwner, NodeEnumInventory};

/// Resource limits for instance overrides.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstanceLimits {
    pub max_nodes: usize,
    pub max_overrides: usize,
    pub max_path_depth: usize,
    pub max_values: usize,
}

impl Default for InstanceLimits {
    fn default() -> Self {
        Self {
            max_nodes: 4_194_304,
            max_overrides: 16_777_216,
            max_path_depth: 64,
            max_values: 16_777_216,
        }
    }
}

/// Combined hierarchy, declarations, and checked instance overrides.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstanceModel {
    pub runtime: RuntimeModel,
    pub types: TypeModel,
    pub logical_nodes: Vec<LogicalNodeInstance>,
}

/// Catalog declared by a resolved Enum leaf and its optional effective assignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitialEnumValue<'a> {
    pub catalog: &'a type_model::EnumType,
    pub selected: Option<&'a type_model::EnumValue>,
}

/// One validated catalog and all explicitly assigned entries by lexical group selector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitialEnumValues<'a> {
    pub catalog: &'a type_model::EnumType,
    pub selected: BTreeMap<Option<u32>, &'a type_model::EnumValue>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum InstanceLookupError {
    InvalidNode,
    Cancelled,
}

/// Resolve the flat instance against its unique runtime path and template identifier.
pub(crate) fn resolve_runtime_node<'m>(
    model: &'m InstanceModel,
    node_index: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<&'m crate::runtime::RuntimeLogicalNode, InstanceLookupError> {
    runtime_owner(model, node_index, cancelled).map(|(_, node)| node)
}

fn runtime_owner<'m>(
    model: &'m InstanceModel,
    node_index: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<
    (
        &'m crate::runtime::RuntimeLogicalDevice,
        &'m crate::runtime::RuntimeLogicalNode,
    ),
    InstanceLookupError,
> {
    use InstanceLookupError as E;
    let checkpoint = |cancelled: &mut dyn FnMut() -> bool| {
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)
    };
    checkpoint(cancelled)?;
    let node = model.logical_nodes.get(node_index).ok_or(E::InvalidNode)?;
    for (index, candidate) in model.logical_nodes.iter().enumerate() {
        checkpoint(cancelled)?;
        if index != node_index
            && candidate.name == node.name
            && candidate.logical_device_inst == node.logical_device_inst
            && candidate.access_point_name == node.access_point_name
            && candidate.ied_name == node.ied_name
        {
            return Err(E::InvalidNode);
        }
    }
    fn unique_at<'v, T>(
        rows: &'v [T],
        matches: impl Fn(&T) -> bool,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<&'v T, InstanceLookupError> {
        let mut found = None;
        for row in rows {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
            if matches(row) && found.replace(row).is_some() {
                return Err(E::InvalidNode);
            }
        }
        found.ok_or(E::InvalidNode)
    }
    let ied = unique_at(
        &model.runtime.ieds,
        |ied| ied.name == node.ied_name,
        cancelled,
    )?;
    let ap = unique_at(
        &ied.access_points,
        |ap| ap.name == node.access_point_name,
        cancelled,
    )?;
    let ld = unique_at(
        &ap.logical_devices,
        |ld| ld.inst == node.logical_device_inst,
        cancelled,
    )?;
    let instance = unique_at(
        &ld.logical_nodes,
        |ln| ln.matches_instance_name(&node.name),
        cancelled,
    )?;
    if instance.ln_type != node.type_id {
        return Err(E::InvalidNode);
    }
    Ok((ld, instance))
}

impl TypeModel {
    /// Resolve a DA or BDA Enum catalog in this template set without selecting an IED.
    /// The caller supplies the declaration. No instance assignment is consulted.
    /// # Errors
    /// Non-Enum leaf, missing reference, unknown or ambiguous type, duplicate labels or ordinals.
    pub fn enum_catalog(
        &self,
        leaf: &DataAttribute,
    ) -> Result<type_model::CheckedEnum<'_>, InstanceErrorKind> {
        if leaf.basic_type != "Enum" {
            return Err(InstanceErrorKind::InvalidAttribute("bType"));
        }
        let id = leaf
            .type_id
            .as_deref()
            .ok_or(InstanceErrorKind::InvalidAttribute("type"))?;
        type_model::checked_enum_index(self, id).ok_or_else(|| {
            if self.enum_types.iter().any(|catalog| catalog.id == id) {
                InstanceErrorKind::InvalidAttribute("EnumType")
            } else {
                InstanceErrorKind::UnknownType(id.into())
            }
        })
    }
}

impl InstanceModel {
    /// Resolve the selected runtime node to its engineering identity, including explicit ldName.
    ///
    /// # Errors
    /// Missing or ambiguous runtime owner or mismatched template identifier.
    pub fn node_identity(
        &self,
        index: usize,
    ) -> Result<crate::engineering::NodeIdentity, InstanceErrorKind> {
        let (ld, _) = runtime_owner(self, index, &mut || false)
            .map_err(|_| InstanceErrorKind::UnknownPath("logical node".into()))?;
        let node = &self.logical_nodes[index];
        Ok(crate::engineering::NodeIdentity {
            ied: node.ied_name.clone(),
            access_point: node.access_point_name.clone(),
            logical_device: ld.inst.clone(),
            logical_device_name: ld.ld_name.clone(),
            logical_node: node.name.clone(),
        })
    }

    /// Resolve a template or instance value for one exact setting group and path.
    /// A matching DAI value takes precedence over the DA/BDA default.
    /// Returns None for a declared leaf with no value for the selected group.
    ///
    /// # Errors
    /// Invalid node, object, member path, array selection or unresolved type.
    pub fn effective_initial_value(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
        group: Option<u32>,
    ) -> Result<Option<&str>, InstanceErrorKind> {
        self.initial_value(node_index, object, path, group, false)
            .map(|(_, value)| value)
    }

    /// Resolve the lexical initial value for MMS startup in a selected setting group.
    /// The owning DA must declare SG or SE, including when the path selects a nested BDA.
    /// At each level an exact group wins over an ungrouped default. Instance assignments
    /// take precedence over template values. None means no lexical value was supplied.
    ///
    /// # Errors
    /// Invalid node, object, member path, array selection or unresolved type.
    pub fn initial_setting_value(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
        group: core::num::NonZeroU32,
    ) -> Result<Option<&str>, InstanceErrorKind> {
        self.initial_value(node_index, object, path, Some(group.get()), true)
            .map(|(_, value)| value)
    }

    /// Resolve a model-defined Enum at a DA or nested BDA, including an indexed
    /// member. The group selector and instance precedence match
    /// [`Self::effective_initial_value`]. An unassigned leaf retains its catalog.
    ///
    /// # Errors
    /// Invalid selection, non-Enum leaf, invalid catalog or unknown assigned label.
    pub fn effective_initial_enum(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
        group: Option<u32>,
    ) -> Result<InitialEnumValue<'_>, InstanceErrorKind> {
        let (leaf, value) = self.initial_value(node_index, object, path, group, false)?;
        self.enum_assignment(leaf, value)
    }

    /// Return the Enum entry used for MMS startup in the selected setting group.
    /// Uses the same SG/SE assignment precedence as [`Self::initial_setting_value`].
    /// With no effective assignment, startup uses the first declared catalog entry.
    ///
    /// # Errors
    /// Invalid path, non-setting or non-Enum leaf, invalid catalog or unknown label.
    pub fn initial_setting_enum(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
        group: core::num::NonZeroU32,
    ) -> Result<&type_model::EnumValue, InstanceErrorKind> {
        self.startup_enum(node_index, object, path, Some(group))
    }

    /// Resolve the Enum ordinal and label used at MMS startup. Pass `None` for
    /// ungrouped initialization or a one-based group for an SG/SE leaf.
    /// An explicit empty label selects its catalog entry. An absent assignment
    /// selects the first declared entry.
    ///
    /// # Errors
    /// Invalid selection, incompatible functional constraint for a group,
    /// non-Enum type, invalid catalog or unknown label.
    pub fn startup_enum(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
        group: Option<core::num::NonZeroU32>,
    ) -> Result<&type_model::EnumValue, InstanceErrorKind> {
        let (leaf, value) = self.initial_value(
            node_index,
            object,
            path,
            group.map(core::num::NonZeroU32::get),
            group.is_some(),
        )?;
        let assignment = self.enum_assignment(leaf, value)?;
        assignment
            .selected
            .or_else(|| assignment.catalog.values.first())
            .ok_or(InstanceErrorKind::InvalidAttribute("EnumType"))
    }

    fn enum_assignment(
        &self,
        leaf: &DataAttribute,
        value: Option<&str>,
    ) -> Result<InitialEnumValue<'_>, InstanceErrorKind> {
        let catalog = self.enum_catalog(leaf)?;
        let selected = value
            .map(|label| {
                catalog
                    .entry(label)
                    .ok_or_else(|| InstanceErrorKind::InvalidValue(label.into()))
            })
            .transpose()?;
        Ok(InitialEnumValue {
            catalog: catalog.declaration(),
            selected,
        })
    }

    /// Bind a reusable label and ordinal index to a selected Enum DA or BDA.
    /// The catalog is independent of the initial value and active setting group.
    ///
    /// # Errors
    /// Invalid instance path, invalid array index, non-Enum leaf or ambiguous catalog.
    pub fn enum_catalog_at(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
    ) -> Result<type_model::CheckedEnum<'_>, InstanceErrorKind> {
        self.enum_catalog(self.attribute_at(node_index, object, path)?)
    }

    /// Resolve a DA or nested BDA against the selected instance's array bounds.
    ///
    /// # Errors
    /// Unknown or ambiguous declaration, invalid path or missing/out-of-range index.
    pub fn attribute_at(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
    ) -> Result<&DataAttribute, InstanceErrorKind> {
        self.initial_value_sources(node_index, object, path, false)
            .map(|(leaf, _, _)| leaf)
    }

    /// Read the functional constraint of the DA owning a selected scalar or nested BDA.
    ///
    /// # Errors
    /// Invalid selection or missing functional constraint on the owning DA.
    pub fn functional_constraint_at(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
    ) -> Result<&str, InstanceErrorKind> {
        self.initial_value_sources(node_index, object, path, false)?
            .2
            .ok_or(InstanceErrorKind::InvalidAttribute("fc"))
    }

    /// Resolve the catalog referenced by an Enum declaration against this model.
    ///
    /// # Errors
    /// Non-Enum declaration, missing type reference, unknown or invalid catalog.
    pub fn enum_catalog(
        &self,
        leaf: &DataAttribute,
    ) -> Result<type_model::CheckedEnum<'_>, InstanceErrorKind> {
        self.types.enum_catalog(leaf)
    }

    fn initial_value(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
        group: Option<u32>,
        use_default: bool,
    ) -> Result<(&DataAttribute, Option<&str>), InstanceErrorKind> {
        let (leaf, overrides, _) =
            self.initial_value_sources(node_index, object, path, use_default)?;
        let assigned = overrides
            .iter()
            .map(|v| (v.setting_group, v.lexical.as_str()));
        if let Some(value) = select_initial_value(assigned, group, use_default, object)? {
            return Ok((leaf, Some(value)));
        }
        let defaults = leaf
            .initial_values
            .iter()
            .map(|v| (v.setting_group, v.lexical.as_str()));
        Ok((
            leaf,
            select_initial_value(defaults, group, use_default, object)?,
        ))
    }

    /// Inspect all explicit lexical selectors at a leaf in one lookup. None denotes
    /// an ungrouped Val and Some(0) an explicit zero. Instance assignments replace
    /// template values only for the same selector. No startup values are inferred.
    ///
    /// # Errors
    /// Invalid path or duplicate assignment within either source.
    pub fn effective_initial_values(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
    ) -> Result<BTreeMap<Option<u32>, &str>, InstanceErrorKind> {
        let (leaf, overrides, _) = self.initial_value_sources(node_index, object, path, false)?;
        Self::merge_initial_values(leaf, overrides, object)
    }

    /// Resolve all explicit groups of an Enum leaf against its declared catalog.
    /// An unassigned leaf returns its catalog with an empty selection map.
    ///
    /// # Errors
    /// Invalid path, duplicate selector, invalid catalog or unknown effective label.
    pub fn effective_initial_enums(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
    ) -> Result<InitialEnumValues<'_>, InstanceErrorKind> {
        let (leaf, overrides, _) = self.initial_value_sources(node_index, object, path, false)?;
        let catalog = self.enum_catalog(leaf)?;
        let mut selected = BTreeMap::new();
        for (group, label) in Self::merge_initial_values(leaf, overrides, object)? {
            let entry = catalog
                .entry(label)
                .ok_or_else(|| InstanceErrorKind::InvalidValue(label.into()))?;
            selected.insert(group, entry);
        }
        Ok(InitialEnumValues {
            catalog: catalog.declaration(),
            selected,
        })
    }

    fn merge_initial_values<'a>(
        leaf: &'a DataAttribute,
        overrides: &'a [InstanceValue],
        object: &str,
    ) -> Result<BTreeMap<Option<u32>, &'a str>, InstanceErrorKind> {
        let mut values = BTreeMap::new();
        for default in &leaf.initial_values {
            if values
                .insert(default.setting_group, default.lexical.as_str())
                .is_some()
            {
                return Err(InstanceErrorKind::InvalidValue(object.into()));
            }
        }
        let mut assigned = BTreeSet::new();
        for value in overrides {
            if !assigned.insert(value.setting_group) {
                return Err(InstanceErrorKind::InvalidValue(object.into()));
            }
            values.insert(value.setting_group, value.lexical.as_str());
        }
        Ok(values)
    }

    fn initial_value_sources(
        &self,
        node_index: usize,
        object: &str,
        path: &[PathComponent],
        require_setting: bool,
    ) -> Result<(&DataAttribute, &[InstanceValue], Option<&str>), InstanceErrorKind> {
        let node = self
            .logical_nodes
            .get(node_index)
            .ok_or_else(|| InstanceErrorKind::InvalidIndex("logical node".into()))?;
        let template = unique_declaration(
            self.types
                .logical_node_types
                .iter()
                .filter(|n| n.id == node.type_id),
            &node.type_id,
            InstanceErrorKind::UnknownType,
        )?;
        let object_decl = unique_declaration(
            template.data_objects.iter().filter(|o| o.name == object),
            object,
            InstanceErrorKind::UnknownPath,
        )?;
        let ty = unique_declaration(
            self.types
                .data_object_types
                .iter()
                .filter(|t| t.id == object_decl.type_id),
            &object_decl.type_id,
            InstanceErrorKind::UnknownType,
        )?;
        let mut selected = None;
        for doi in node.data_objects.iter().filter(|doi| doi.name == object) {
            if doi.index.is_some() {
                return Err(InstanceErrorKind::InvalidIndex(object.into()));
            }
            if selected.replace(doi).is_some() {
                return Err(InstanceErrorKind::DuplicatePath(object.into()));
            }
        }
        let (leaf, fc) = resolve_attribute(&self.types, ty, path, selected, None, &mut || false)
            .map_err(|e| e.kind)?;
        if require_setting && !matches!(fc, Some("SG" | "SE")) {
            return Err(InstanceErrorKind::InvalidAttribute("fc"));
        }
        let mut matching = selected
            .into_iter()
            .flat_map(|o| &o.overrides)
            .filter(|a| a.path == path);
        let overrides = matching.next().map_or(&[][..], |a| a.values.as_slice());
        if matching.next().is_some() {
            return Err(InstanceErrorKind::DuplicatePath(object.into()));
        }
        Ok((leaf, overrides, fc))
    }
}

fn unique_declaration<T>(
    mut matches: impl Iterator<Item = T>,
    name: &str,
    missing: fn(String) -> InstanceErrorKind,
) -> Result<T, InstanceErrorKind> {
    let first = matches.next().ok_or_else(|| missing(name.into()))?;
    if matches.next().is_some() {
        return Err(InstanceErrorKind::DuplicatePath(name.into()));
    }
    Ok(first)
}

#[allow(clippy::needless_pass_by_value, reason = "Preserve the call signature")]
fn select_initial_value<'a>(
    values: impl Iterator<Item = (Option<u32>, &'a str)> + Clone,
    group: Option<u32>,
    use_default: bool,
    object: &str,
) -> Result<Option<&'a str>, InstanceErrorKind> {
    let selectors = core::iter::once(group).chain(use_default.then_some(None));
    for selector in selectors {
        let mut matches = values
            .clone()
            .filter(|(candidate, _)| *candidate == selector);
        if let Some((_, value)) = matches.next() {
            if matches.next().is_some() {
                return Err(InstanceErrorKind::InvalidValue(object.into()));
            }
            return Ok(Some(value));
        }
    }
    Ok(None)
}

/// One LN carrying explicit DOI overrides.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogicalNodeInstance {
    pub ied_name: String,
    pub access_point_name: String,
    pub logical_device_inst: String,
    pub name: String,
    pub type_id: String,
    pub data_objects: Vec<DataObjectInstance>,
}

/// One DOI and its flattened descendant overrides.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataObjectInstance {
    pub name: String,
    pub index: Option<u32>,
    pub overrides: Vec<AttributeOverride>,
    /// Effective direct member sizes differing from the shared DOType.
    pub array_counts: BTreeMap<String, u32>,
    /// Nested member bounds by exact SDI path, including array selectors.
    pub nested_array_counts: BTreeMap<Vec<PathComponent>, BTreeMap<String, u32>>,
}

pub(crate) type ScopedCounts = BTreeMap<Vec<PathComponent>, BTreeMap<String, u32>>;
impl DataObjectInstance {
    /// Effective member bound within this DOI at the selected parent path.
    pub fn member_count(&self, parent: &[PathComponent], name: &str, default: u32) -> u32 {
        if parent.is_empty() {
            self.array_counts.get(name)
        } else {
            self.nested_array_counts
                .get(parent)
                .and_then(|row| row.get(name))
        }
        .copied()
        .unwrap_or(default)
    }
    /// Validate a complete selected DAI path using this instance’s array bounds.
    ///
    /// # Errors
    /// Returns the resolution error for unknown members or invalid selections.
    pub fn validate_path(
        &self,
        types: &TypeModel,
        template: &DataObjectType,
        path: &[PathComponent],
    ) -> Result<(), InstanceErrorKind> {
        resolve_attribute(types, template, path, Some(self), None, &mut || false)
            .map(|_| ())
            .map_err(|e| e.kind)
    }

    /// Apply direct instance array sizes to the selected object declaration.
    pub fn effective_type<'a>(&self, template: &'a DataObjectType) -> Cow<'a, DataObjectType> {
        if self.array_counts.is_empty() {
            return Cow::Borrowed(template);
        }
        let mut ty = template.clone();
        for member in &mut ty.members {
            let (name, count) = match member {
                DataObjectMember::Attribute(a) => (&a.name, &mut a.count),
                DataObjectMember::Structured(m, n) => (&m.name, n),
            };
            if let Some(n) = self.array_counts.get(name) {
                *count = *n;
            }
        }
        Cow::Owned(ty)
    }
}

/// One resolved DAI value path below a DOI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttributeOverride {
    pub path: Vec<PathComponent>,
    pub value_kind: Option<ValueKind>,
    pub value_import: Option<bool>,
    pub values: Vec<InstanceValue>,
}

/// SDI/DAI path component.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PathComponent {
    pub name: String,
    pub index: Option<u32>,
}

/// One DAI lexical value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstanceValue {
    pub setting_group: Option<u32>,
    pub lexical: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstanceError {
    pub span: SourceSpan,
    pub kind: InstanceErrorKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InstanceErrorKind {
    Model(Box<ModelError>),
    Runtime(Box<runtime::RuntimeError>),
    Types(Box<type_model::TypeModelError>),
    Namespace(Box<NamespaceError>),
    InvalidAttribute(&'static str),
    InvalidPlacement(&'static str),
    UnknownType(String),
    UnknownPath(String),
    InvalidIndex(String),
    DuplicatePath(String),
    InvalidValue(String),
    UnsupportedValue(String),
    ResourceLimit(&'static str, usize),
}

impl Display for InstanceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SCL bytes {}..{}: ",
            self.span.start, self.span.end
        )?;
        match &self.kind {
            InstanceErrorKind::Model(error) => error.fmt(formatter),
            InstanceErrorKind::Runtime(error) => error.fmt(formatter),
            InstanceErrorKind::Types(error) => error.fmt(formatter),
            InstanceErrorKind::Namespace(error) => error.fmt(formatter),
            InstanceErrorKind::InvalidAttribute(name) => write!(formatter, "invalid {name}"),
            InstanceErrorKind::InvalidPlacement(name) => {
                write!(formatter, "invalid {name} placement")
            }
            InstanceErrorKind::UnknownType(id) => write!(formatter, "unknown instance type {id:?}"),
            InstanceErrorKind::UnknownPath(path) => {
                write!(formatter, "unknown instance path {path:?}")
            }
            InstanceErrorKind::InvalidIndex(path) => {
                write!(formatter, "invalid array index at {path:?}")
            }
            InstanceErrorKind::DuplicatePath(path) => {
                write!(formatter, "duplicate instance path {path:?}")
            }
            InstanceErrorKind::InvalidValue(path) => write!(formatter, "invalid value at {path:?}"),
            InstanceErrorKind::UnsupportedValue(kind) => {
                write!(formatter, "unsupported lexical value for {kind:?}")
            }
            InstanceErrorKind::ResourceLimit(resource, limit) => {
                write!(formatter, "{resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for InstanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.kind {
            InstanceErrorKind::Model(error) => Some(error.as_ref()),
            InstanceErrorKind::Runtime(error) => Some(error.as_ref()),
            InstanceErrorKind::Types(error) => Some(error.as_ref()),
            InstanceErrorKind::Namespace(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

fn fail(span: SourceSpan, kind: InstanceErrorKind) -> InstanceError {
    InstanceError { span, kind }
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
) -> Result<String, InstanceError> {
    attribute(attributes, name)
        .filter(|value| !value.contains('&'))
        .map(str::to_owned)
        .ok_or_else(|| fail(span, InstanceErrorKind::InvalidAttribute(name)))
}

fn optional_u32(
    attributes: &[ExpandedAttribute<'_>],
    name: &'static str,
    span: SourceSpan,
) -> Result<Option<u32>, InstanceError> {
    attribute(attributes, name)
        .map(crate::lexical::unsigned_int_attribute)
        .transpose()
        .map_err(|_| fail(span, InstanceErrorKind::InvalidAttribute(name)))
}

fn optional_bool(
    attributes: &[ExpandedAttribute<'_>],
    name: &'static str,
    span: SourceSpan,
) -> Result<Option<bool>, InstanceError> {
    attribute(attributes, name)
        .map(|value| {
            parse_xml_bool(value)
                .ok_or_else(|| fail(span, InstanceErrorKind::InvalidAttribute(name)))
        })
        .transpose()
}

fn optional_kind(
    attributes: &[ExpandedAttribute<'_>],
    span: SourceSpan,
) -> Result<Option<ValueKind>, InstanceError> {
    attribute(attributes, "valKind")
        .map(|value| {
            parse_value_kind(value)
                .ok_or_else(|| fail(span, InstanceErrorKind::InvalidAttribute("valKind")))
        })
        .transpose()
}
pub(crate) use crate::lexical::xml_boolean as parse_xml_bool;
pub(crate) fn parse_value_kind(value: &str) -> Option<ValueKind> {
    match value {
        "Spec" => Some(ValueKind::Spec),
        "Conf" => Some(ValueKind::Conf),
        "RO" => Some(ValueKind::ReadOnly),
        "Set" => Some(ValueKind::Set),
        _ => None,
    }
}

// Source locations are transient: public owned model layouts remain unchanged.
pub(crate) struct NodeLocation {
    pub(crate) span: SourceSpan,
    pub(crate) objects: Vec<ObjectLocation>,
}
pub(crate) struct ObjectLocation {
    pub(crate) span: SourceSpan,
    pub(crate) overrides: Vec<OverrideLocation>,
}
pub(crate) struct OverrideLocation {
    pub(crate) span: SourceSpan,
    components: Vec<SourceSpan>,
    pub(crate) values: Vec<SourceSpan>,
}

struct Builder<'a> {
    path: Vec<Option<&'a str>>,
    nodes: Vec<LogicalNodeInstance>,
    locations: Vec<NodeLocation>,
    component_spans: Vec<SourceSpan>,
    component_stack: Vec<PathComponent>,
    limits: InstanceLimits,
    overrides: usize,
    values: usize,
    current_ied: Option<String>,
    current_ap: Option<String>,
    current_ld: Option<String>,
}

impl<'a> Builder<'a> {
    fn new(limits: InstanceLimits) -> Self {
        Self {
            path: Vec::new(),
            nodes: Vec::new(),
            locations: Vec::new(),
            component_spans: Vec::new(),
            component_stack: Vec::new(),
            limits,
            overrides: 0,
            values: 0,
            current_ied: None,
            current_ap: None,
            current_ld: None,
        }
    }
    fn parent(&self) -> Option<&str> {
        self.path.last().copied().flatten()
    }

    #[allow(
        clippy::too_many_lines,
        reason = "exhaustive instance placement rules remain auditable"
    )]
    fn element(
        &mut self,
        name: &'a str,
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
    ) -> Result<(), InstanceError> {
        match (name, self.parent()) {
            ("IED", Some("SCL")) => self.current_ied = Some(required(attributes, "name", span)?),
            ("AccessPoint", Some("IED")) => {
                self.current_ap = Some(required(attributes, "name", span)?);
            }
            ("LDevice", Some("Server")) => {
                self.current_ld = Some(required(attributes, "inst", span)?);
            }
            ("LN0" | "LN", Some("LDevice")) => {
                if self.nodes.len() >= self.limits.max_nodes {
                    return Err(fail(
                        span,
                        InstanceErrorKind::ResourceLimit("instance nodes", self.limits.max_nodes),
                    ));
                }
                let class = required(attributes, "lnClass", span)?;
                let prefix = attribute(attributes, "prefix").unwrap_or_default();
                let inst = required(attributes, "inst", span)?;
                self.nodes.push(LogicalNodeInstance {
                    ied_name: self
                        .current_ied
                        .clone()
                        .ok_or_else(|| fail(span, InstanceErrorKind::InvalidPlacement("LN")))?,
                    access_point_name: self
                        .current_ap
                        .clone()
                        .ok_or_else(|| fail(span, InstanceErrorKind::InvalidPlacement("LN")))?,
                    logical_device_inst: self
                        .current_ld
                        .clone()
                        .ok_or_else(|| fail(span, InstanceErrorKind::InvalidPlacement("LN")))?,
                    name: format!("{prefix}{class}{inst}"),
                    type_id: required(attributes, "lnType", span)?,
                    data_objects: Vec::new(),
                });
                self.locations.push(NodeLocation {
                    span,
                    objects: Vec::new(),
                });
            }
            ("DOI", Some("LN" | "LN0")) => {
                self.component_stack.clear();
                self.component_spans.clear();
                self.nodes
                    .last_mut()
                    .ok_or_else(|| fail(span, InstanceErrorKind::InvalidPlacement("DOI")))?
                    .data_objects
                    .push(DataObjectInstance {
                        name: required(attributes, "name", span)?,
                        index: optional_u32(attributes, "ix", span)?,
                        overrides: Vec::new(),
                        array_counts: BTreeMap::new(),
                        nested_array_counts: BTreeMap::new(),
                    });
                self.locations
                    .last_mut()
                    .expect("node location")
                    .objects
                    .push(ObjectLocation {
                        span,
                        overrides: Vec::new(),
                    });
            }
            ("SDI", Some("DOI" | "SDI")) => {
                if self.component_stack.len() >= self.limits.max_path_depth {
                    return Err(fail(
                        span,
                        InstanceErrorKind::ResourceLimit(
                            "instance path depth",
                            self.limits.max_path_depth,
                        ),
                    ));
                }
                self.component_stack.push(PathComponent {
                    name: required(attributes, "name", span)?,
                    index: optional_u32(attributes, "ix", span)?,
                });
                self.component_spans.push(span);
            }
            ("DAI", Some("DOI" | "SDI")) => {
                if self.overrides >= self.limits.max_overrides {
                    return Err(fail(
                        span,
                        InstanceErrorKind::ResourceLimit(
                            "attribute overrides",
                            self.limits.max_overrides,
                        ),
                    ));
                }
                let mut path = self.component_stack.clone();
                path.push(PathComponent {
                    name: required(attributes, "name", span)?,
                    index: optional_u32(attributes, "ix", span)?,
                });
                self.nodes
                    .last_mut()
                    .and_then(|node| node.data_objects.last_mut())
                    .ok_or_else(|| fail(span, InstanceErrorKind::InvalidPlacement("DAI")))?
                    .overrides
                    .push(AttributeOverride {
                        path,
                        value_kind: optional_kind(attributes, span)?,
                        value_import: optional_bool(attributes, "valImport", span)?,
                        values: Vec::new(),
                    });
                let mut components = self.component_spans.clone();
                components.push(span);
                self.locations
                    .last_mut()
                    .expect("node location")
                    .objects
                    .last_mut()
                    .expect("object location")
                    .overrides
                    .push(OverrideLocation {
                        span,
                        components,
                        values: Vec::new(),
                    });
                self.overrides += 1;
            }
            ("Val", Some("DAI")) => {
                if self.values >= self.limits.max_values {
                    return Err(fail(
                        span,
                        InstanceErrorKind::ResourceLimit("instance values", self.limits.max_values),
                    ));
                }
                let value = InstanceValue {
                    setting_group: optional_u32(attributes, "sGroup", span)?,
                    lexical: String::new(),
                };
                self.last_override_mut(span)?.values.push(value);
                self.locations
                    .last_mut()
                    .expect("node location")
                    .objects
                    .last_mut()
                    .expect("object location")
                    .overrides
                    .last_mut()
                    .expect("override location")
                    .values
                    .push(span);
                self.values += 1;
            }
            ("DOI" | "SDI" | "DAI", _) => {
                return Err(fail(
                    span,
                    InstanceErrorKind::InvalidPlacement(match name {
                        "DOI" => "DOI",
                        "SDI" => "SDI",
                        "DAI" => "DAI",
                        _ => unreachable!(),
                    }),
                ));
            }
            _ => {}
        }
        Ok(())
    }

    fn end(&mut self, name: &str) {
        match name {
            "SDI" => {
                self.component_stack.pop();
                self.component_spans.pop();
            }
            "LDevice" => self.current_ld = None,
            "AccessPoint" => self.current_ap = None,
            "IED" => self.current_ied = None,
            _ => {}
        }
    }

    fn text(&mut self, value: &str) {
        if self.path.ends_with(&[Some("DAI"), Some("Val")])
            && let Some(last) = self
                .nodes
                .last_mut()
                .and_then(|node| node.data_objects.last_mut())
                .and_then(|object| object.overrides.last_mut())
                .and_then(|item| item.values.last_mut())
        {
            last.lexical.push_str(value);
        }
    }

    fn last_override_mut(
        &mut self,
        span: SourceSpan,
    ) -> Result<&mut AttributeOverride, InstanceError> {
        self.nodes
            .last_mut()
            .and_then(|node| node.data_objects.last_mut())
            .and_then(|object| object.overrides.last_mut())
            .ok_or_else(|| fail(span, InstanceErrorKind::InvalidPlacement("Val")))
    }
}

enum Schema<'a> {
    Object(&'a DataObjectType),
    AttributeType(&'a type_model::DataAttributeType),
}

/// Checks that an owned override path still resolves against its declaration.
/// # Errors
/// Unknown path/type or missing, unexpected or out-of-range array index.
pub fn validate_override_path(
    types: &TypeModel,
    object_type: &DataObjectType,
    path: &[PathComponent],
) -> Result<(), InstanceErrorKind> {
    resolve_attribute(types, object_type, path, None, None, &mut || false)
        .map(|_| ())
        .map_err(|error| error.kind)
}

fn resolve_attribute<'a>(
    types: &'a TypeModel,
    object_type: &'a DataObjectType,
    path: &[PathComponent],
    instance: Option<&DataObjectInstance>,
    location: Option<&OverrideLocation>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(&'a DataAttribute, Option<&'a str>), InstanceError> {
    let mut schema = Schema::Object(object_type);
    let mut owning_fc = None;
    let unknown_span = SourceSpan { start: 0, end: 0 };
    for (position, component) in path.iter().enumerate() {
        let span = location.map_or(unknown_span, |source| source.components[position]);
        checkpoint(span, cancelled)?;
        let last = position + 1 == path.len();
        let effective =
            |n| instance.map_or(n, |o| o.member_count(&path[..position], &component.name, n));
        let step = (|| -> Result<Option<&'a DataAttribute>, InstanceErrorKind> {
            match schema {
                Schema::Object(object) => {
                    let member = unique_declaration(
                        object.members.iter().filter(|member| match member {
                            DataObjectMember::Structured(item, _) => item.name == component.name,
                            DataObjectMember::Attribute(item) => item.name == component.name,
                        }),
                        &component.name,
                        InstanceErrorKind::UnknownPath,
                    )?;
                    match member {
                        DataObjectMember::Structured(item, count) => {
                            check_index(component, effective(*count))?;
                            schema = Schema::Object(unique_declaration(
                                types
                                    .data_object_types
                                    .iter()
                                    .filter(|kind| kind.id == item.type_id),
                                &item.type_id,
                                InstanceErrorKind::UnknownType,
                            )?);
                        }
                        DataObjectMember::Attribute(attribute) if last => {
                            check_index(component, effective(attribute.count))?;
                            owning_fc = attribute.functional_constraint.as_deref();
                            return Ok(Some(attribute));
                        }
                        DataObjectMember::Attribute(attribute)
                            if attribute.basic_type == "Struct" =>
                        {
                            owning_fc = attribute.functional_constraint.as_deref();
                            check_index(component, effective(attribute.count))?;
                            let id = attribute.type_id.as_ref().ok_or_else(|| {
                                InstanceErrorKind::UnknownType(component.name.clone())
                            })?;
                            schema = Schema::AttributeType(unique_declaration(
                                types
                                    .data_attribute_types
                                    .iter()
                                    .filter(|kind| &kind.id == id),
                                id,
                                InstanceErrorKind::UnknownType,
                            )?);
                        }
                        DataObjectMember::Attribute(_) => {
                            return Err(InstanceErrorKind::UnknownPath(component.name.clone()));
                        }
                    }
                }
                Schema::AttributeType(kind) => {
                    let attribute = unique_declaration(
                        kind.attributes
                            .iter()
                            .filter(|item| item.name == component.name),
                        &component.name,
                        InstanceErrorKind::UnknownPath,
                    )?;
                    check_index(component, effective(attribute.count))?;
                    if last {
                        return Ok(Some(attribute));
                    }
                    if attribute.basic_type != "Struct" {
                        return Err(InstanceErrorKind::UnknownPath(component.name.clone()));
                    }
                    let id = attribute
                        .type_id
                        .as_ref()
                        .ok_or_else(|| InstanceErrorKind::UnknownType(component.name.clone()))?;
                    schema = Schema::AttributeType(unique_declaration(
                        types
                            .data_attribute_types
                            .iter()
                            .filter(|next| &next.id == id),
                        id,
                        InstanceErrorKind::UnknownType,
                    )?);
                }
            }
            Ok(None)
        })()
        .map_err(|kind| fail(span, kind))?;
        if let Some(attribute) = step {
            return Ok((attribute, owning_fc));
        }
    }
    Err(fail(
        location.map_or(unknown_span, |source| source.span),
        InstanceErrorKind::UnknownPath(String::new()),
    ))
}

fn check_index(component: &PathComponent, count: u32) -> Result<(), InstanceErrorKind> {
    match (count, component.index) {
        (0, None) => Ok(()),
        (0, Some(_)) => Err(InstanceErrorKind::InvalidIndex(component.name.clone())),
        (_, Some(index)) if index < count => Ok(()),
        _ => Err(InstanceErrorKind::InvalidIndex(component.name.clone())),
    }
}

fn instance_value_status<'a>(
    types: &'a TypeModel,
    attribute: &'a DataAttribute,
    normalized: &str,
    catalogs: &mut BTreeMap<&'a str, Option<type_model::CheckedEnum<'a>>>,
) -> LexicalValueStatus {
    if attribute.basic_type != "Enum" {
        return lexical_value_status(types, attribute, normalized);
    }
    let Some(id) = attribute.type_id.as_deref() else {
        return LexicalValueStatus::Unsupported;
    };
    let labels = catalogs
        .entry(id)
        .or_insert_with(|| type_model::checked_enum_index(types, id));
    match labels {
        None => LexicalValueStatus::Unsupported,
        Some(index) if index.entry(normalized).is_some() => LexicalValueStatus::Valid,
        Some(_) => LexicalValueStatus::Invalid,
    }
}

fn validate(
    nodes: &mut [LogicalNodeInstance],
    locations: &[NodeLocation],
    types: &TypeModel,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), InstanceError> {
    // The type graph stays immutable for this pass. Keep only catalogs used by DAI values.
    let mut catalogs = BTreeMap::new();
    for (node, node_location) in nodes.iter_mut().zip(locations) {
        checkpoint(node_location.span, cancelled)?;
        let ln_type = types
            .logical_node_types
            .iter()
            .find(|kind| kind.id == node.type_id)
            .ok_or_else(|| {
                fail(
                    node_location.span,
                    InstanceErrorKind::UnknownType(node.type_id.clone()),
                )
            })?;
        let mut doi_keys = BTreeSet::new();
        for (object, object_location) in node.data_objects.iter_mut().zip(&node_location.objects) {
            checkpoint(object_location.span, cancelled)?;
            if !doi_keys.insert((object.name.clone(), object.index)) {
                return Err(fail(
                    object_location.span,
                    InstanceErrorKind::DuplicatePath(object.name.clone()),
                ));
            }
            if object.index.is_some() {
                return Err(fail(
                    object_location.span,
                    InstanceErrorKind::InvalidIndex(object.name.clone()),
                ));
            }
            let declaration = ln_type
                .data_objects
                .iter()
                .find(|item| item.name == object.name)
                .ok_or_else(|| {
                    fail(
                        object_location.span,
                        InstanceErrorKind::UnknownPath(object.name.clone()),
                    )
                })?;
            let object_type = types
                .data_object_types
                .iter()
                .find(|kind| kind.id == declaration.type_id)
                .ok_or_else(|| {
                    fail(
                        object_location.span,
                        InstanceErrorKind::UnknownType(declaration.type_id.clone()),
                    )
                })?;
            let mut paths = BTreeSet::new();
            for (i, location) in object_location.overrides.iter().enumerate() {
                let item = &object.overrides[i];
                checkpoint(location.span, cancelled)?;
                let key: Vec<_> = item
                    .path
                    .iter()
                    .map(|part| (part.name.clone(), part.index))
                    .collect();
                if !paths.insert(key) {
                    return Err(fail(
                        location.span,
                        InstanceErrorKind::DuplicatePath(object.name.clone()),
                    ));
                }
                let (attribute, _) = resolve_attribute(
                    types,
                    object_type,
                    &item.path,
                    Some(object),
                    Some(location),
                    cancelled,
                )?;
                let item = &mut object.overrides[i];
                let mut groups = BTreeSet::new();
                for (value, span) in item.values.iter_mut().zip(&location.values) {
                    checkpoint(*span, cancelled)?;
                    let normalized =
                        crate::lexical::normalize_value(&attribute.basic_type, &value.lexical);
                    if normalized.len() != value.lexical.len() {
                        value.lexical = normalized.to_owned();
                    }
                    let status =
                        instance_value_status(types, attribute, &value.lexical, &mut catalogs);
                    if status == LexicalValueStatus::Unsupported {
                        return Err(fail(
                            *span,
                            InstanceErrorKind::UnsupportedValue(attribute.basic_type.clone()),
                        ));
                    }
                    if status == LexicalValueStatus::Invalid || !groups.insert(value.setting_group)
                    {
                        return Err(fail(
                            *span,
                            InstanceErrorKind::InvalidValue(object.name.clone()),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Builds runtime hierarchy, type graph, and checked DOI/SDI/DAI instance overrides.
///
/// # Errors
///
/// Returns [`InstanceError`] for failures in any layer, invalid paths/indices/values, duplicates,
/// or exceeded instance limits.
pub fn generate(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    runtime_limits: RuntimeLimits,
    type_limits: TypeModelLimits,
    instance_limits: InstanceLimits,
) -> Result<InstanceModel, InstanceError> {
    generate_cancellable(
        input,
        document_kind,
        policy,
        runtime_limits,
        type_limits,
        instance_limits,
        &mut || false,
    )
}

fn checkpoint(span: SourceSpan, cancelled: &mut dyn FnMut() -> bool) -> Result<(), InstanceError> {
    crate::namespace::check_cancel(cancelled)
        .map_err(|cause| fail(span, InstanceErrorKind::Namespace(Box::new(cause))))
}

/// Builds checked instances with cooperative cancellation across all loading passes.
///
/// Cancellation is polled during core validation, runtime/type generation, XML events,
/// each instance node/object/override/path component/value and before publication.
/// Individual XML scans, template searches, lexical checks, allocations and cleanup
/// are not interruptible. No partial model escapes; the input remains unchanged.
/// # Errors
/// Ordinary instance errors or a nested [`NamespaceError::Cancelled`]. Parsing errors
/// encountered before the next cancellation checkpoint retain their normal precedence.
#[allow(
    clippy::too_many_arguments,
    reason = "additive cancellation preserves existing generation parameters"
)]
pub fn generate_cancellable(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    runtime_limits: RuntimeLimits,
    type_limits: TypeModelLimits,
    instance_limits: InstanceLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<InstanceModel, InstanceError> {
    generate_with_profile(
        input,
        document_kind,
        policy,
        type_model::TypeProfile::Supported,
        runtime_limits,
        type_limits,
        instance_limits,
        cancelled,
    )
}

/// Build an engineering instance model with an explicit scalar type profile.
/// LegacyInt128 retains signed 128-bit template and DAI literals, subject to
/// the same path, limit, edition and cancellation checks as ordinary loading.
///
/// # Errors
/// Returns the same located instance errors as the default loader.
#[allow(
    clippy::too_many_arguments,
    reason = "edition, type profile, limits and cancellation are independent"
)]
pub fn generate_with_profile(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    profile: type_model::TypeProfile,
    runtime_limits: RuntimeLimits,
    type_limits: TypeModelLimits,
    instance_limits: InstanceLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<InstanceModel, InstanceError> {
    generate_located(
        input,
        document_kind,
        policy,
        profile,
        runtime_limits,
        type_limits,
        instance_limits,
        cancelled,
    )
    .map(|(model, _)| model)
}

pub(crate) struct Locations {
    pub(crate) types: type_model::Locations,
    pub(crate) nodes: Vec<NodeLocation>,
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep explicit arguments and the existing call signature"
)]
pub(crate) fn generate_located(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    profile: type_model::TypeProfile,
    runtime_limits: RuntimeLimits,
    type_limits: TypeModelLimits,
    instance_limits: InstanceLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(InstanceModel, Locations), InstanceError> {
    generate_inner(
        input,
        document_kind,
        policy,
        profile,
        runtime_limits,
        type_limits,
        instance_limits,
        cancelled,
    )
    .map_err(|mut error| {
        let limits = combined_validation_limits(runtime_limits, type_limits).xml;
        let attribute = match &error.kind {
            InstanceErrorKind::InvalidAttribute(name) => Some(*name),
            InstanceErrorKind::UnknownPath(_) | InstanceErrorKind::DuplicatePath(_) => Some("name"),
            InstanceErrorKind::InvalidIndex(_) => Some("ix"),
            _ => None,
        };
        if let Some(span) = attribute
            .and_then(|name| crate::source::attribute_span(input, error.span, name, limits))
        {
            error.span = span;
        }
        if matches!(
            error.kind,
            InstanceErrorKind::InvalidValue(_) | InstanceErrorKind::UnsupportedValue(_)
        ) && let Some(span) = crate::source::value_span(input, error.span, limits)
        {
            error.span = span;
        }
        error
    })
}
#[allow(
    clippy::too_many_lines,
    reason = "Keep the staged model generation and final publication in one function"
)]
#[allow(
    clippy::too_many_arguments,
    reason = "Keep explicit arguments and the existing call signature"
)]
fn generate_inner(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    profile: type_model::TypeProfile,
    runtime_limits: RuntimeLimits,
    type_limits: TypeModelLimits,
    instance_limits: InstanceLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(InstanceModel, Locations), InstanceError> {
    let validation_limits = combined_validation_limits(runtime_limits, type_limits);
    let document = model::parse_spanned_cancellable(
        input,
        document_kind,
        policy,
        validation_limits,
        cancelled,
    )
    .map_err(|error| fail(error.span, InstanceErrorKind::Model(Box::new(error.value))))?;
    let runtime = runtime::generate_validated_cancellable(
        input,
        document_kind,
        runtime_limits,
        &document.model().header,
        cancelled,
    )
    .map_err(|error| fail(error.span, InstanceErrorKind::Runtime(Box::new(error))))?;
    let (types, mut type_locations) = type_model::generate_located(
        input,
        type_limits,
        profile,
        type_model::CountMode::Instance,
        cancelled,
    )
    .map_err(|error| fail(error.span, InstanceErrorKind::Types(Box::new(error))))?;
    checkpoint(SourceSpan { start: 0, end: 0 }, cancelled)?;
    let mut reader =
        NamespaceReader::with_limits(input, validation_limits.xml).map_err(|error| {
            fail(
                SourceSpan { start: 0, end: 0 },
                InstanceErrorKind::Namespace(Box::new(error)),
            )
        })?;
    let mut builder = Builder::new(instance_limits);
    while let Some(event) = reader
        .next_spanned_event_cancellable(cancelled)
        .map_err(|error| {
            fail(
                reader.diagnostic_span(),
                InstanceErrorKind::Namespace(Box::new(error)),
            )
        })?
    {
        let cdata = matches!(event.value, NamespaceEvent::Cdata(_));
        let empty = matches!(event.value, NamespaceEvent::EmptyElement { .. });
        match event.value {
            NamespaceEvent::StartElement { name, attributes }
            | NamespaceEvent::EmptyElement { name, attributes } => {
                let semantic = name.namespace_uri == Some(SCL_NAMESPACE);
                if semantic {
                    crate::namespace::with_decoded_attributes(
                        &attributes,
                        || {
                            fail(
                                event.span,
                                InstanceErrorKind::InvalidAttribute(
                                    "attribute character reference",
                                ),
                            )
                        },
                        |attributes| builder.element(name.local_name, attributes, event.span),
                    )?;
                    if empty {
                        builder.end(name.local_name);
                    }
                }
                if !empty {
                    builder.path.push(semantic.then_some(name.local_name));
                }
            }
            NamespaceEvent::EndElement { name } => {
                if name.namespace_uri == Some(SCL_NAMESPACE) {
                    builder.end(name.local_name);
                }
                builder.path.pop();
            }
            NamespaceEvent::Text(value) | NamespaceEvent::Cdata(value)
                if builder.path.ends_with(&[Some("DAI"), Some("Val")]) =>
            {
                let decoded = crate::lexical::decode_xml_text(value, cdata).map_err(|_| {
                    fail(
                        event.span,
                        InstanceErrorKind::InvalidAttribute("text character reference"),
                    )
                })?;
                builder.text(&decoded);
            }
            NamespaceEvent::Text(_) | NamespaceEvent::Cdata(_) => {}
        }
    }
    if !type_locations.doi_counts.is_empty() {
        for (node, loc) in builder.nodes.iter_mut().zip(&builder.locations) {
            for (doi, source) in node.data_objects.iter_mut().zip(&loc.objects) {
                checkpoint(source.span, cancelled)?;
                if let Some(mut counts) = type_locations.doi_counts.remove(&source.span.start) {
                    doi.array_counts = counts.remove(&Vec::new()).unwrap_or_default();
                    doi.nested_array_counts = counts;
                }
            }
        }
        if !type_locations.doi_counts.is_empty() {
            return Err(fail(
                SourceSpan { start: 0, end: 0 },
                InstanceErrorKind::InvalidPlacement("DOI"),
            ));
        }
    }
    validate(&mut builder.nodes, &builder.locations, &types, cancelled)?;
    checkpoint(
        SourceSpan {
            start: input.len(),
            end: input.len(),
        },
        cancelled,
    )?;
    Ok((
        InstanceModel {
            runtime,
            types,
            logical_nodes: builder.nodes,
        },
        Locations {
            types: type_locations,
            nodes: builder.locations,
        },
    ))
}

const fn combined_validation_limits(
    runtime: RuntimeLimits,
    types: TypeModelLimits,
) -> crate::validation::ValidationLimits {
    let mut limits = runtime.validation;
    if types.validation.xml.max_document_size < limits.xml.max_document_size {
        limits.xml.max_document_size = types.validation.xml.max_document_size;
    }
    if types.validation.xml.max_depth < limits.xml.max_depth {
        limits.xml.max_depth = types.validation.xml.max_depth;
    }
    if types.validation.xml.max_attributes < limits.xml.max_attributes {
        limits.xml.max_attributes = types.validation.xml.max_attributes;
    }
    if types.validation.xml.max_name_length < limits.xml.max_name_length {
        limits.xml.max_name_length = types.validation.xml.max_name_length;
    }
    if types.validation.xml.max_text_length < limits.xml.max_text_length {
        limits.xml.max_text_length = types.validation.xml.max_text_length;
    }
    if types.validation.max_ieds < limits.max_ieds {
        limits.max_ieds = types.validation.max_ieds;
    }
    if types.validation.max_substations < limits.max_substations {
        limits.max_substations = types.validation.max_substations;
    }
    if types.validation.max_connected_ap_references < limits.max_connected_ap_references {
        limits.max_connected_ap_references = types.validation.max_connected_ap_references;
    }
    limits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::SclEdition;

    fn policy() -> CompatibilityPolicy {
        CompatibilityPolicy::Exact(SclEdition::Edition2_0)
    }
    fn document(overrides: &str) -> String {
        format!(
            r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="instances"/><IED name="IED1"><AccessPoint name="AP1"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="LN">{overrides}</LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="LN" lnClass="LLN0"><DO name="Beh" type="D"/></LNodeType><DOType id="D" cdc="ENS"><DA name="stVal" bType="Enum" type="E" fc="ST"/><DA name="cfg" bType="Struct" type="S" fc="CF"/></DOType><DAType id="S"><BDA name="enabled" bType="BOOLEAN"/></DAType><EnumType id="E"><EnumVal ord="1">on</EnumVal><EnumVal ord="2">off</EnumVal></EnumType></DataTypeTemplates></SCL>"#
        )
    }
    fn expected_diagnostic(input: &str, target: &str, category: &str) -> SourceSpan {
        let tag = input.rfind(target).unwrap();
        if category == "value" {
            let start = tag + target.len();
            return SourceSpan {
                start,
                end: start + input[start..].find("</Val>").unwrap(),
            };
        }
        let key = if category == "index" {
            "ix=\""
        } else {
            "name=\""
        };
        if let Some(relative) = target.find(key) {
            let start = tag + relative + key.len();
            SourceSpan {
                start,
                end: start + input[start..].find('"').unwrap(),
            }
        } else {
            SourceSpan {
                start: tag,
                end: tag + target.len(),
            }
        }
    }

    #[test]
    fn edited_models_reject_ambiguous_declarations_along_the_selected_path() {
        let original = generate(
            document("").as_bytes(),
            DocumentKind::Icd,
            policy(),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let path = ["cfg", "enabled"].map(|name| PathComponent {
            name: name.into(),
            index: None,
        });
        let check = |model: &InstanceModel, name: &str| {
            assert_eq!(
                model.effective_initial_value(0, "Beh", &path, None),
                Err(InstanceErrorKind::DuplicatePath(name.into()))
            );
        };
        let mut model = original.clone();
        model
            .types
            .logical_node_types
            .push(model.types.logical_node_types[0].clone());
        check(&model, "LN");
        let mut model = original.clone();
        let objects = &mut model.types.logical_node_types[0].data_objects;
        objects.push(objects[0].clone());
        check(&model, "Beh");
        let mut model = original.clone();
        model
            .types
            .data_object_types
            .push(model.types.data_object_types[0].clone());
        check(&model, "D");
        let mut model = original.clone();
        let members = &mut model.types.data_object_types[0].members;
        members.push(members[1].clone());
        check(&model, "cfg");
        let mut model = original.clone();
        model
            .types
            .data_attribute_types
            .push(model.types.data_attribute_types[0].clone());
        check(&model, "S");
        let mut model = original;
        let attributes = &mut model.types.data_attribute_types[0].attributes;
        let mut conflicting = attributes[0].clone();
        conflicting.basic_type = "INT32".into();
        attributes.push(conflicting);
        check(&model, "enabled");
        model.types.data_attribute_types[0].attributes.reverse();
        check(&model, "enabled");
    }

    #[test]
    fn engineering_and_startup_enum_report_the_failed_selection() {
        let source = document(r#"<DOI name="Beh"><DAI name="stVal"><Val>on</Val></DAI></DOI>"#);
        let mut model = generate(
            source.as_bytes(),
            DocumentKind::Icd,
            policy(),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let check = |model: &InstanceModel, names: &[&str], expected: InstanceErrorKind| {
            let path: Vec<_> = names
                .iter()
                .map(|name| PathComponent {
                    name: (*name).into(),
                    index: None,
                })
                .collect();
            assert_eq!(
                model
                    .effective_initial_enum(0, "Beh", &path, None)
                    .unwrap_err(),
                expected
            );
            assert_eq!(
                model.startup_enum(0, "Beh", &path, None).unwrap_err(),
                expected
            );
        };
        check(
            &model,
            &["missing"],
            InstanceErrorKind::UnknownPath("missing".into()),
        );
        check(
            &model,
            &["cfg", "enabled"],
            InstanceErrorKind::InvalidAttribute("bType"),
        );
        let field = &["stVal"];
        model.logical_nodes[0].data_objects[0].overrides[0].values[0].lexical = "other".into();
        check(
            &model,
            field,
            InstanceErrorKind::InvalidValue("other".into()),
        );
        model.types.enum_types[0].values.clear();
        check(
            &model,
            field,
            InstanceErrorKind::InvalidAttribute("EnumType"),
        );
        model.types.enum_types.clear();
        check(&model, field, InstanceErrorKind::UnknownType("E".into()));
        let DataObjectMember::Attribute(leaf) = &mut model.types.data_object_types[0].members[0]
        else {
            panic!("fixture requires stVal")
        };
        leaf.type_id = None;
        check(&model, field, InstanceErrorKind::InvalidAttribute("type"));
    }

    #[test]
    fn setting_group_lexical_forms_match_in_templates_and_instances() {
        for (token, expected) in [
            (" +0002 ", Some(2)),
            ("-00", Some(0)),
            ("4294967295", Some(u32::MAX)),
            ("-1", None),
            ("4294967296", None),
            ("1 2", None),
            ("", None),
            ("\u{a0}2", None),
        ] {
            let assign = format!(r#"<Val sGroup="{token}">off</Val>"#);
            for instance in [true, false] {
                let source = if instance {
                    document(&format!(
                        r#"<DOI name="Beh"><DAI name="stVal">{assign}</DAI></DOI>"#
                    ))
                } else {
                    document("").replace(
                        r#"type="E" fc="ST"/>"#,
                        &format!(r#"type="E" fc="ST">{assign}</DA>"#),
                    )
                };
                let parsed = generate(
                    source.as_bytes(),
                    DocumentKind::Icd,
                    policy(),
                    Default::default(),
                    Default::default(),
                    Default::default(),
                );
                if let Some(group) = expected {
                    let model = parsed.unwrap();
                    let path = [PathComponent {
                        name: "stVal".into(),
                        index: None,
                    }];
                    assert_eq!(
                        model
                            .effective_initial_value(0, "Beh", &path, Some(group))
                            .unwrap(),
                        Some("off")
                    );
                    assert_eq!(
                        model
                            .effective_initial_value(0, "Beh", &path, None)
                            .unwrap(),
                        None
                    );
                } else {
                    assert!(parsed.is_err(), "accepted {token:?} (instance={instance})");
                }
            }
        }
    }

    #[test]
    fn node_enum_inventory_follows_shared_sdo_and_array_declarations() {
        use EnumDeclarationOwner::{DataAttributeType, DataObjectType};
        let source = document("")
            .replace("</LNodeType>", r#"<DO name="Other" type="D"/></LNodeType>"#)
            .replace(r#"<DA name="stVal""#, r#"<SDO name="Sub" type="Child"/><DA name="stVal""#)
            .replace(r#"name="enabled" bType="BOOLEAN""#, r#"name="enabled" bType="Enum" type="E" count="32""#)
            .replace("</DataTypeTemplates>", r#"<DOType id="Child" cdc="ENS"><DA name="state" fc="ST" bType="Enum" type="Extra"/></DOType><EnumType id="Extra"><EnumVal ord="-7">normal</EnumVal></EnumType><EnumType id="Unused"><EnumVal ord="9">unused</EnumVal></EnumType></DataTypeTemplates>"#);
        let mut model = generate(
            source.as_bytes(),
            DocumentKind::Icd,
            policy(),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let result = model.node_enum_inventory(0).unwrap();
        assert_eq!(
            result.catalogs.keys().copied().collect::<Vec<_>>(),
            ["E", "Extra"]
        );
        assert_eq!(result.members.len(), 3);
        assert_eq!(result.members[&(DataObjectType("D"), "stVal")], "E");
        assert_eq!(result.members[&(DataAttributeType("S"), "enabled")], "E");
        assert_eq!(result.members[&(DataObjectType("Child"), "state")], "Extra");
        assert_eq!(
            result.catalogs["Extra"]
                .entry_by_ordinal(-7)
                .unwrap()
                .label(),
            "normal"
        );
        let unused = model
            .types
            .enum_types
            .iter()
            .find(|t| t.id == "Unused")
            .unwrap()
            .clone();
        model.types.enum_types.push(unused);
        assert!(model.node_enum_inventory(0).is_ok());
        let used = model
            .types
            .enum_types
            .iter()
            .find(|t| t.id == "Extra")
            .unwrap()
            .clone();
        model.types.enum_types.push(used);
        assert!(
            matches!(model.node_enum_inventory(0), Err(InstanceErrorKind::DuplicatePath(id)) if id == "Extra")
        );
        model.types.enum_types.retain(|t| t.id != "Extra");
        assert!(
            matches!(model.node_enum_inventory(0), Err(InstanceErrorKind::UnknownType(id)) if id == "Extra")
        );
    }

    #[test]
    fn all_effective_values_preserve_ungrouped_zero_and_exact_overrides() {
        let source = document(r#"<DOI name="Beh"><DAI name="stVal"><Val sGroup="-0">off</Val><Val sGroup="2">on</Val></DAI></DOI>"#)
            .replace(r#"type="E" fc="ST"/>"#, r#"type="E" fc="ST"><Val>on</Val><Val sGroup="1">off</Val><Val sGroup="2">off</Val></DA>"#);
        let mut model = generate(
            source.as_bytes(),
            DocumentKind::Icd,
            policy(),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let path = [PathComponent {
            name: "stVal".into(),
            index: None,
        }];
        let all = model.effective_initial_values(0, "Beh", &path).unwrap();
        assert_eq!(
            all.into_iter().collect::<Vec<_>>(),
            [
                (None, "on"),
                (Some(0), "off"),
                (Some(1), "off"),
                (Some(2), "on")
            ]
        );
        let choices = model.effective_initial_enums(0, "Beh", &path).unwrap();
        assert_eq!(choices.catalog.id, "E");
        assert_eq!(
            choices
                .selected
                .into_iter()
                .map(|(g, e)| (g, e.ordinal))
                .collect::<Vec<_>>(),
            [(None, 1), (Some(0), 2), (Some(1), 2), (Some(2), 1)]
        );
        let values = &mut model.logical_nodes[0].data_objects[0].overrides[0].values;
        values.push(values[0].clone());
        assert!(matches!(
            model.effective_initial_values(0, "Beh", &path),
            Err(InstanceErrorKind::InvalidValue(_))
        ));
    }

    #[test]
    #[allow(
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "Bounded signed range. Nonnegative fixture or field"
    )]
    fn grouped_enum_lookup_handles_reverse_catalog_order_and_late_conflicts() {
        let source = document("");
        let mut model = generate(
            source.as_bytes(),
            DocumentKind::Icd,
            policy(),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let DataObjectMember::Attribute(leaf) = &mut model.types.data_object_types[0].members[0]
        else {
            panic!("fixture requires stVal")
        };
        let entries = &mut model.types.enum_types[0].values;
        entries.clear();
        for n in (0..1024).rev() {
            entries.push(type_model::EnumValue {
                ordinal: -n,
                value: format!("mode-{n}"),
            });
            leaf.initial_values.push(type_model::InitialValue {
                setting_group: Some(n as u32),
                lexical: format!(" mode-{n}\t"),
            });
        }
        let path = [PathComponent {
            name: "stVal".into(),
            index: None,
        }];
        let resolved = model.effective_initial_enums(0, "Beh", &path).unwrap();
        assert_eq!(resolved.selected.len(), 1024);
        for (group, entry) in resolved.selected {
            assert_eq!(entry.ordinal, -(group.unwrap() as i32));
        }
        model.types.enum_types[0].values.last_mut().unwrap().value = " mode-1023 ".into();
        assert_eq!(
            model.effective_initial_enums(0, "Beh", &path),
            Err(InstanceErrorKind::InvalidAttribute("EnumType"))
        );
    }

    #[test]
    fn unassigned_enum_groups_keep_the_catalog_and_validate_later_edits() {
        let source = document("").replace("</EnumType>", r#"<EnumVal ord="-9"/></EnumType>"#);
        let mut model = generate(
            source.as_bytes(),
            DocumentKind::Icd,
            policy(),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let path = [PathComponent {
            name: "stVal".into(),
            index: None,
        }];
        let result = model.effective_initial_enums(0, "Beh", &path).unwrap();
        assert!(result.selected.is_empty());
        assert_eq!(result.catalog.entry("").unwrap().ordinal, -9);
        let DataObjectMember::Attribute(leaf) = &mut model.types.data_object_types[0].members[0]
        else {
            panic!("fixture requires stVal")
        };
        leaf.initial_values.push(type_model::InitialValue {
            setting_group: Some(1),
            lexical: String::new(),
        });
        assert_eq!(
            model
                .effective_initial_enums(0, "Beh", &path)
                .unwrap()
                .selected[&Some(1)]
                .ordinal,
            -9
        );
        model.types.enum_types[0].values.pop();
        assert!(matches!(model.effective_initial_enums(0, "Beh", &path),
            Err(InstanceErrorKind::InvalidValue(label)) if label.is_empty()));
    }

    #[test]
    fn duplicate_values_only_fail_at_the_selected_priority() {
        let source = include_str!("../tests/fixtures/server/caller_settings.icd").replace(
            "</LN0>",
            r#"<DOI name="Setting"><DAI name="setVal"><Val>42</Val></DAI></DOI></LN0>"#,
        );
        let mut model = generate(
            source.as_bytes(),
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_0),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let path = [PathComponent {
            name: "setVal".into(),
            index: None,
        }];
        let group = core::num::NonZeroU32::MIN;
        let DataObjectMember::Attribute(leaf) = &mut model.types.data_object_types[0].members[0]
        else {
            panic!("fixture requires a DA")
        };
        leaf.initial_values.push(leaf.initial_values[0].clone());
        let error = || Err(InstanceErrorKind::InvalidValue("Setting".into()));
        assert_eq!(
            model.effective_initial_value(0, "Setting", &path, Some(1)),
            error()
        );
        assert_eq!(
            model.effective_initial_value(0, "Setting", &path, Some(2)),
            Ok(Some("22"))
        );
        assert_eq!(
            model.initial_setting_value(0, "Setting", &path, group),
            Ok(Some("42"))
        );
        let values = &mut model.logical_nodes[0].data_objects[0].overrides[0].values;
        values.push(values[0].clone());
        assert_eq!(
            model.initial_setting_value(0, "Setting", &path, group),
            error()
        );
        let values = &mut model.logical_nodes[0].data_objects[0].overrides[0].values;
        let mut exact = values[0].clone();
        exact.setting_group = Some(1);
        exact.lexical = "17".into();
        values.push(exact);
        assert_eq!(
            model.initial_setting_value(0, "Setting", &path, group),
            Ok(Some("17"))
        );
    }

    #[test]
    fn initial_setting_value_uses_the_fc_of_the_owning_da() {
        let source = document("")
            .replace("</DOType>", r#"<DA name="committed" bType="Struct" type="S" fc="SG"/><DA name="edit" bType="Struct" type="S" fc="SE"/></DOType>"#)
            .replace(r#"<BDA name="enabled" bType="BOOLEAN"/>"#,
                r#"<BDA name="inner" bType="Struct" type="Inner" count="2"/>"#)
            .replace("</DAType>", r#"</DAType><DAType id="Inner"><BDA name="enabled" bType="BOOLEAN"><Val>true</Val></BDA></DAType>"#);
        let model = generate(
            source.as_bytes(),
            DocumentKind::Icd,
            policy(),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let group = core::num::NonZeroU32::MIN;
        for name in ["committed", "edit", "cfg"] {
            let path = [
                PathComponent {
                    name: name.into(),
                    index: None,
                },
                PathComponent {
                    name: "inner".into(),
                    index: Some(1),
                },
                PathComponent {
                    name: "enabled".into(),
                    index: None,
                },
            ];
            assert_eq!(
                model.effective_initial_value(0, "Beh", &path, None),
                Ok(Some("true"))
            );
            let value = model.initial_setting_value(0, "Beh", &path, group);
            if name == "cfg" {
                assert_eq!(value, Err(InstanceErrorKind::InvalidAttribute("fc")));
            } else {
                assert_eq!(value, Ok(Some("true")));
            }
        }
        let status = [PathComponent {
            name: "stVal".into(),
            index: None,
        }];
        assert_eq!(
            model.initial_setting_value(0, "Beh", &status, group),
            Err(InstanceErrorKind::InvalidAttribute("fc"))
        );
    }

    #[test]
    fn array_index_spelling_preserves_bounds_and_element_identity() {
        for (token, expected) in [
            (" +001 ", Some(1)),
            ("-0", Some(0)),
            ("2", None),
            ("-1", None),
            ("1 0", None),
        ] {
            let source = document(&format!(
                r#"<DOI name="Beh"><DAI name="stVal" ix="{token}"><Val>off</Val></DAI></DOI>"#
            ))
            .replace(
                r#"name="stVal" bType="Enum""#,
                r#"name="stVal" count="2" bType="Enum""#,
            );
            let result = generate(
                source.as_bytes(),
                DocumentKind::Icd,
                policy(),
                Default::default(),
                Default::default(),
                Default::default(),
            );
            if let Some(index) = expected {
                let model = result.unwrap();
                assert_eq!(
                    model.logical_nodes[0].data_objects[0].overrides[0].path[0].index,
                    Some(index)
                );
            } else {
                assert!(result.is_err(), "accepted {token:?}");
            }
        }
    }

    #[test]
    fn resolves_and_validates_instance_overrides() {
        let input = document(
            r#"<DOI name="Beh"><DAI name="stVal" valKind="Conf"><Val>on</Val></DAI><SDI name="cfg"><DAI name="enabled"><Val>true</Val></DAI></SDI></DOI>"#,
        );
        let model = generate(
            input.as_bytes(),
            DocumentKind::Icd,
            policy(),
            RuntimeLimits::default(),
            TypeModelLimits::default(),
            InstanceLimits::default(),
        )
        .expect("instances");
        assert_eq!(model.logical_nodes[0].data_objects[0].overrides.len(), 2);
        assert_eq!(
            model.logical_nodes[0].data_objects[0].overrides[1].values[0].lexical,
            "true"
        );
    }

    #[test]
    fn binding_errors_identify_the_offending_instance_tag() {
        let cases = [
            (
                r#"<DOI name="Missing"/>"#,
                r#"<DOI name="Missing"/>"#,
                "path",
            ),
            (
                r#"<DOI name="Beh" ix="0"/>"#,
                r#"<DOI name="Beh" ix="0"/>"#,
                "index",
            ),
            (
                r#"<DOI name="Beh"/><DOI name="Beh"/>"#,
                r#"<DOI name="Beh"/>"#,
                "duplicate",
            ),
            (
                r#"<DOI name="Beh"><DAI name="stVal"/><DAI name="stVal"/></DOI>"#,
                r#"<DAI name="stVal"/>"#,
                "duplicate",
            ),
            (
                r#"<DOI name="Beh"><DAI name="missing"/></DOI>"#,
                r#"<DAI name="missing"/>"#,
                "path",
            ),
            (
                r#"<DOI name="Beh"><SDI name="missing"><DAI name="enabled"/></SDI></DOI>"#,
                r#"<SDI name="missing">"#,
                "path",
            ),
            (
                r#"<DOI name="Beh"><SDI name="stVal"><DAI name="enabled"/></SDI></DOI>"#,
                r#"<SDI name="stVal">"#,
                "path",
            ),
            (
                r#"<DOI name="Beh"><SDI name="cfg"><DAI name="enabled" ix="0"/></SDI></DOI>"#,
                r#"<DAI name="enabled" ix="0"/>"#,
                "index",
            ),
            (
                r#"<DOI name="Beh"><SDI name="cfg" ix="0"><DAI name="enabled"/></SDI></DOI>"#,
                r#"<SDI name="cfg" ix="0">"#,
                "index",
            ),
            (
                r#"<DOI name="Beh"><DAI name="stVal"><Val>on</Val><Val sGroup="2">bad</Val></DAI></DOI>"#,
                r#"<Val sGroup="2">"#,
                "value",
            ),
            (
                r#"<DOI name="Beh"><SDI name="cfg"><DAI name="enabled"><Val><![CDATA[wrong]]></Val></DAI></SDI></DOI>"#,
                "<Val>",
                "value",
            ),
            (
                r#"<DOI name="Beh"><f:SDI name="missing"/><SDI name="cfg"><f:DAI name="ignored"/><DAI name="enabled"><f:Val>ignored</f:Val><Val>wrong</Val></DAI></SDI></DOI>"#,
                "<Val>",
                "value",
            ),
        ];
        for (overrides, target, category) in cases {
            let input = format!("<!-- Ж -->{}", document(overrides)).replacen(
                "<SCL ",
                r#"<SCL xmlns:f="urn:foreign" "#,
                1,
            );
            let error = generate(
                input.as_bytes(),
                DocumentKind::Icd,
                policy(),
                RuntimeLimits::default(),
                TypeModelLimits::default(),
                InstanceLimits::default(),
            )
            .unwrap_err();
            assert_eq!(
                error.span,
                expected_diagnostic(&input, target, category),
                "{error}"
            );
            let actual = match error.kind {
                InstanceErrorKind::UnknownPath(_) => "path",
                InstanceErrorKind::InvalidIndex(_) => "index",
                InstanceErrorKind::DuplicatePath(_) => "duplicate",
                InstanceErrorKind::InvalidValue(_) => "value",
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(actual, category);
        }
    }

    #[test]
    fn array_component_ranges_and_valid_indexed_instances() {
        for (index, target) in [
            (None, r#"<SDI name="cfg">"#),
            (Some(2), r#"<SDI name="cfg" ix="2">"#),
        ] {
            let input = document(&format!(
                r#"<DOI name="Beh">{target}<DAI name="enabled"/></SDI></DOI>"#
            ))
            .replace(
                r#"name="cfg" bType="Struct""#,
                r#"name="cfg" count="2" bType="Struct""#,
            );
            let error = generate(
                input.as_bytes(),
                DocumentKind::Icd,
                policy(),
                RuntimeLimits::default(),
                TypeModelLimits::default(),
                InstanceLimits::default(),
            )
            .unwrap_err();
            assert_eq!(
                error.span,
                expected_diagnostic(&input, target, "index"),
                "index {index:?}"
            );
            assert!(matches!(error.kind, InstanceErrorKind::InvalidIndex(_)));
        }
        let input = document(r#"<DOI name="Beh"><SDI name="cfg" ix="1"><DAI name="enabled"><Val>true</Val></DAI></SDI></DOI>"#)
            .replace(r#"name="cfg" bType="Struct""#, r#"name="cfg" count="2" bType="Struct""#);
        generate(
            input.as_bytes(),
            DocumentKind::Icd,
            policy(),
            RuntimeLimits::default(),
            TypeModelLimits::default(),
            InstanceLimits::default(),
        )
        .expect("valid indexed instance");
    }

    #[test]
    fn locations_remain_aligned_across_devices_and_sibling_paths() {
        let target = r#"<DAI name="enabled" ix="0"/>"#;
        let second = format!(
            r#"<LDevice inst="LD1"><LN0 lnClass="LLN0" inst="" lnType="LN"><DOI name="Beh"><DAI name="stVal"><Val>on</Val></DAI><SDI name="cfg"><DAI name="enabled"><Val>true</Val></DAI></SDI><SDI name="cfg">{target}</SDI></DOI></LN0></LDevice>"#
        );
        let input = document(r#"<DOI name="Beh"><SDI name="cfg"><DAI name="enabled"><Val>true</Val></DAI></SDI></DOI>"#)
            .replace("</LDevice>", &format!("</LDevice>{second}"));
        let error = generate(
            input.as_bytes(),
            DocumentKind::Icd,
            policy(),
            RuntimeLimits::default(),
            TypeModelLimits::default(),
            InstanceLimits::default(),
        )
        .unwrap_err();
        assert_eq!(error.span, expected_diagnostic(&input, target, "index"));
        assert!(matches!(error.kind, InstanceErrorKind::InvalidIndex(_)));
    }

    #[test]
    fn rejects_unknown_paths_indices_and_values() {
        for overrides in [
            r#"<DOI name="Missing"/>"#,
            r#"<DOI name="Beh"><DAI name="stVal" ix="0"/></DOI>"#,
            r#"<DOI name="Beh"><DAI name="stVal"><Val>invalid</Val></DAI></DOI>"#,
        ] {
            let input = document(overrides);
            assert!(
                generate(
                    input.as_bytes(),
                    DocumentKind::Icd,
                    policy(),
                    RuntimeLimits::default(),
                    TypeModelLimits::default(),
                    InstanceLimits::default()
                )
                .is_err()
            );
        }
    }
}
