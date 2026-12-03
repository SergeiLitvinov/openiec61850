//! Explicit binding admission over the parsed source; incomplete engineering documents remain editable.
use super::{
    EngineeringDocument, EngineeringError, NodeIdentity, SourceSpan, checkpoint, error,
    type_failure,
};
use crate::type_model::{self, DataObjectMember, TypeModel, TypeModelLimits};
use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec::Vec};

mod diagnostic;
use InputBindingIssue as K;
pub use diagnostic::{InputBindingDiagnostic, InputBindingInspection, InputBindingIssue};
use diagnostic::{Issue, issue};

type SourceNodes<'a> = BTreeMap<(&'a str, &'a str, &'a str), Option<(&'a NodeIdentity, usize)>>;
type SourceControls<'a> = BTreeMap<(&'a str, &'a str, &'a str), Vec<usize>>;

struct InputIndexes<'a> {
    access_points: super::AccessPointIndex,
    sources: SourceNodes<'a>,
}

/// Zero-based dotted-path component declaring an array, independently of any payload column.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum InputArrayLocation {
    /// DO/SDO component in doName; the root DO is component zero.
    DataObject(usize),
    /// DA/BDA component in daName; the root DA is component zero.
    DataAttribute(usize),
}
/// One declared array encountered before the terminal source component.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputArrayDimension {
    /// Source path location, never inferred from payload schema order.
    pub location: InputArrayLocation,
    /// Declared nonzero element count.
    pub count: u32,
}

/// Quotas for explicit external-input binding.
#[derive(Clone, Copy, Debug)]
pub struct InputBindingLimits {
    /// Existing template parse/graph bounds.
    pub types: TypeModelLimits,
    /// Maximum input rows admitted in one batch.
    pub max_inputs: usize,
    /// Maximum total DO/DA path components per row, including SDO descendants
    /// traversed to determine the available FCs of a whole-object reference.
    pub max_path_depth: usize,
    /// Aggregate graph/template work bound. Index and path work are preflighted,
    /// while control comparisons are charged against matching index entries.
    pub max_work_units: usize,
}
impl Default for InputBindingLimits {
    fn default() -> Self {
        Self {
            types: TypeModelLimits::default(),
            max_inputs: 65536,
            max_path_depth: 64,
            max_work_units: 128_000_000,
        }
    }
}
/// A resolved external source, independent of transport subscription or device I/O.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InputBinding {
    /// Index in EngineeringDocument::inputs; output keeps input order.
    pub input: usize,
    /// Unique IED/AP/LD/LN source identity, respecting explicit ldName.
    pub source: NodeIdentity,
    /// Validated dotted DO path.
    pub data_object: String,
    /// Validated dotted DA/BDA path, absent for whole-object input.
    pub data_attribute: Option<String>,
    /// DA's inherited functional constraint; absent for whole-object input.
    pub functional_constraint: Option<String>,
    /// Declared terminal SDO/DA/BDA array cardinality; zero denotes a scalar.
    pub array_count: u32,
    /// Intermediate arrays; available only through explicit path-selection admission.
    pub array_ancestors: Vec<InputArrayDimension>,
    /// Declared terminal DA/BDA basic type; absent for a whole data object.
    pub basic_type: Option<String>,
    /// Declared enum ordinals for a terminal Enum DA/BDA; absent for other types.
    pub enum_values: Option<Vec<i32>>,
    /// Available declared FCs for this source: inherited DA FC or reachable whole-DO FCs.
    /// Structural metadata only; does not establish CDC/edition conformance.
    pub available_functional_constraints: Vec<String>,
    /// Explicit srcCBName's matching control index, absent when not specified.
    pub control: Option<usize>,
}

impl EngineeringDocument {
    fn input_control(
        &self,
        index: usize,
        source: &NodeIdentity,
        service: Option<&str>,
        controls: &SourceControls<'_>,
        cancelled: &mut dyn FnMut() -> bool,
        remaining_work: &mut usize,
    ) -> Result<Result<Option<usize>, Issue>, EngineeringError> {
        use super::ControlBlockKind;
        let node = &self.nodes[index];
        let Some(name) = node.attribute("srcCBName").filter(|name| !name.is_empty()) else {
            return Ok(Ok(None));
        };
        let family = match service {
            Some("GOOSE") => Some(ControlBlockKind::Goose),
            Some("SMV") => Some(ControlBlockKind::SampledValue),
            Some("Report" | "MMS") => Some(ControlBlockKind::Report),
            None => None,
            _ => {
                return Ok(Err(issue(
                    K::UnsupportedService,
                    "unsupported source control service",
                )));
            }
        };
        let qualifiers = [
            (node.attribute("srcPrefix"), "prefix"),
            (node.attribute("srcLNClass"), "lnClass"),
            (node.attribute("srcLNInst"), "inst"),
        ];
        let matches = |control: &super::ControlBlockDefinition| {
            family.is_none_or(|kind| control.kind == kind)
                && node
                    .attribute("srcLDInst")
                    .is_none_or(|ld| control.owner.logical_device == ld)
                && self
                    .nodes
                    .get(control.node)
                    .filter(|node| !node.opaque)
                    .and_then(|node| self.nodes.get(node.parent?))
                    .filter(|owner| !owner.opaque && matches!(owner.name.as_str(), "LN" | "LN0"))
                    .is_some_and(|owner| {
                        qualifiers.iter().all(|(expected, attribute)| {
                            expected.is_none_or(|expected| {
                                let value = owner.attribute(attribute);
                                if *attribute == "lnClass" {
                                    value == Some(expected)
                                } else {
                                    value.unwrap_or("") == expected
                                }
                            })
                        })
                    })
        };
        let mut found = None;
        let candidates = controls
            .get(&(source.ied.as_str(), source.access_point.as_str(), name))
            .map_or(&[][..], Vec::as_slice);
        for &index in candidates {
            let control = &self.controls[index];
            checkpoint(
                self.nodes
                    .get(control.node)
                    .map_or(node.span, |node| node.span),
                cancelled,
            )?;
            *remaining_work = remaining_work.checked_sub(6).ok_or_else(|| {
                error(node.span, "SCL_LIMIT", "external input binding work quota")
            })?;
            if matches(control) && found.replace(index).is_some() {
                return Ok(Err(issue(
                    K::AmbiguousControl,
                    "ambiguous external source control",
                )));
            }
        }
        Ok(found
            .map(Some)
            .ok_or_else(|| issue(K::MissingControl, "missing external source control")))
    }
    /// Atomically resolve external inputs against this document's source/type templates.
    /// Unbound rows without iedName return None. Bound rows require explicit LD/LN/DO.
    /// Access points are never guessed: missing/duplicate sources reject the whole batch.
    /// This is structural binding, not subscription activation or complete edition/CDC acceptance.
    /// # Errors
    /// Quotas, malformed paths, absent/ambiguous source or type/control reference; exact ExtRef span.
    pub fn resolve_input_bindings(
        &self,
        limits: InputBindingLimits,
    ) -> Result<Vec<Option<InputBinding>>, EngineeringError> {
        self.resolve_input_bindings_cancellable(limits, &mut || false)
    }
    /// Resolve the same strict source paths with cooperative cancellation.
    /// Polls type parsing/validation, access-point indexing, every input row and final publication.
    /// Existing work/path/type quotas bound work between cooperative checkpoints.
    /// # Errors
    /// Normal binding failures or SCL_CANCELLED, without returning partial rows.
    pub fn resolve_input_bindings_cancellable(
        &self,
        limits: InputBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<Option<InputBinding>>, EngineeringError> {
        self.inspect_input_bindings_cancellable(limits, cancelled)?
            .into_iter()
            .map(|row| row.map_err(InputBindingDiagnostic::into_engineering_error))
            .collect()
    }
    fn prepare_input_types(
        &self,
        limits: InputBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<TypeModel, EngineeringError> {
        let zero = SourceSpan { start: 0, end: 0 };
        if limits.max_inputs == 0
            || limits.max_path_depth == 0
            || self.inputs.len() > limits.max_inputs
        {
            return Err(error(zero, "SCL_LIMIT", "external input binding quota"));
        }
        let types = type_model::generate_cancellable(
            &self.source,
            self.kind,
            self.policy,
            limits.types,
            cancelled,
        )
        .map_err(|failure| type_failure(&failure))?;
        Ok(types)
    }
    /// Inspect all input rows without allowing one structural failure to hide later rows.
    /// Unbound rows remain `Ok(None)`. Successful rows use the same strict resolver as
    /// `resolve_input_bindings`; inspection never authorizes a runtime subscription.
    /// Type-generation and aggregate resource failures reject the whole inspection;
    /// malformed templates are never replaced with guessed or partial types.
    /// # Errors
    /// Global input/work quotas or strict type generation failed.
    pub fn inspect_input_bindings(
        &self,
        limits: InputBindingLimits,
    ) -> Result<Vec<InputBindingInspection>, EngineeringError> {
        self.inspect_input_bindings_cancellable(limits, &mut || false)
    }
    /// Inspect all rows with cancellation as a global error, not a hidden row diagnostic.
    /// # Errors
    /// Normal global quotas/type failures or SCL_CANCELLED; no partial inspection escapes.
    pub fn inspect_input_bindings_cancellable(
        &self,
        limits: InputBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<InputBindingInspection>, EngineeringError> {
        self.inspect_input_paths_cancellable(limits, false, cancelled)
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Keep quota accounting, cancellation and source inspection in one traversal"
    )]
    pub(super) fn inspect_input_paths_cancellable(
        &self,
        limits: InputBindingLimits,
        arrays: bool,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<InputBindingInspection>, EngineeringError> {
        let zero = SourceSpan { start: 0, end: 0 };
        checkpoint(zero, cancelled)?;
        let types = self.prepare_input_types(limits, cancelled)?;
        let mut bound = 0;
        let mut qualified = 0;
        for input in &self.inputs {
            let node = self.nodes.get(input.node);
            checkpoint(node.map_or(zero, |node| node.span), cancelled)?;
            if input.ied.is_some() {
                bound += 1;
                if node
                    .and_then(|node| node.attribute("srcCBName"))
                    .is_some_and(|name| !name.is_empty())
                {
                    qualified += 1;
                }
            }
        }
        let mut remaining_work = binding_work(self, &types, limits, bound, qualified != 0)
            .and_then(|work| limits.max_work_units.checked_sub(work))
            .ok_or_else(|| error(zero, "SCL_LIMIT", "external input binding work quota"))?;
        let has_sources = bound != 0;
        let access_points = if has_sources {
            self.access_point_index_cancellable(cancelled)?
        } else {
            super::AccessPointIndex::default()
        };
        let mut source_nodes = Vec::new();
        if has_sources {
            for (index, node) in self.nodes.iter().enumerate() {
                checkpoint(node.span, cancelled)?;
                if matches!(node.name.as_str(), "LN" | "LN0")
                    && let Some(owner) = self.owner(index)
                {
                    source_nodes.push((owner, index));
                }
            }
        }
        let mut indexes = InputIndexes {
            access_points,
            sources: BTreeMap::new(),
        };
        for (owner, index) in &source_nodes {
            checkpoint(self.nodes[*index].span, cancelled)?;
            indexes
                .sources
                .entry((
                    owner.ied.as_str(),
                    owner.logical_device.as_str(),
                    owner.logical_node.as_str(),
                ))
                .and_modify(|source| *source = None)
                .or_insert(Some((owner, *index)));
        }
        let mut controls = SourceControls::new();
        if qualified != 0 {
            for (index, control) in self.controls.iter().enumerate() {
                checkpoint(
                    self.nodes.get(control.node).map_or(zero, |node| node.span),
                    cancelled,
                )?;
                controls
                    .entry((
                        control.owner.ied.as_str(),
                        control.owner.access_point.as_str(),
                        control.name.as_str(),
                    ))
                    .or_default()
                    .push(index);
            }
        }
        let rows = self
            .inputs
            .iter()
            .enumerate()
            .map(|(index, input)| {
                checkpoint(
                    self.nodes.get(input.node).map_or(zero, |node| node.span),
                    cancelled,
                )?;
                let row = self.inspect_input_row(
                    &types,
                    (index, input),
                    limits.max_path_depth,
                    arrays,
                    &indexes,
                    cancelled,
                );
                if let Err(problem) = &row
                    && problem.issue == K::Cancelled
                {
                    return Err(error(problem.span, "SCL_CANCELLED", "operation cancelled"));
                }
                let Ok(Some(mut binding)) = row else {
                    return Ok(row);
                };
                match self.input_control(
                    input.node,
                    &binding.source,
                    input.service_type.as_deref(),
                    &controls,
                    cancelled,
                    &mut remaining_work,
                )? {
                    Ok(control) => {
                        binding.control = control;
                        Ok(Ok(Some(binding)))
                    }
                    Err(problem) => Ok(Err(InputBindingDiagnostic {
                        input: index,
                        span: self.nodes[input.node].span,
                        issue: problem.kind,
                        detail: problem.detail,
                    })),
                }
            })
            .collect::<Result<Vec<_>, EngineeringError>>()?;
        checkpoint(zero, cancelled)?;
        Ok(rows)
    }
    fn inspect_input_row(
        &self,
        types: &TypeModel,
        (index, input): (usize, &super::ExternalReference),
        max_path_depth: usize,
        arrays: bool,
        indexes: &InputIndexes<'_>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> InputBindingInspection {
        let zero = SourceSpan { start: 0, end: 0 };

        let node = self.nodes.get(input.node).ok_or(InputBindingDiagnostic {
            input: index,
            span: zero,
            issue: K::InvalidNode,
            detail: "ExtRef node index",
        })?;
        let fail = |problem: Issue| InputBindingDiagnostic {
            input: index,
            span: node.span,
            issue: problem.kind,
            detail: problem.detail,
        };
        if node.opaque
            || node.name != "ExtRef"
            || !node
                .parent
                .and_then(|index| self.nodes.get(index))
                .is_some_and(|parent| !parent.opaque && parent.name == "Inputs")
            || self.input_owner(input.node).as_ref() != Some(&input.owner)
        {
            return Err(fail(issue(
                K::InvalidNode,
                "ExtRef node or owner does not match its declaration",
            )));
        }
        let Some(ied) = input.ied.as_deref() else {
            return Ok(None);
        };
        let ld = input
            .logical_device
            .as_deref()
            .ok_or_else(|| fail(issue(K::MissingAttribute, "bound ExtRef requires ldInst")))?;
        let ln = input
            .logical_node
            .as_deref()
            .ok_or_else(|| fail(issue(K::MissingAttribute, "bound ExtRef requires lnClass")))?;
        let object = input
            .data_object
            .as_deref()
            .ok_or_else(|| fail(issue(K::MissingAttribute, "bound ExtRef requires doName")))?;
        let (source, declaration) = match indexes.sources.get(&(ied, ld, ln)) {
            Some(Some((source, node))) => (*source, &self.nodes[*node]),
            Some(None) => {
                return Err(fail(issue(
                    K::AmbiguousSource,
                    "ambiguous external source LN",
                )));
            }
            None => return Err(fail(issue(K::MissingSource, "missing external source LN"))),
        };
        indexes
            .access_points
            .resolve(&source.ied, &source.access_point)
            .map_err(|failure| {
                fail(match failure {
                    super::AccessPointLookupError::Missing => issue(
                        K::MissingAccessPoint,
                        "missing external source access point",
                    ),
                    super::AccessPointLookupError::Ambiguous => issue(
                        K::AmbiguousAccessPoint,
                        "ambiguous external source access point",
                    ),
                })
            })?;
        let kind = declaration
            .attribute("lnType")
            .ok_or_else(|| fail(issue(K::MissingAttribute, "source LN requires lnType")))?;
        let path = resolve_path(
            types,
            kind,
            object,
            input.data_attribute.as_deref(),
            max_path_depth,
            arrays,
            cancelled,
        )
        .map_err(fail)?;
        Ok(Some(InputBinding {
            input: index,
            source: source.clone(),
            data_object: object.to_owned(),
            data_attribute: input.data_attribute.clone(),
            functional_constraint: path.fc,
            array_count: path.array_count,
            array_ancestors: path.arrays,
            basic_type: path.basic_type,
            enum_values: path.enum_values,
            available_functional_constraints: path.constraints,
            control: None,
        }))
    }
}

fn binding_work(
    document: &EngineeringDocument,
    types: &TypeModel,
    limits: InputBindingLimits,
    bound: usize,
    needs_control_index: bool,
) -> Option<usize> {
    let members = types
        .logical_node_types
        .iter()
        .map(|kind| kind.data_objects.len())
        .chain(
            types
                .data_object_types
                .iter()
                .map(|kind| kind.members.len()),
        )
        .chain(
            types
                .data_attribute_types
                .iter()
                .map(|kind| kind.attributes.len()),
        )
        .chain(types.enum_types.iter().map(|kind| kind.values.len()))
        .try_fold(0usize, usize::checked_add)?;
    let count = members
        .checked_add(types.logical_node_types.len())?
        .checked_add(types.data_object_types.len())?
        .checked_add(types.data_attribute_types.len())?
        .checked_mul(limits.max_path_depth)?;
    let depth = document.owner_depth.min(document.nodes.len()).max(1);
    let row_checks = document
        .inputs
        .len()
        .checked_mul(depth.checked_mul(2)?.checked_add(1)?)?;
    let source_index = if bound == 0 {
        0
    } else {
        // One access-point pass, one source-owner pass and one source-index insertion pass.
        document.nodes.len().checked_mul(depth.checked_add(3)?)?
    };
    let control_checks = if needs_control_index {
        document.controls.len()
    } else {
        0
    };
    row_checks
        .checked_add(source_index)?
        .checked_add(control_checks)?
        .checked_add(count.checked_mul(bound)?)
}

fn components(path: &str, depth: usize) -> Result<Vec<&str>, Issue> {
    let parts: Vec<_> = path.split('.').take(depth.saturating_add(1)).collect();
    if parts.len() > depth {
        return Err(issue(K::PathDepth, "external source path depth"));
    }
    if parts.iter().any(|part| {
        part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }) {
        return Err(issue(K::InvalidPath, "invalid external source path"));
    }
    Ok(parts)
}
struct ResolvedPath {
    fc: Option<String>,
    array_count: u32,
    basic_type: Option<String>,
    enum_values: Option<Vec<i32>>,
    constraints: Vec<String>,
    arrays: Vec<InputArrayDimension>,
}

#[cfg(feature = "nsd")]
pub(crate) fn fcda_matches_type(
    types: &TypeModel,
    node_type: &str,
    member: &super::Fcda,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<bool, crate::namespace::NamespaceError> {
    let path = match resolve_path(
        types,
        node_type,
        &member.data_object,
        member.data_attribute.as_deref(),
        InputBindingLimits::default().max_path_depth,
        true,
        cancelled,
    ) {
        Ok(path) => path,
        Err(error) if error.kind == K::Cancelled => {
            return Err(crate::namespace::NamespaceError::Cancelled);
        }
        Err(_) => return Ok(false),
    };
    Ok(path.constraints.contains(&member.functional_constraint)
        && path.arrays.is_empty()
        && member.index.is_none_or(|index| index < path.array_count))
}

fn check_path(cancelled: &mut dyn FnMut() -> bool) -> Result<(), Issue> {
    crate::namespace::check_cancel(cancelled)
        .map_err(|_| issue(K::Cancelled, "source path resolution cancelled"))
}

fn find_path<T, U>(
    candidates: impl IntoIterator<Item = T>,
    cancelled: &mut dyn FnMut() -> bool,
    mut select: impl FnMut(T) -> Option<U>,
) -> Result<Option<U>, Issue> {
    let mut found = None;
    for candidate in candidates {
        check_path(cancelled)?;
        if let Some(selected) = select(candidate)
            && found.replace(selected).is_some()
        {
            return Err(issue(
                K::AmbiguousSource,
                "multiple declarations match the selected source path",
            ));
        }
    }
    Ok(found)
}

fn member_name(member: &DataObjectMember) -> &str {
    match member {
        DataObjectMember::Attribute(attribute) => &attribute.name,
        DataObjectMember::Structured(object, _) => &object.name,
    }
}

fn resolve_path(
    types: &TypeModel,
    ln: &str,
    object: &str,
    attribute: Option<&str>,
    depth: usize,
    arrays: bool,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ResolvedPath, Issue> {
    check_path(cancelled)?;
    let object = components(object, depth)?;
    let attribute = attribute
        .map(|path| components(path, depth - object.len()))
        .transpose()?
        .unwrap_or_default();
    let ln = find_path(types.logical_node_types.iter(), cancelled, |kind| {
        (kind.id == ln).then_some(kind)
    })?
    .ok_or_else(|| issue(K::MissingType, "missing source LNodeType"))?;
    let mut kind = find_path(ln.data_objects.iter(), cancelled, |member| {
        (member.name == object[0]).then_some(member)
    })?
    .ok_or_else(|| issue(K::MissingMember, "missing source DO"))?
    .type_id
    .as_str();
    let object_depth = object.len();
    let mut object_count = 0;
    let mut dimensions = Vec::new();
    for (position, name) in object[1..].iter().enumerate() {
        check_path(cancelled)?;
        let object = find_path(types.data_object_types.iter(), cancelled, |object| {
            (object.id == kind).then_some(object)
        })?
        .ok_or_else(|| issue(K::MissingType, "missing source DOType"))?;
        let child = find_path(&object.members, cancelled, |m| {
            (member_name(m) == *name).then_some(m)
        })?;
        let Some(DataObjectMember::Structured(child, count)) = child else {
            return Err(issue(K::MissingMember, "missing source SDO"));
        };
        let (next, count) = (child.type_id.as_str(), *count);
        if count > 0 && (position + 2 < object_depth || !attribute.is_empty()) {
            if !arrays {
                return Err(issue(
                    K::ArraySelectionRequired,
                    "array external source path requires explicit selection",
                ));
            }
            dimensions.push(InputArrayDimension {
                location: InputArrayLocation::DataObject(position + 1),
                count,
            });
        }
        kind = next;
        object_count = count;
    }
    let Some(first) = attribute.first() else {
        return Ok(ResolvedPath {
            fc: None,
            array_count: object_count,
            basic_type: None,
            enum_values: None,
            // The selected DOType is already the last explicit object component.
            constraints: object_constraints(types, kind, depth - object_depth + 1, cancelled)?,
            arrays: dimensions,
        });
    };
    resolve_attribute(
        types,
        kind,
        first,
        &attribute[1..],
        arrays,
        dimensions,
        cancelled,
    )
}

fn resolve_attribute(
    types: &TypeModel,
    kind: &str,
    first: &str,
    tail: &[&str],
    arrays: bool,
    mut dimensions: Vec<InputArrayDimension>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ResolvedPath, Issue> {
    check_path(cancelled)?;
    let object = find_path(types.data_object_types.iter(), cancelled, |object| {
        (object.id == kind).then_some(object)
    })?
    .ok_or_else(|| issue(K::MissingType, "missing source DOType"))?;
    let member = find_path(&object.members, cancelled, |m| {
        (member_name(m) == first).then_some(m)
    })?;
    let Some(DataObjectMember::Attribute(first_attribute)) = member else {
        return Err(issue(K::MissingMember, "missing source DA"));
    };
    let mut attribute_type = first_attribute;
    let fc = attribute_type.functional_constraint.clone();
    for (position, name) in tail.iter().enumerate() {
        check_path(cancelled)?;
        if attribute_type.count > 0 {
            if !arrays {
                return Err(issue(
                    K::ArraySelectionRequired,
                    "array external source path requires explicit selection",
                ));
            }
            dimensions.push(InputArrayDimension {
                location: InputArrayLocation::DataAttribute(position),
                count: attribute_type.count,
            });
        }
        if attribute_type.basic_type != "Struct" {
            return Err(issue(K::NonStructuredPath, "nonstructured source DA path"));
        }
        let kind = attribute_type
            .type_id
            .as_ref()
            .ok_or_else(|| issue(K::MissingType, "missing source DAType reference"))?;
        let kind = find_path(types.data_attribute_types.iter(), cancelled, |candidate| {
            (candidate.id == *kind).then_some(candidate)
        })?
        .ok_or_else(|| issue(K::MissingType, "missing source DAType"))?;
        attribute_type = find_path(kind.attributes.iter(), cancelled, |member| {
            (member.name == *name).then_some(member)
        })?
        .ok_or_else(|| issue(K::MissingMember, "missing source BDA"))?;
    }
    let constraints = fc.iter().cloned().collect();
    Ok(ResolvedPath {
        fc,
        array_count: attribute_type.count,
        basic_type: Some(attribute_type.basic_type.clone()),
        enum_values: enum_values(types, attribute_type, cancelled)?,
        constraints,
        arrays: dimensions,
    })
}

fn object_constraints(
    types: &TypeModel,
    root: &str,
    limit: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Vec<String>, Issue> {
    use alloc::collections::{BTreeMap, BTreeSet};
    struct Frame<'a> {
        id: &'a str,
        members: core::slice::Iter<'a, DataObjectMember>,
        height: usize,
        names: BTreeSet<&'a str>,
    }
    let mut index = BTreeMap::new();
    for kind in &types.data_object_types {
        check_path(cancelled)?;
        index
            .entry(kind.id.as_str())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(kind));
    }
    let frame = |id| {
        let kind = index
            .get(id)
            .ok_or_else(|| issue(K::MissingType, "missing source DOType"))?;
        let kind = kind.ok_or_else(|| issue(K::AmbiguousSource, "duplicate source DOType"))?;
        Ok::<_, Issue>(Frame {
            id,
            members: kind.members.iter(),
            height: 1,
            names: BTreeSet::new(),
        })
    };
    let mut active = BTreeSet::new();
    let mut heights: BTreeMap<&str, usize> = BTreeMap::new();
    let mut constraints = BTreeSet::new();
    let mut pending = Vec::new();
    active.insert(root);
    pending.push(frame(root)?);
    while !pending.is_empty() {
        check_path(cancelled)?;
        let depth = pending.len();
        let current = pending.last_mut().expect("nonempty traversal");
        let next = current.members.next();
        if let Some(member) = next
            && !current.names.insert(member_name(member))
        {
            return Err(issue(
                K::AmbiguousSource,
                "duplicate whole-object source member",
            ));
        }
        match next {
            Some(DataObjectMember::Attribute(attribute)) => {
                if let Some(fc) = attribute.functional_constraint.as_deref() {
                    constraints.insert(fc);
                }
            }
            Some(DataObjectMember::Structured(member, _)) => {
                let child = member.type_id.as_str();
                if let Some(height) = heights.get(child).copied() {
                    if height > limit.saturating_sub(depth) {
                        return Err(issue(K::PathDepth, "whole-object source type depth"));
                    }
                    current.height = current.height.max(height + 1);
                    continue;
                }
                if depth >= limit {
                    return Err(issue(K::PathDepth, "whole-object source type depth"));
                }
                if !active.insert(child) {
                    return Err(issue(
                        K::RecursiveType,
                        "recursive whole-object source type",
                    ));
                }
                pending.push(frame(child)?);
            }
            None => {
                let complete = pending.pop().expect("nonempty traversal");
                active.remove(complete.id);
                heights.insert(complete.id, complete.height);
                if let Some(parent) = pending.last_mut() {
                    parent.height = parent.height.max(complete.height + 1);
                }
            }
        }
    }
    Ok(constraints.into_iter().map(str::to_owned).collect())
}

fn enum_values(
    types: &TypeModel,
    attribute: &crate::type_model::DataAttribute,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Option<Vec<i32>>, Issue> {
    if attribute.basic_type != "Enum" {
        return Ok(None);
    }
    let kind = find_path(&types.enum_types, cancelled, |kind| {
        (Some(&kind.id) == attribute.type_id.as_ref()).then_some(kind)
    })?
    .ok_or_else(|| issue(K::MissingType, "missing source EnumType"))?;
    let mut ordinals = Vec::with_capacity(kind.values.len());
    for value in &kind.values {
        check_path(cancelled)?;
        ordinals.push(value.ordinal);
    }
    Ok(Some(ordinals))
}
