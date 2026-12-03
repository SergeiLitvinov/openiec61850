//! Explicit array dimensions in source paths; no subscription or missing index is inferred.
use super::{
    BindingFailure, EngineeringDocument, EngineeringError, Fcda, InputBinding,
    InputBindingDiagnostic, K, PublisherBinding, PublisherBindingInspection,
    PublisherBindingLimits, PublisherInput, SourceSpan, checkpoint, error, inspect_binding,
};
use crate::engineering::{InputArrayDimension, InputArrayLocation as Location};
use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec::Vec};

/// One explicitly selected array dimension of an ExtRef's declared dotted source path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputPathArraySelection {
    /// Original ExtRef row, independent of publisher column order.
    pub input: usize,
    /// DO/SDO or DA/BDA component declaring this array.
    pub location: Location,
    /// Zero-based element within the declared cardinality.
    pub index: u32,
}
/// An intermediate payload array to extract before a named projection component.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublisherArrayProjection {
    /// Number of named projection components already traversed; zero is the column root.
    pub before_component: usize,
    /// Exact declared source cardinality, checked against the observed MMS schema.
    pub count: u32,
    /// Explicit zero-based payload element.
    pub index: u32,
}
type Choices = BTreeMap<(usize, Location), u32>;

impl EngineeringDocument {
    /// Resolve explicit indices at every intermediate source array and optional terminal array.
    /// Whole-FC/structured publisher parents are projected in path order. An indexed FCDA
    /// selects only its own root, so the payload never applies that root index twice.
    /// Every intermediate array requires one choice; scalar/foreign/duplicate choices fail.
    /// All results are structural metadata, without I/O or normative edition/CDC claims.
    /// # Errors
    /// Source/member ambiguity, missing indices, cardinality/path mismatches or bounded quotas.
    pub fn resolve_publisher_bindings_paths(
        &self,
        limits: PublisherBindingLimits,
        selections: &[InputPathArraySelection],
    ) -> Result<Vec<PublisherInput>, EngineeringError> {
        self.resolve_publisher_bindings_paths_cancellable(limits, selections, &mut || false)
    }
    /// Resolve all explicit source dimensions with the same operation cancellation callback.
    /// # Errors
    /// Normal structural/dimension/member quotas or SCL_CANCELLED; no partial output.
    pub fn resolve_publisher_bindings_paths_cancellable(
        &self,
        limits: PublisherBindingLimits,
        selections: &[InputPathArraySelection],
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<PublisherInput>, EngineeringError> {
        self.inspect_publisher_bindings_paths_cancellable(limits, selections, cancelled)?
            .into_iter()
            .map(|row| row.map_err(InputBindingDiagnostic::into_engineering_error))
            .collect()
    }
    /// Inspect each row under explicit path-array admission without activating subscriptions.
    /// # Errors
    /// Global source/work/selection quotas, invalid rows or duplicate dimension choices.
    pub fn inspect_publisher_bindings_paths(
        &self,
        limits: PublisherBindingLimits,
        selections: &[InputPathArraySelection],
    ) -> Result<Vec<PublisherBindingInspection>, EngineeringError> {
        self.inspect_publisher_bindings_paths_cancellable(limits, selections, &mut || false)
    }
    /// Inspect explicit path-array rows with global cancellation and unchanged row diagnostics.
    /// # Errors
    /// Normal global quota/type/choice failures or SCL_CANCELLED.
    pub fn inspect_publisher_bindings_paths_cancellable(
        &self,
        limits: PublisherBindingLimits,
        selections: &[InputPathArraySelection],
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<PublisherBindingInspection>, EngineeringError> {
        let zero = SourceSpan { start: 0, end: 0 };
        checkpoint(zero, cancelled)?;
        let maximum = self.inputs.len().checked_mul(limits.inputs.max_path_depth);
        if maximum.is_none_or(|maximum| selections.len() > maximum) {
            return Err(error(
                zero,
                "SCL_LIMIT",
                "external path array selection quota",
            ));
        }
        let mut choices = Choices::new();
        for selection in selections {
            checkpoint(
                self.inputs
                    .get(selection.input)
                    .and_then(|input| self.nodes.get(input.node))
                    .map_or(zero, |node| node.span),
                cancelled,
            )?;
            if selection.input >= self.inputs.len()
                || choices
                    .insert((selection.input, selection.location), selection.index)
                    .is_some()
            {
                return Err(error(
                    zero,
                    "SCL_REFERENCE",
                    "duplicate or out-of-range path array choice",
                ));
            }
        }
        self.check_publisher_work(
            limits.max_member_checks,
            limits.inputs.max_path_depth,
            "external publisher path work quota",
            cancelled,
        )?;
        let rows = self
            .inspect_input_paths_cancellable(limits.inputs, true, cancelled)?
            .into_iter()
            .enumerate()
            .map(|(row, input)| {
                checkpoint(
                    self.nodes
                        .get(self.inputs[row].node)
                        .map_or(zero, |node| node.span),
                    cancelled,
                )?;
                inspect_binding((|| {
                    let Some(input) = input? else {
                        if choices
                            .range(
                                (row, Location::DataObject(0))
                                    ..=(row, Location::DataAttribute(usize::MAX)),
                            )
                            .next()
                            .is_some()
                        {
                            return Err(self
                                .path_failure(
                                    row,
                                    K::InvalidArraySelection,
                                    "array choice on unbound input",
                                )
                                .into());
                        }
                        return Ok(PublisherInput::Unbound);
                    };
                    self.bind_publisher_path(input, &choices, cancelled)
                })())
            })
            .collect::<Result<Vec<_>, EngineeringError>>()?;
        checkpoint(zero, cancelled)?;
        Ok(rows)
    }
    fn path_failure(&self, row: usize, issue: K, detail: &'static str) -> InputBindingDiagnostic {
        InputBindingDiagnostic {
            input: row,
            span: self.nodes[self.inputs[row].node].span,
            issue,
            detail,
        }
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Keep path matching and its ordered diagnostics together"
    )]
    fn bind_publisher_path(
        &self,
        input: InputBinding,
        choices: &Choices,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<PublisherInput, BindingFailure> {
        let row = input.input;
        let fail = |kind, text| self.path_failure(row, kind, text);
        let terminal = terminal_location(&input);
        let count_at = |location| {
            if location == terminal {
                input.array_count
            } else {
                input
                    .array_ancestors
                    .iter()
                    .find(|d| d.location == location)
                    .map_or(0, |d| d.count)
            }
        };
        for ((_, location), index) in choices
            .range((row, Location::DataObject(0))..=(row, Location::DataAttribute(usize::MAX)))
        {
            let count = count_at(*location);
            if count == 0 {
                return Err(fail(
                    K::InvalidArraySelection,
                    "array choice on scalar or absent path component",
                )
                .into());
            }
            if *index >= count {
                return Err(fail(
                    K::ArrayIndexOutOfRange,
                    "path array choice exceeds declared count",
                )
                .into());
            }
        }
        if input
            .array_ancestors
            .iter()
            .any(|d| !choices.contains_key(&(row, d.location)))
        {
            return Err(fail(
                K::ArraySelectionRequired,
                "intermediate source array needs an explicit index",
            )
            .into());
        }
        let terminal_index = choices.get(&(row, terminal)).copied();
        if input.control.is_none() {
            if terminal_index.is_some() || !input.array_ancestors.is_empty() {
                return Err(fail(
                    K::InvalidArraySelection,
                    "path array choices require an explicit publisher",
                )
                .into());
            }
            return Ok(PublisherInput::SourceOnly(input));
        }
        let (data_set, set) = self.publisher_set(&input, cancelled)?;
        let source: Vec<_> = input
            .data_object
            .split('.')
            .enumerate()
            .map(|(index, name)| (Location::DataObject(index), name))
            .chain(input.data_attribute.iter().flat_map(|name| {
                name.split('.')
                    .enumerate()
                    .map(|(index, name)| (Location::DataAttribute(index), name))
            }))
            .collect();
        let mut matched = None;
        for (member, fcda) in set.members.iter().enumerate() {
            checkpoint(fcda.span, cancelled)?;
            if let Some(path) = candidate(&input, &source, terminal, fcda, choices)
                && matched.replace((member, fcda, path)).is_some()
            {
                return Err(fail(
                    K::AmbiguousPublisherMember,
                    "ambiguous external publisher path",
                )
                .into());
            }
        }
        let (member, fcda, path) = matched.ok_or_else(|| {
            fail(
                K::MissingPublisherMember,
                "no publisher member covers the explicit array path",
            )
        })?;
        Ok(PublisherInput::Publisher(PublisherBinding {
            data_set,
            member,
            functional_constraint: fcda.functional_constraint.clone(),
            projection: path.names,
            projection_arrays: path.arrays,
            array_index: terminal_index,
            payload_array_index: if path.root == terminal && fcda.index.is_some() {
                None
            } else {
                terminal_index
            },
            indexed_array_count: path.indexed_count,
            input,
        }))
    }
    pub(super) fn publisher_set(
        &self,
        input: &InputBinding,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(usize, &super::super::DataSetDefinition), BindingFailure> {
        let fail = |kind, text| self.path_failure(input.input, kind, text);
        let control = &self.controls[input.control.expect("validated explicit publisher")];
        let name = control
            .data_set
            .as_ref()
            .ok_or_else(|| fail(K::MissingDataSetReference, "publisher has no data set"))?;
        let mut found = None;
        for (index, set) in self.data_sets.iter().enumerate() {
            checkpoint(set.span, cancelled)?;
            if set.owner == control.owner
                && set.name == *name
                && found.replace((index, set)).is_some()
            {
                return Err(fail(K::AmbiguousDataSet, "ambiguous publisher data set").into());
            }
        }
        found.ok_or_else(|| fail(K::MissingDataSet, "missing publisher data set").into())
    }
}

fn terminal_location(input: &InputBinding) -> Location {
    input.data_attribute.as_ref().map_or_else(
        || Location::DataObject(input.data_object.split('.').count() - 1),
        |name| Location::DataAttribute(name.split('.').count() - 1),
    )
}
struct Candidate {
    root: Location,
    names: Vec<String>,
    arrays: Vec<PublisherArrayProjection>,
    indexed_count: Option<u32>,
}
fn candidate(
    input: &InputBinding,
    source: &[(Location, &str)],
    terminal: Location,
    member: &Fcda,
    choices: &Choices,
) -> Option<Candidate> {
    if member.logical_device != input.source.logical_device
        || member.logical_node != input.source.logical_node
        || !input
            .available_functional_constraints
            .contains(&member.functional_constraint)
        || input
            .functional_constraint
            .as_ref()
            .is_some_and(|fc| *fc != member.functional_constraint)
    {
        return None;
    }
    let mut length = 0;
    for component in member.data_object.split('.') {
        if *source.get(length)? != (Location::DataObject(length), component) {
            return None;
        }
        length += 1;
    }
    // The pinned MHAI publisher puts the array SDO in daName and repeats
    // its element index in parentheses and ix. Both must identify one dimension.
    let indexed = member.indexed_attribute_path().ok()?;
    let (attribute, suffix) = match indexed {
        Some((root, suffix)) => (Some(root), suffix),
        None if member.data_attribute.is_some() && member.data_object != input.data_object => {
            return None;
        }
        None => (member.data_attribute.as_deref(), None),
    };
    for name in attribute.into_iter().flat_map(|s| s.split('.')) {
        if source.get(length)?.1 != name {
            return None;
        }
        length += 1;
    }
    let indexed_position = length.checked_sub(1)?;
    for name in suffix.into_iter().flat_map(|s| s.split('.')) {
        if source.get(length)?.1 != name {
            return None;
        }
        length += 1;
    }
    let base = length - 1;
    let root = source[indexed_position].0;
    let object_depth =
        source.partition_point(|(location, _)| matches!(location, Location::DataObject(_)));
    let mut arrays = Vec::new();
    let mut indexed_count = None;
    let dimensions =
        input
            .array_ancestors
            .iter()
            .copied()
            .chain((input.array_count > 0).then_some(InputArrayDimension {
                location: terminal,
                count: input.array_count,
            }));
    for dimension in dimensions {
        let position = match dimension.location {
            Location::DataObject(component) => component,
            Location::DataAttribute(component) => object_depth.checked_add(component)?,
        };
        if source.get(position)?.0 != dimension.location {
            return None;
        }
        let chosen = choices.get(&(input.input, dimension.location)).copied();
        if position == indexed_position
            && let Some(index) = member.index
        {
            if chosen != Some(index) {
                return None;
            }
            indexed_count = Some(dimension.count);
        } else if position < base {
            return None; // FCDA cannot hide a second array ancestor.
        } else if dimension.location != terminal {
            arrays.push(PublisherArrayProjection {
                before_component: position - base,
                count: dimension.count,
                index: chosen?,
            });
        }
    }
    if member.index.is_some() && indexed_count.is_none() {
        return None;
    }
    Some(Candidate {
        root,
        names: source[base + 1..]
            .iter()
            .map(|(_, name)| (*name).to_owned())
            .collect(),
        arrays,
        indexed_count,
    })
}
