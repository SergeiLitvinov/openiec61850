//! Explicit publisher membership; no subscription or unspecified array element is inferred.
use super::{
    EngineeringDocument, EngineeringError, Fcda, InputBinding, InputBindingDiagnostic,
    InputBindingIssue as K, InputBindingLimits, SourceSpan, checkpoint, error,
};
use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec::Vec};
mod paths;
pub use paths::{InputPathArraySelection, PublisherArrayProjection};

enum BindingFailure {
    Diagnostic(InputBindingDiagnostic),
    Operation(EngineeringError),
}
impl From<InputBindingDiagnostic> for BindingFailure {
    fn from(value: InputBindingDiagnostic) -> Self {
        Self::Diagnostic(value)
    }
}
impl From<EngineeringError> for BindingFailure {
    fn from(value: EngineeringError) -> Self {
        Self::Operation(value)
    }
}

fn inspect_binding(
    result: Result<PublisherInput, BindingFailure>,
) -> Result<PublisherBindingInspection, EngineeringError> {
    match result {
        Ok(binding) => Ok(Ok(binding)),
        Err(BindingFailure::Diagnostic(error)) => Ok(Err(error)),
        Err(BindingFailure::Operation(error)) => Err(error),
    }
}

/// Explicit zero-based terminal array element selected for one ExtRef input row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputArraySelection {
    /// Index in EngineeringDocument::inputs, independent of FCDA column order.
    pub input: usize,
    /// Element in the source's declared terminal array.
    pub index: u32,
}

/// Quotas for source and publisher membership admission.
#[derive(Clone, Copy, Debug)]
pub struct PublisherBindingLimits {
    /// Structural source/template admission limits.
    pub inputs: InputBindingLimits,
    /// Work limit for publisher membership checks. The engineering stage preflights
    /// aggregate comparisons; MMS plan construction separately charges indexed
    /// graph traversal, source insertion and ordered FCDA lookup.
    pub max_member_checks: usize,
}
impl Default for PublisherBindingLimits {
    fn default() -> Self {
        Self {
            inputs: InputBindingLimits::default(),
            max_member_checks: 16_000_000,
        }
    }
}
/// An exact member of the explicitly selected publisher's data set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublisherBinding {
    /// Resolved data source and explicit publisher control identity.
    pub input: InputBinding,
    /// Index in EngineeringDocument::data_sets; retain the same graph while using it.
    pub data_set: usize,
    /// Ordered FCDA column index within that data set.
    pub member: usize,
    /// FC explicitly declared by the selected publisher member.
    pub functional_constraint: String,
    /// Named components within a whole-FC object or structured DA member; empty means exact member.
    pub projection: Vec<String>,
    /// Explicit requested source element; use payload_array_index for payload extraction.
    pub array_index: Option<u32>,
    /// Element to extract after component projection when the member publishes the whole array.
    /// None when no element was requested or FCDA already selected it; never double-index.
    pub payload_array_index: Option<u32>,
    /// Explicit intermediate payload-array steps, interleaved with named projection components.
    /// Empty for legacy terminal-only admission. A selected FCDA root is not indexed twice.
    pub projection_arrays: Vec<PublisherArrayProjection>,
    /// Original root cardinality required when FCDA already indexes its published value.
    pub indexed_array_count: Option<u32>,
}
/// Per-row publisher inspection, including typed source and membership failures.
pub type PublisherBindingInspection = Result<PublisherInput, InputBindingDiagnostic>;

/// Complete row outcome; source-only metadata is distinct from a configured publisher.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublisherInput {
    /// No iedName was configured.
    Unbound,
    /// Source is valid but no explicit srcCBName was provided.
    SourceOnly(InputBinding),
    /// Source is contained in the explicitly selected publisher's declared data set.
    Publisher(PublisherBinding),
}

impl EngineeringDocument {
    /// Atomically resolve source paths and membership of explicitly selected publishers.
    /// Exact DA, parent structured DA and whole-FC DO members are admitted. Missing/duplicate
    /// matches and indexed FCDA members reject; this profile never guesses an array element.
    /// No transport/subscription callbacks or I/O; output retains input order.
    /// # Errors
    /// Source/type/control errors, absent/mismatched publisher set/member, ambiguity or quotas.
    pub fn resolve_publisher_bindings(
        &self,
        limits: PublisherBindingLimits,
    ) -> Result<Vec<PublisherInput>, EngineeringError> {
        self.resolve_publisher_bindings_selected(limits, &[])
    }
    /// Resolve publisher membership with explicit terminal-array choices. Each choice must
    /// uniquely identify a row and fit its declared count. Indexed FCDA is already selected;
    /// whole-array members retain a separate payload extraction step after named components.
    /// Unselected rows retain normal whole-member semantics. Array-ancestor paths stay unsupported.
    /// # Errors
    /// Normal binding errors, duplicate/out-of-range choices, scalar/unbound/source-only selection,
    /// mismatched FCDA index or ambiguity. Output is admitted as one batch; no subscription I/O.
    pub fn resolve_publisher_bindings_selected(
        &self,
        limits: PublisherBindingLimits,
        selections: &[InputArraySelection],
    ) -> Result<Vec<PublisherInput>, EngineeringError> {
        self.resolve_publisher_bindings_selected_cancellable(limits, selections, &mut || false)
    }
    /// Resolve terminal-array publisher bindings with common cooperative cancellation.
    /// # Errors
    /// Normal structural/member/selection quotas or SCL_CANCELLED, with no partial output.
    pub fn resolve_publisher_bindings_selected_cancellable(
        &self,
        limits: PublisherBindingLimits,
        selections: &[InputArraySelection],
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<PublisherInput>, EngineeringError> {
        self.inspect_publisher_bindings_selected_cancellable(limits, selections, cancelled)?
            .into_iter()
            .map(|row| row.map_err(InputBindingDiagnostic::into_engineering_error))
            .collect()
    }
    /// Inspect source and publisher membership for every input without activating services.
    /// One failed row does not hide successful, unbound or source-only rows.
    /// # Errors
    /// Global quotas, invalid/duplicate selection row indices or strict type generation.
    pub fn inspect_publisher_bindings_selected(
        &self,
        limits: PublisherBindingLimits,
        selections: &[InputArraySelection],
    ) -> Result<Vec<PublisherBindingInspection>, EngineeringError> {
        self.inspect_publisher_bindings_selected_cancellable(limits, selections, &mut || false)
    }
    /// Inspect every row with cancellation retained as a global operation refusal.
    /// # Errors
    /// Normal global quota/type/choice failures or SCL_CANCELLED.
    pub fn inspect_publisher_bindings_selected_cancellable(
        &self,
        limits: PublisherBindingLimits,
        selections: &[InputArraySelection],
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<PublisherBindingInspection>, EngineeringError> {
        let zero = SourceSpan { start: 0, end: 0 };
        checkpoint(zero, cancelled)?;
        if selections.len() > self.inputs.len() {
            return Err(error(zero, "SCL_LIMIT", "external array selection count"));
        }
        let mut choices = BTreeMap::new();
        for choice in selections {
            checkpoint(
                self.inputs
                    .get(choice.input)
                    .and_then(|input| self.nodes.get(input.node))
                    .map_or(zero, |node| node.span),
                cancelled,
            )?;
            if choice.input >= self.inputs.len()
                || choices.insert(choice.input, choice.index).is_some()
            {
                return Err(error(
                    zero,
                    "SCL_REFERENCE",
                    "duplicate or out-of-range external array choice",
                ));
            }
        }
        self.check_publisher_work(
            limits.max_member_checks,
            1,
            "external publisher member checks",
            cancelled,
        )?;
        let rows = self
            .inspect_input_bindings_cancellable(limits.inputs, cancelled)?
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
                    let selection = choices.get(&row).copied();
                    let Some(input) = input? else {
                        if selection.is_some() {
                            return Err(InputBindingDiagnostic {
                                input: row,
                                span: self
                                    .nodes
                                    .get(self.inputs[row].node)
                                    .map_or(zero, |node| node.span),
                                issue: K::InvalidArraySelection,
                                detail: "array choice on unbound input",
                            }
                            .into());
                        }
                        return Ok(PublisherInput::Unbound);
                    };
                    self.bind_publisher(input, selection, cancelled)
                })())
            })
            .collect::<Result<Vec<_>, EngineeringError>>()?;
        checkpoint(zero, cancelled)?;
        Ok(rows)
    }
    fn bind_publisher(
        &self,
        input: InputBinding,
        selection: Option<u32>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<PublisherInput, BindingFailure> {
        let span = self.nodes[self.inputs[input.input].node].span;
        let fail = |issue, detail| InputBindingDiagnostic {
            input: input.input,
            span,
            issue,
            detail,
        };
        if selection.is_some_and(|index| index >= input.array_count) {
            return Err(fail(
                K::ArrayIndexOutOfRange,
                "external array choice exceeds declared count",
            )
            .into());
        }
        if input.control.is_none() {
            if selection.is_some() {
                return Err(fail(
                    K::InvalidArraySelection,
                    "array choice requires an explicit publisher",
                )
                .into());
            }
            return Ok(PublisherInput::SourceOnly(input));
        }
        let (data_set, set) = self.publisher_set(&input, cancelled)?;
        let mut matched = None;
        for (index, member) in set.members.iter().enumerate() {
            checkpoint(member.span, cancelled)?;
            if selection.is_some_and(|index| member.index.is_some_and(|member| member != index)) {
                continue;
            }
            if let Some(projection) = projection(&input, member)
                && matched.replace((index, member, projection)).is_some()
            {
                return Err(fail(
                    K::AmbiguousPublisherMember,
                    "ambiguous external publisher member",
                )
                .into());
            }
        }
        let (member, declaration, projection) = matched.ok_or_else(|| {
            fail(
                K::MissingPublisherMember,
                "external source is not in publisher data set",
            )
        })?;
        if declaration.index.is_some() {
            if selection.is_none() {
                return Err(fail(
                    K::ArraySelectionRequired,
                    "indexed external publisher member needs explicit array selection",
                )
                .into());
            }
            if !projection.is_empty() {
                return Err(fail(
                    K::InvalidArraySelection,
                    "array choice requires an exact publisher member",
                )
                .into());
            }
        }
        let indexed_array_count = declaration.index.map(|_| input.array_count);
        Ok(PublisherInput::Publisher(PublisherBinding {
            input,
            data_set,
            member,
            functional_constraint: declaration.functional_constraint.clone(),
            projection,
            array_index: selection,
            payload_array_index: if declaration.index.is_none() {
                selection
            } else {
                None
            },
            projection_arrays: Vec::new(),
            indexed_array_count,
        }))
    }

    fn check_publisher_work(
        &self,
        limit: usize,
        path_factor: usize,
        detail: &'static str,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), EngineeringError> {
        if self.inputs.is_empty() {
            return Ok(());
        }
        let mut remaining = limit / self.inputs.len() / path_factor.max(1);
        for set in &self.data_sets {
            checkpoint(set.span, cancelled)?;
            remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| error(set.span, "SCL_LIMIT", detail))?;
            if let Some(member) = set.members.get(remaining) {
                return Err(error(member.span, "SCL_LIMIT", detail));
            }
            remaining -= set.members.len();
        }
        Ok(())
    }
}

fn projection(input: &InputBinding, member: &Fcda) -> Option<Vec<String>> {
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
    let object_suffix = if input.data_object == member.data_object {
        ""
    } else if member.data_attribute.is_none() {
        input
            .data_object
            .strip_prefix(&member.data_object)?
            .strip_prefix('.')?
    } else {
        return None;
    };
    let attribute_suffix = match (
        input.data_attribute.as_deref(),
        member.data_attribute.as_deref(),
    ) {
        (None, None) => "",
        (Some(attribute), None) => attribute,
        (Some(attribute), Some(parent)) if attribute == parent => "",
        (Some(attribute), Some(parent)) => attribute.strip_prefix(parent)?.strip_prefix('.')?,
        (None, Some(_)) => return None,
    };
    Some(
        [object_suffix, attribute_suffix]
            .into_iter()
            .filter(|suffix| !suffix.is_empty())
            .flat_map(|suffix| suffix.split('.'))
            .map(str::to_owned)
            .collect(),
    )
}
