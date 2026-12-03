//! Typed structural failures, assigned at the failing operation rather than inferred from text.
use super::{EngineeringError, InputBinding, SourceSpan, error};

/// Structural reason why an individual ExtRef cannot be bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum InputBindingIssue {
    /// The caller cancelled path resolution.
    Cancelled,
    /// The ExtRef refers to an unavailable graph element.
    InvalidNode,
    /// A bound ExtRef omits a required source attribute.
    MissingAttribute,
    /// No source logical node matches the declared identity.
    MissingSource,
    /// More than one source logical node or template declaration matches.
    AmbiguousSource,
    /// The source access point is absent.
    MissingAccessPoint,
    /// The source access point is not unique within its IED.
    AmbiguousAccessPoint,
    /// The explicitly selected publisher service is unsupported.
    UnsupportedService,
    /// No source control matches the explicit selection.
    MissingControl,
    /// More than one source control matches.
    AmbiguousControl,
    /// A dotted source path has invalid lexical components.
    InvalidPath,
    /// The source path or whole-object traversal exceeds its depth quota.
    PathDepth,
    /// A referenced type declaration is unavailable.
    MissingType,
    /// A DO, SDO, DA or BDA path component is unavailable.
    MissingMember,
    /// Traversal through an array needs an explicit selection profile.
    ArraySelectionRequired,
    /// A path descends through a scalar attribute.
    NonStructuredPath,
    /// A whole-object type traversal contains a cycle.
    RecursiveType,
    /// A requested array index is outside the declared cardinality.
    ArrayIndexOutOfRange,
    /// An array choice requires a configured publisher or an exact member.
    InvalidArraySelection,
    /// The selected control omits its data-set reference.
    MissingDataSetReference,
    /// No data set matches the selected publisher reference.
    MissingDataSet,
    /// More than one data set matches the selected publisher reference.
    AmbiguousDataSet,
    /// No publisher member covers the declared source and selection.
    MissingPublisherMember,
    /// More than one publisher member covers the declared source and selection.
    AmbiguousPublisherMember,
}

/// One failed input with its original row identity and exact ExtRef source span.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InputBindingDiagnostic {
    /// Index in `EngineeringDocument::inputs`.
    pub input: usize,
    /// Exact original ExtRef element, or zero if its graph node is unavailable.
    pub span: SourceSpan,
    /// Machine-readable cause; explanatory text is not a classifier.
    pub issue: InputBindingIssue,
    /// Additional static context for humans.
    pub detail: &'static str,
}
impl InputBindingDiagnostic {
    pub(in crate::engineering) fn into_engineering_error(self) -> EngineeringError {
        error(self.span, "SCL_REFERENCE", self.detail)
    }
}

/// Result for one source row: `Ok(None)` is explicitly unbound, not an error.
pub type InputBindingInspection = Result<Option<InputBinding>, InputBindingDiagnostic>;

pub(super) struct Issue {
    pub kind: InputBindingIssue,
    pub detail: &'static str,
}
pub(super) fn issue(kind: InputBindingIssue, detail: &'static str) -> Issue {
    Issue { kind, detail }
}
