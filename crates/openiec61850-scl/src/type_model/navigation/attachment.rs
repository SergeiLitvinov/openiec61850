//! Shared attachment preserves omitted declaration identities and proven independent paths.
use super::{
    super::{TypeModelError, TypeModelErrorKind},
    DeclarationRowMut,
};
use crate::SourceSpan;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
/// One existing diagnostic mapped to a normalized row when exact original evidence exists.
#[derive(Clone, Copy, Debug)]
pub struct AttachedDiagnostic {
    /// Position in the original diagnostic slice, preserving original order/details.
    pub diagnostic: usize,
    /// Exact normalized row, None when an omitted declaration has no retained typed row.
    pub row: Option<usize>,
}
/// Global construction refusal, never a positive partial declaration result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachmentFailure {
    /// Cooperative cancellation requested by the original caller.
    Cancelled,
    /// Deterministic attachment work exhausted.
    Limit,
    /// Source and normalized-row counts do not correspond.
    Sources,
}
fn visit(work: &mut usize, cancelled: &mut dyn FnMut() -> bool) -> Result<(), AttachmentFailure> {
    if cancelled() {
        return Err(AttachmentFailure::Cancelled);
    }
    *work = work.checked_sub(1).ok_or(AttachmentFailure::Limit)?;
    Ok(())
}
/// Attach existing parser diagnostics/source evidence, without validating XML a second time.
/// Duplicates include omitted declarations. Incomplete templates cannot prove whole-object scope;
/// independent valid member paths remain inspectable. Caller staging must be discarded on failure.
/// The classifier preserves an adapter's existing diagnostic codes; source/details remain original.
/// # Errors
/// Cancellation, work exhaustion or inconsistent source/row counts, with no complete result.
#[allow(
    clippy::too_many_arguments,
    reason = "shared construction adapters retain original rows, evidence and cancellation domain"
)]
pub fn attach<R: DeclarationRowMut>(
    rows: &mut [R],
    diagnostics: &[TypeModelError],
    sources: &[SourceSpan],
    incomplete: &[SourceSpan],
    maximum_work: usize,
    cancelled: &mut dyn FnMut() -> bool,
    classify: impl Fn(&TypeModelError) -> u32,
) -> Result<Vec<AttachedDiagnostic>, AttachmentFailure> {
    if sources.len() != rows.len() {
        return Err(AttachmentFailure::Sources);
    }
    if rows.len() > maximum_work {
        return Err(AttachmentFailure::Limit);
    }
    let mut work = maximum_work;
    let mut duplicates = BTreeSet::new();
    for error in diagnostics {
        visit(&mut work, cancelled)?;
        if let TypeModelErrorKind::DuplicateIdentifier(kind, id) = &error.kind {
            let kind = match *kind {
                "LNodeType" => 1,
                "DOType" => 2,
                "DAType" => 3,
                "EnumType" => 4,
                _ => continue,
            };
            duplicates.insert((kind, id.as_str()));
        }
    }
    let mut partial = BTreeSet::new();
    for span in incomplete {
        visit(&mut work, cancelled)?;
        partial.insert((span.start, span.end));
    }
    let mut index = BTreeMap::new();
    for (i, source) in sources.iter().enumerate() {
        visit(&mut work, cancelled)?;
        index.insert((source.start, source.end), i);
        rows[i].set_incomplete(partial.contains(&(source.start, source.end)));
        if duplicates.contains(&(rows[i].path_node().kind, rows[i].field(0))) {
            rows[i].set_issue(202);
        }
    }
    for i in 0..rows.len() {
        visit(&mut work, cancelled)?;
        if rows
            .get(rows[i].path_node().reference)
            .is_some_and(|row| matches!(row.path_node().kind, 1..=4) && row.issue() == 202)
        {
            rows[i].set_reference(usize::MAX);
            rows[i].set_issue(202);
        }
    }
    let mut result = Vec::new();
    for (diagnostic, error) in diagnostics.iter().enumerate() {
        visit(&mut work, cancelled)?;
        let code = classify(error);
        let row = index.get(&(error.span.start, error.span.end)).copied();
        if let Some(i) = row {
            if rows[i].issue() != 202 {
                rows[i].set_issue(code);
            }
            if rows[i].path_node().kind == 10 {
                let parent = rows[i].path_node().parent;
                rows.get_mut(parent)
                    .ok_or(AttachmentFailure::Sources)?
                    .set_issue(code);
            }
        }
        result.push(AttachedDiagnostic { diagnostic, row });
    }
    Ok(result)
}
/// Stable local declaration issue mapping. Whole-document diagnostics remain source evidence;
/// this helper supplies only the declaration-path classifier and grants no source authority.
pub fn issue_code(error: &TypeModelError) -> u32 {
    match error.kind {
        TypeModelErrorKind::InvalidAttribute(_) => 200,
        TypeModelErrorKind::InvalidPlacement(_) => 201,
        TypeModelErrorKind::DuplicateIdentifier(..) => 202,
        TypeModelErrorKind::InvalidBasicType(_) => 203,
        TypeModelErrorKind::InvalidFunctionalConstraint(_) => 204,
        TypeModelErrorKind::InvalidReference { .. } => 205,
        TypeModelErrorKind::InvalidTypeReference { .. } => 206,
        TypeModelErrorKind::InvalidEnumValue => 207,
        TypeModelErrorKind::InvalidInitialValue { .. } => 208,
        TypeModelErrorKind::LegacyTypeRequiresProfile(_) => 210,
        TypeModelErrorKind::UnsupportedInitialValue(_) => 211,
        TypeModelErrorKind::UnverifiedInspectionNamespace => 212,
        _ => 209,
    }
}
