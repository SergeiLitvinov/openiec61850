//! Caller-storage AlternateAccess paths and branches, with iterative wire traversal.
use super::{
    ACCESS_ALL_ELEMENTS, ACCESS_COMPONENT, ACCESS_INDEX, ACCESS_INDEX_RANGE, ALTERNATE_ACCESS,
    AlternateAccessStep, LOW_INDEX, NAMED_ALTERNATE_ACCESS, NAMED_COMPONENT, NUMBER_OF_ELEMENTS,
    SELECT_ALTERNATE_ACCESS, SEQUENCE, VariableAccessError, VariableAccessLimits,
    decode_access_step, decode_u32, validate_identifier,
};
#[cfg(feature = "alloc")]
use super::{AlternateAccess, AlternateAccessBranch};
use crate::writer::{Writer, measured};
use core::iter::FusedIterator;
use openiec61850_ber::{Class, SliceEncodeError, Tag, decode_tlv, encoded_tlv_len};
#[derive(Clone, Copy, Debug)]
enum PathSource<'a> {
    Slice(&'a [AlternateAccessStep<'a>]),
    Wire(&'a [u8]),
}
/// A selection path backed by caller steps or completely validated immutable wire.
#[derive(Clone, Copy, Debug)]
pub struct BorrowedAccessPath<'a> {
    source: PathSource<'a>,
    count: usize,
}
impl<'a> BorrowedAccessPath<'a> {
    /// Borrow application steps; encoding checks the nonempty path and its depth.
    pub const fn from_slice(steps: &'a [AlternateAccessStep<'a>]) -> Self {
        Self {
            source: PathSource::Slice(steps),
            count: steps.len(),
        }
    }
    /// Number of selection steps.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether the path is empty (invalid for encoding).
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Iterate copied steps without allocation or recursive traversal.
    pub const fn iter(self) -> BorrowedAccessStepIter<'a> {
        BorrowedAccessStepIter {
            source: self.source,
            remaining: self.count,
        }
    }
}
impl PartialEq for BorrowedAccessPath<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedAccessPath<'_> {}
/// Exact-size, fused path iterator over validated wire or application steps.
#[derive(Clone, Debug)]
pub struct BorrowedAccessStepIter<'a> {
    source: PathSource<'a>,
    remaining: usize,
}
impl<'a> Iterator for BorrowedAccessStepIter<'a> {
    type Item = AlternateAccessStep<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let step = match self.source {
            PathSource::Slice(steps) => {
                let (step, rest) = steps.split_first()?;
                self.source = PathSource::Slice(rest);
                *step
            }
            PathSource::Wire(bytes) => {
                let (step, rest) = path_step(
                    bytes,
                    VariableAccessLimits {
                        max_identifier_length: usize::MAX,
                        ..VariableAccessLimits::default()
                    },
                )
                .ok()?;
                self.source = PathSource::Wire(rest);
                step
            }
        };
        self.remaining -= 1;
        Some(step)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedAccessStepIter<'_> {}
impl FusedIterator for BorrowedAccessStepIter<'_> {}
/// One named or unnamed AlternateAccess branch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedAccessBranch<'a> {
    /// Optional result component name.
    pub component_name: Option<&'a [u8]>,
    /// Nonempty selection path.
    pub path: BorrowedAccessPath<'a>,
}
#[derive(Clone, Copy, Debug)]
enum BranchSource<'a> {
    Slice(&'a [BorrowedAccessBranch<'a>]),
    Wire(&'a [u8]),
    #[cfg(feature = "alloc")]
    Owned(&'a [AlternateAccessBranch<'a>]),
}
/// A completely validated incoming branch list or an application-owned branch slice.
#[derive(Clone, Copy, Debug)]
pub struct BorrowedAccessBranches<'a> {
    source: BranchSource<'a>,
    count: usize,
    limits: VariableAccessLimits,
}
impl<'a> BorrowedAccessBranches<'a> {
    /// Borrow branches; encoding validates names, counts and all paths.
    pub fn from_slice(branches: &'a [BorrowedAccessBranch<'a>]) -> Self {
        Self {
            source: BranchSource::Slice(branches),
            count: branches.len(),
            limits: VariableAccessLimits::default(),
        }
    }
    /// Number of independent branches.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether there are no branches.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Iterate branches borrowing caller storage or the original PDU.
    pub const fn iter(self) -> BorrowedAccessBranchIter<'a> {
        BorrowedAccessBranchIter {
            source: self.source,
            remaining: self.count,
            limits: self.limits,
        }
    }
}
impl PartialEq for BorrowedAccessBranches<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedAccessBranches<'_> {}
/// Exact-size, fused branch iterator. Wire construction is private and fully validated.
#[derive(Clone, Debug)]
pub struct BorrowedAccessBranchIter<'a> {
    source: BranchSource<'a>,
    remaining: usize,
    limits: VariableAccessLimits,
}
impl<'a> Iterator for BorrowedAccessBranchIter<'a> {
    type Item = BorrowedAccessBranch<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let branch = match self.source {
            BranchSource::Slice(branches) => {
                let (branch, rest) = branches.split_first()?;
                self.source = BranchSource::Slice(rest);
                *branch
            }
            BranchSource::Wire(bytes) => {
                let (branch, rest) = decode_branch(bytes, self.limits).ok()?;
                self.source = BranchSource::Wire(rest);
                branch
            }
            #[cfg(feature = "alloc")]
            BranchSource::Owned(branches) => {
                let (branch, rest) = branches.split_first()?;
                self.source = BranchSource::Owned(rest);
                match branch {
                    AlternateAccessBranch::Unnamed(path) => BorrowedAccessBranch {
                        component_name: None,
                        path: BorrowedAccessPath::from_slice(path),
                    },
                    AlternateAccessBranch::Named {
                        component_name,
                        path,
                    } => BorrowedAccessBranch {
                        component_name: Some(component_name),
                        path: BorrowedAccessPath::from_slice(path),
                    },
                }
            }
        };
        self.remaining -= 1;
        Some(branch)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedAccessBranchIter<'_> {}
impl FusedIterator for BorrowedAccessBranchIter<'_> {}
/// Supported AlternateAccess profile without heap storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedAlternateAccess<'a> {
    /// One primitive selection (retains the existing primitive depth-limit behavior).
    Selection(AlternateAccessStep<'a>),
    /// Two or more nested selections.
    Path(BorrowedAccessPath<'a>),
    /// Named or multiple independent branches; a single unnamed branch is a Path/Selection.
    Branches(BorrowedAccessBranches<'a>),
}
fn path_step(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(AlternateAccessStep<'_>, &[u8]), VariableAccessError> {
    let (selection, trailing) = decode_tlv(input)?;
    if !trailing.is_empty() {
        return Err(VariableAccessError::InvalidAlternateAccess);
    }
    if selection.tag != SELECT_ALTERNATE_ACCESS {
        return Ok((
            decode_access_step(selection.tag, selection.value, false, limits)?,
            &[],
        ));
    }
    let (step, rest) = decode_tlv(selection.value)?;
    let step = decode_access_step(step.tag, step.value, true, limits)?;
    let (continuation, trailing) = decode_tlv(rest)?;
    if continuation.tag != SEQUENCE || !trailing.is_empty() {
        return Err(VariableAccessError::InvalidAlternateAccess);
    }
    Ok((step, continuation.value))
}
fn decode_path(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<BorrowedAccessPath<'_>, VariableAccessError> {
    let mut fields = input;
    let mut count = 0;
    loop {
        if count >= limits.max_alternate_access_depth {
            return Err(VariableAccessError::ResourceLimitExceeded {
                resource: "alternate access depth",
                limit: limits.max_alternate_access_depth,
            });
        }
        let (selection, _) = decode_tlv(fields)?;
        let nested = selection.tag == SELECT_ALTERNATE_ACCESS;
        let (_, rest) = path_step(fields, limits)?;
        count += 1;
        if !nested {
            break;
        }
        fields = rest;
    }
    Ok(BorrowedAccessPath {
        source: PathSource::Wire(input),
        count,
    })
}
fn decode_branch(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(BorrowedAccessBranch<'_>, &[u8]), VariableAccessError> {
    let (member, rest) = decode_tlv(input)?;
    let (component_name, path) = if member.tag == NAMED_ALTERNATE_ACCESS {
        let (name, path) = decode_tlv(member.value)?;
        if name.tag != NAMED_COMPONENT || path.is_empty() {
            return Err(VariableAccessError::InvalidAlternateAccess);
        }
        validate_identifier(name.value, limits)?;
        (Some(name.value), decode_path(path, limits)?)
    } else {
        (
            None,
            decode_path(&input[..input.len() - rest.len()], limits)?,
        )
    };
    Ok((
        BorrowedAccessBranch {
            component_name,
            path,
        },
        rest,
    ))
}
pub(super) fn decode_alternate(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<BorrowedAlternateAccess<'_>, VariableAccessError> {
    let (selection, trailing) = decode_tlv(input)?;
    if selection.tag == NAMED_ALTERNATE_ACCESS || !trailing.is_empty() {
        let mut fields = input;
        let mut count = 0;
        while !fields.is_empty() {
            if count >= limits.max_items {
                return Err(VariableAccessError::ResourceLimitExceeded {
                    resource: "alternate access branch count",
                    limit: limits.max_items,
                });
            }
            fields = decode_branch(fields, limits)?.1;
            count += 1;
        }
        return Ok(BorrowedAlternateAccess::Branches(BorrowedAccessBranches {
            source: BranchSource::Wire(input),
            count,
            limits,
        }));
    }
    if selection.tag == SELECT_ALTERNATE_ACCESS {
        return Ok(BorrowedAlternateAccess::Path(decode_path(input, limits)?));
    }
    let step = match selection.tag {
        ACCESS_COMPONENT => {
            validate_identifier(selection.value, limits)?;
            AlternateAccessStep::Component(selection.value)
        }
        ACCESS_INDEX => AlternateAccessStep::Index(decode_u32(selection.value)?),
        ACCESS_INDEX_RANGE => decode_access_step(selection.tag, selection.value, false, limits)?,
        ACCESS_ALL_ELEMENTS if selection.value.is_empty() => AlternateAccessStep::AllElements,
        _ => {
            return Err(VariableAccessError::UnexpectedTag {
                expected: ACCESS_INDEX,
                actual: selection.tag,
            });
        }
    };
    Ok(BorrowedAlternateAccess::Selection(step))
}
fn tlv(tag: Tag, bytes: &[u8], writer: &mut Writer<'_>) -> Result<(), VariableAccessError> {
    writer.header(tag, bytes.len())?;
    writer.raw(bytes)?;
    Ok(())
}
fn step_encode(
    step: AlternateAccessStep<'_>,
    nested: bool,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    let tag = |number, constructed| {
        Tag::new(
            Class::ContextSpecific,
            constructed,
            number - u32::from(nested),
        )
    };
    match step {
        AlternateAccessStep::Component(name) => {
            validate_identifier(name, limits)?;
            tlv(tag(1, false), name, writer)?;
        }
        AlternateAccessStep::Index(index) => writer.integer(tag(2, false), i64::from(index))?,
        AlternateAccessStep::IndexRange {
            low_index,
            number_of_elements,
        } => {
            if number_of_elements == 0 {
                return Err(VariableAccessError::InvalidAlternateAccess);
            }
            let contents = |writer: &mut Writer<'_>| {
                writer.integer(LOW_INDEX, i64::from(low_index))?;
                writer.integer(NUMBER_OF_ELEMENTS, i64::from(number_of_elements))?;
                Ok::<_, VariableAccessError>(())
            };
            writer.tlv_with(tag(3, true), contents)?;
        }
        AlternateAccessStep::AllElements => tlv(tag(4, false), &[], writer)?,
    }
    Ok(())
}
fn add(a: usize, b: usize) -> Result<usize, VariableAccessError> {
    a.checked_add(b)
        .ok_or_else(|| SliceEncodeError::SizeOverflow.into())
}
// Recover contents length from a known canonical TLV total, with bounded work per wrapper.
fn contents_length(tag: Tag, total: usize) -> Result<usize, VariableAccessError> {
    for overhead in 2..=size_of::<usize>() + 2 {
        if let Some(length) = total.checked_sub(overhead)
            && encoded_tlv_len(tag, length)? == total
        {
            return Ok(length);
        }
    }
    Err(SliceEncodeError::SizeOverflow.into())
}
fn path_encode(
    path: BorrowedAccessPath<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    // Iterative length planning: no recursive stack or exponential remeasurement.
    let mut length = 0;
    for index in (0..path.len()).rev() {
        let step = path
            .iter()
            .nth(index)
            .ok_or(VariableAccessError::InvalidAlternateAccess)?;
        let step_len =
            measured(|writer| step_encode(step, index + 1 < path.len(), limits, writer))?;
        length = if index + 1 == path.len() {
            step_len
        } else {
            encoded_tlv_len(
                SELECT_ALTERNATE_ACCESS,
                add(step_len, encoded_tlv_len(SEQUENCE, length)?)?,
            )?
        };
    }
    for (index, step) in path.iter().enumerate() {
        if index + 1 == path.len() {
            step_encode(step, false, limits, writer)?;
        } else {
            let contents = contents_length(SELECT_ALTERNATE_ACCESS, length)?;
            let step_len = measured(|writer| step_encode(step, true, limits, writer))?;
            length = contents_length(SEQUENCE, contents - step_len)?;
            writer.header(SELECT_ALTERNATE_ACCESS, contents)?;
            step_encode(step, true, limits, writer)?;
            writer.header(SEQUENCE, length)?;
        }
    }
    Ok(())
}
fn check_path(
    path: BorrowedAccessPath<'_>,
    minimum: usize,
    limits: VariableAccessLimits,
) -> Result<(), VariableAccessError> {
    if path.len() < minimum || path.len() > limits.max_alternate_access_depth {
        return Err(VariableAccessError::InvalidAlternateAccess);
    }
    Ok(())
}

impl BorrowedAlternateAccess<'_> {
    /// Validate the complete supported selection/paths/branches and encoding quotas
    /// without allocating, producing output or mutating caller storage.
    /// # Errors
    /// Invalid selection names/ranges/paths/branches, quotas or encoded size overflow.
    pub fn validate(self, limits: VariableAccessLimits) -> Result<(), VariableAccessError> {
        measured(|writer| encode_alternate(self, limits, writer)).map(|_| ())
    }
}
impl<'a> BorrowedAlternateAccess<'a> {
    /// Decode one complete AlternateAccess `[5]` TLV, rejecting trailing bytes.
    /// Returned paths and branches borrow validated immutable input; no allocation occurs.
    /// # Errors
    /// Invalid or empty selections, names, ranges, paths, branches or exceeded quotas.
    pub fn decode_field(
        input: &'a [u8],
        limits: VariableAccessLimits,
    ) -> Result<Self, VariableAccessError> {
        let (field, rest) = decode_tlv(input)?;
        if field.tag != ALTERNATE_ACCESS {
            return Err(VariableAccessError::UnexpectedTag {
                expected: ALTERNATE_ACCESS,
                actual: field.tag,
            });
        }
        if !rest.is_empty() {
            return Err(VariableAccessError::InvalidAlternateAccess);
        }
        let access = decode_alternate(field.value, limits)?;
        access.validate(limits)?;
        Ok(access)
    }
    /// Encode a complete AlternateAccess `[5]` TLV atomically in caller storage.
    /// # Errors
    /// Invalid selections/quotas or insufficient output; output is unchanged on refusal.
    pub fn encode_field_into(
        self,
        limits: VariableAccessLimits,
        output: &mut [u8],
    ) -> Result<usize, VariableAccessError> {
        crate::writer::encode_into(output, |writer| encode_alternate(self, limits, writer))
    }
    /// Validate the full selection and measure its complete field without allocation.
    /// # Errors
    /// Invalid selections/quotas or encoded size overflow.
    pub fn encoded_field_size(
        self,
        limits: VariableAccessLimits,
    ) -> Result<usize, VariableAccessError> {
        measured(|writer| encode_alternate(self, limits, writer))
    }
}
#[cfg(feature = "alloc")]
impl<'a> BorrowedAlternateAccess<'a> {
    pub(super) fn from_owned(access: &'a AlternateAccess<'a>) -> Self {
        match access {
            AlternateAccess::Component(name) => {
                Self::Selection(AlternateAccessStep::Component(name))
            }
            AlternateAccess::Index(index) => Self::Selection(AlternateAccessStep::Index(*index)),
            AlternateAccess::IndexRange {
                low_index,
                number_of_elements,
            } => Self::Selection(AlternateAccessStep::IndexRange {
                low_index: *low_index,
                number_of_elements: *number_of_elements,
            }),
            AlternateAccess::AllElements => Self::Selection(AlternateAccessStep::AllElements),
            AlternateAccess::Path(steps) => Self::Path(BorrowedAccessPath::from_slice(steps)),
            AlternateAccess::Branches(branches) => Self::Branches(BorrowedAccessBranches {
                source: BranchSource::Owned(branches),
                count: branches.len(),
                limits: VariableAccessLimits::default(),
            }),
        }
    }
    pub(super) fn to_owned(self) -> AlternateAccess<'a> {
        match self {
            Self::Selection(AlternateAccessStep::Component(name)) => {
                AlternateAccess::Component(name)
            }
            Self::Selection(AlternateAccessStep::Index(index)) => AlternateAccess::Index(index),
            Self::Selection(AlternateAccessStep::IndexRange {
                low_index,
                number_of_elements,
            }) => AlternateAccess::IndexRange {
                low_index,
                number_of_elements,
            },
            Self::Selection(AlternateAccessStep::AllElements) => AlternateAccess::AllElements,
            Self::Path(path) => AlternateAccess::Path(path.iter().collect()),
            Self::Branches(branches) => AlternateAccess::Branches(
                branches
                    .iter()
                    .map(|branch| match branch.component_name {
                        None => AlternateAccessBranch::Unnamed(branch.path.iter().collect()),
                        Some(component_name) => AlternateAccessBranch::Named {
                            component_name,
                            path: branch.path.iter().collect(),
                        },
                    })
                    .collect(),
            ),
        }
    }
}
pub(super) fn encode_alternate(
    access: BorrowedAlternateAccess<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    let contents = |writer: &mut Writer<'_>| {
        match access {
            BorrowedAlternateAccess::Selection(step) => step_encode(step, false, limits, writer)?,
            BorrowedAlternateAccess::Path(path) => {
                check_path(path, 2, limits)?;
                path_encode(path, limits, writer)?;
            }
            BorrowedAlternateAccess::Branches(branches) => {
                if branches.is_empty()
                    || branches.len() > limits.max_items
                    || (branches.len() == 1
                        && branches
                            .iter()
                            .next()
                            .is_some_and(|branch| branch.component_name.is_none()))
                {
                    return Err(VariableAccessError::InvalidAlternateAccess);
                }
                for branch in branches.iter() {
                    if let Some(name) = branch.component_name {
                        validate_identifier(name, limits)?;
                        check_path(branch.path, 1, limits)?;
                        let fields = |writer: &mut Writer<'_>| {
                            tlv(NAMED_COMPONENT, name, writer)?;
                            path_encode(branch.path, limits, writer)
                        };
                        writer.tlv_with(NAMED_ALTERNATE_ACCESS, fields)?;
                    } else {
                        check_path(branch.path, 1, limits)?;
                        path_encode(branch.path, limits, writer)?;
                    }
                }
            }
        }
        Ok::<_, VariableAccessError>(())
    };
    writer.tlv_with(ALTERNATE_ACCESS, contents)
}
