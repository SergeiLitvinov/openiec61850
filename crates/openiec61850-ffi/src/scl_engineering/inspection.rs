//! Copied per-input structural diagnostics; these do not grant runtime admission.
use super::{
    ARGUMENT, MALFORMED, OpenIec61850SclEngineering, SMALL, boundary, region, separate, span, view,
};
use crate::{OpenIec61850FrameSpan, OpenIec61850SclInputSelection};
use openiec61850_scl::engineering::{
    InputArraySelection, InputBindingIssue as K, PublisherBindingLimits, PublisherInput,
};

/// Copied structural inspection of one original ExtRef. Indices belong to the original graph.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850SclInputInspection {
    /// Original semantic input index, independent of original XML node IDs.
    pub input: usize,
    /// Exact original ExtRef element byte range.
    pub source: OpenIec61850FrameSpan,
    /// 0=failed,1=unbound,2=source-only,3=publisher member resolved. No live admission.
    pub state: u32,
    /// 0=none,1=invalid node,2=missing attribute,3=missing source,4=ambiguous source,
    /// 5=missing AP,6=ambiguous AP,7=unsupported service,8=missing control,9=ambiguous control,
    /// 10=invalid path,11=path depth,12=missing type,13=missing source member,
    /// 14=array selection required,15=nonstructured path,16=recursive type,
    /// 17=array index out of range,18=invalid array choice,19=missing data-set reference,
    /// 20=missing data set,21=ambiguous data set,22=missing publisher member,
    /// 23=ambiguous publisher member. Future causes use UINT32_MAX.
    pub issue: u32,
    /// Original control index, or SIZE_MAX if unavailable/not explicitly selected.
    pub control: usize,
    /// Original DataSet index, or SIZE_MAX unless state=3.
    pub data_set: usize,
    /// Ordered FCDA member index in the data set, or SIZE_MAX unless state=3.
    pub member: usize,
}
fn issue_code(issue: K) -> u32 {
    match issue {
        K::InvalidNode => 1,
        K::MissingAttribute => 2,
        K::MissingSource => 3,
        K::AmbiguousSource => 4,
        K::MissingAccessPoint => 5,
        K::AmbiguousAccessPoint => 6,
        K::UnsupportedService => 7,
        K::MissingControl => 8,
        K::AmbiguousControl => 9,
        K::InvalidPath => 10,
        K::PathDepth => 11,
        K::MissingType => 12,
        K::MissingMember => 13,
        K::ArraySelectionRequired => 14,
        K::NonStructuredPath => 15,
        K::RecursiveType => 16,
        K::ArrayIndexOutOfRange => 17,
        K::InvalidArraySelection => 18,
        K::MissingDataSetReference => 19,
        K::MissingDataSet => 20,
        K::AmbiguousDataSet => 21,
        K::MissingPublisherMember => 22,
        K::AmbiguousPublisherMember => 23,
        _ => u32::MAX,
    }
}
/// Inspect all original input rows with shared strict source/publisher resolution and default
/// quotas. Per-row failures are returned as rows with state=0; they do not fail the operation.
/// Global template/quota/choice failures return MALFORMED and preserve all outputs.
/// NULL/zero output is a count query: BUFFER_TOO_SMALL sets only required, without resolution.
/// Success writes exactly required rows and required; excess capacity is untouched.
/// This may allocate and generate types from retained XML. No I/O, cancellation or activation.
/// # Safety
/// Live immutable graph, readable initialized selections (NULL only for zero, at most 4096),
/// aligned writable output/required, all regions mutually disjoint. Do not destroy concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_inspect_inputs(
    graph: *const OpenIec61850SclEngineering,
    selections: *const OpenIec61850SclInputSelection,
    selection_count: usize,
    out: *mut OpenIec61850SclInputInspection,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        if selection_count > 4096 {
            return Err(ARGUMENT);
        }
        let regions = [
            region(graph, 1).ok_or(ARGUMENT)?,
            region(selections, selection_count).ok_or(ARGUMENT)?,
            region(out, capacity).ok_or(ARGUMENT)?,
            region(required, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let graph = unsafe { view(graph)? };
        let count = graph.document.inputs.len();
        if capacity < count {
            unsafe { required.write(count) };
            return Err(SMALL);
        }
        let choices = if selection_count == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(selections, selection_count) }
        };
        let choices: Vec<_> = choices
            .iter()
            .map(|choice| InputArraySelection {
                input: choice.input,
                index: choice.index,
            })
            .collect();
        let rows = graph
            .document
            .inspect_publisher_bindings_selected(PublisherBindingLimits::default(), &choices)
            .map_err(|_| MALFORMED)?;
        let rows: Vec<_> = rows
            .into_iter()
            .enumerate()
            .map(|(input, row)| copied_row(graph, input, row))
            .collect();
        if rows.len() != count {
            return Err(MALFORMED);
        }
        if count != 0 {
            unsafe { std::ptr::copy_nonoverlapping(rows.as_ptr(), out, count) };
        }
        unsafe { required.write(count) };
        Ok(())
    })
}

pub(super) fn copied_row(
    graph: &OpenIec61850SclEngineering,
    input: usize,
    row: openiec61850_scl::engineering::PublisherBindingInspection,
) -> OpenIec61850SclInputInspection {
    let mut result = OpenIec61850SclInputInspection {
        input,
        source: graph
            .document
            .nodes
            .get(graph.document.inputs[input].node)
            .map_or(OpenIec61850FrameSpan::default(), |node| span(node.span)),
        state: 0,
        issue: 0,
        control: usize::MAX,
        data_set: usize::MAX,
        member: usize::MAX,
    };
    match row {
        Err(failure) => {
            result.source = span(failure.span);
            result.issue = issue_code(failure.issue);
        }
        Ok(PublisherInput::Unbound) => result.state = 1,
        Ok(PublisherInput::SourceOnly(source)) => {
            result.state = 2;
            result.control = source.control.unwrap_or(usize::MAX);
        }
        Ok(PublisherInput::Publisher(publisher)) => {
            result.state = 3;
            result.control = publisher.input.control.unwrap_or(usize::MAX);
            result.data_set = publisher.data_set;
            result.member = publisher.member;
        }
    }
    result
}
