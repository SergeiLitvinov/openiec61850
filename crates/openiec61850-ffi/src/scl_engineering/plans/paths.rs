//! Native explicit source-array dimensions; existing descriptors and factories stay intact.
use super::{
    ARGUMENT, OpenIec61850SclEngineering, OpenIec61850SclMulticastInputs,
    OpenIec61850SclReportInputs, boundary, region, separate, slice, view,
};
use openiec61850_scl::engineering::{InputArrayLocation, InputPathArraySelection};

/// One explicit array choice at a DO/SDO or DA/BDA source path component.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclPathArraySelection {
    /// Original ExtRef row in the engineering graph.
    pub input: usize,
    /// 1=doName component, 2=daName component; other values are invalid.
    pub kind: u32,
    /// Zero-based component within the indicated dotted source path, at most 63.
    pub component: usize,
    /// Explicit zero-based element within its declared array cardinality.
    pub index: u32,
}
/// Copied row order and explicit path-array choices for an immutable input plan.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclEngineeringPathSelection {
    /// Readable 1..4096 distinct original ExtRef row indices.
    pub rows: *const usize,
    /// Number of selected output rows.
    pub row_count: usize,
    /// Readable path choices; NULL only when array_count is zero.
    pub arrays: *const OpenIec61850SclPathArraySelection,
    /// At most 4096*64 choices. Every intermediate array requires one unique choice.
    pub array_count: usize,
}
/// Copied array extraction and indexed-root evidence for one plan row.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclArrayProjection {
    /// Total number of intermediate payload-array steps, in traversal order.
    pub steps: usize,
    /// One when FCDA already indexes an array root with known original cardinality.
    pub has_indexed_count: u8,
    /// Original root cardinality; live report type observation verifies it.
    pub indexed_count: u32,
    /// One when the requested step exists. For zero steps, step=0 returns metadata only.
    pub has_step: u8,
    /// Named components already traversed before extracting this array element.
    pub before_component: usize,
    /// Exact source cardinality for this intermediate array; zero if has_step=0.
    pub count: u32,
    /// Explicit payload index; zero if has_step=0.
    pub index: u32,
}
pub(super) unsafe fn arguments<'a, T>(
    graph: *const OpenIec61850SclEngineering,
    input: OpenIec61850SclEngineeringPathSelection,
    out: *mut *mut T,
) -> Result<
    (
        &'a OpenIec61850SclEngineering,
        Vec<usize>,
        Vec<InputPathArraySelection>,
    ),
    i32,
> {
    if !(1..=4096).contains(&input.row_count) || input.array_count > 4096 * 64 {
        return Err(ARGUMENT);
    }
    let regions = [
        region(graph, 1).ok_or(ARGUMENT)?,
        region(input.rows, input.row_count).ok_or(ARGUMENT)?,
        region(input.arrays, input.array_count).ok_or(ARGUMENT)?,
        region(out, 1).ok_or(ARGUMENT)?,
    ];
    if !separate(&regions) {
        return Err(ARGUMENT);
    }
    let rows = unsafe { slice::from_raw_parts(input.rows, input.row_count) }.to_vec();
    let arrays = if input.array_count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input.arrays, input.array_count) }
    };
    let mut choices = Vec::with_capacity(arrays.len());
    for choice in arrays {
        if choice.component >= 64 {
            return Err(ARGUMENT);
        }
        let location = match choice.kind {
            1 => InputArrayLocation::DataObject(choice.component),
            2 => InputArrayLocation::DataAttribute(choice.component),
            _ => return Err(ARGUMENT),
        };
        choices.push(InputPathArraySelection {
            input: choice.input,
            location,
            index: choice.index,
        });
    }
    Ok((unsafe { view(graph)? }, rows, choices))
}
/// Prepare a report plan with explicit intermediate/terminal source-array choices.
/// Existing report ownership, graph provenance and complete source/type checks apply.
/// No I/O occurs; arrays can be released after return. Output is unchanged on refusal.
/// # Safety
/// Live immutable graph, initialized readable arrays and aligned writable output, all
/// mutually disjoint and retained through return. Do not overwrite a live output handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_report_inputs_create_paths(
    graph: *const OpenIec61850SclEngineering,
    input: OpenIec61850SclEngineeringPathSelection,
    instance: u16,
    out: *mut *mut OpenIec61850SclReportInputs,
) -> i32 {
    boundary(|| {
        let (graph, rows, choices) = unsafe { arguments(graph, input, out)? };
        let plan = OpenIec61850SclReportInputs::from_engineering_paths(
            &graph.document,
            &rows,
            &choices,
            instance,
            Some(graph.origin.clone()),
        )?;
        unsafe {
            out.write(Box::into_raw(Box::new(plan)));
        }
        Ok(())
    })
}
/// Prepare a GOOSE/SV input plan with explicit source-array choices and ConnectedAP endpoint.
/// No port opens. Original graph provenance and normal multicast source checks apply.
/// Output is unchanged on refusal; input arrays are copied before return.
/// # Safety
/// Same immutable graph, readable arrays, disjoint aligned output and lifetime contract
/// as engineering_report_inputs_create_paths. Do not overwrite a live output handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_multicast_inputs_create_paths(
    graph: *const OpenIec61850SclEngineering,
    input: OpenIec61850SclEngineeringPathSelection,
    endpoint: usize,
    out: *mut *mut OpenIec61850SclMulticastInputs,
) -> i32 {
    boundary(|| {
        let (graph, rows, choices) = unsafe { arguments(graph, input, out)? };
        let plan = OpenIec61850SclMulticastInputs::from_engineering_paths(
            &graph.document,
            &rows,
            &choices,
            endpoint,
            Some(graph.origin.clone()),
        )?;
        unsafe {
            out.write(Box::into_raw(Box::new(plan)));
        }
        Ok(())
    })
}
fn metadata_regions<T>(
    plan: *const T,
    out: *mut OpenIec61850SclArrayProjection,
) -> Result<(), i32> {
    if !separate(&[
        region(plan, 1).ok_or(ARGUMENT)?,
        region(out, 1).ok_or(ARGUMENT)?,
    ]) {
        return Err(ARGUMENT);
    }
    Ok(())
}
/// Copy one report row's intermediate array step. If steps=0, step=0 returns metadata
/// only with has_step=0. Other out-of-range rows/steps refuse without changing output.
/// # Safety
/// Live immutable plan and aligned writable output, disjoint and retained through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_inputs_array_projection(
    plan: *const OpenIec61850SclReportInputs,
    row: usize,
    step: usize,
    out: *mut OpenIec61850SclArrayProjection,
) -> i32 {
    boundary(|| {
        metadata_regions(plan, out)?;
        let result = unsafe { &*plan }.array_projection(row, step)?;
        unsafe {
            out.write(result);
        }
        Ok(())
    })
}
/// Copy one GOOSE/SV row's intermediate array step, with the same empty-row and output
/// preservation contract as report_inputs_array_projection. Does not read network data.
/// # Safety
/// Live immutable plan and aligned writable output, disjoint and retained through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_inputs_array_projection(
    plan: *const OpenIec61850SclMulticastInputs,
    row: usize,
    step: usize,
    out: *mut OpenIec61850SclArrayProjection,
) -> i32 {
    boundary(|| {
        metadata_regions(plan, out)?;
        let result = unsafe { &*plan }.array_projection(row, step)?;
        unsafe {
            out.write(result);
        }
        Ok(())
    })
}
