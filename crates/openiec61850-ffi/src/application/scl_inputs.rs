//! Owned SCL report plans and original-client activation through shared Rust workflows.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT, OpenIec61850Bytes,
    boundary, bytes, copy_result, handle, output, text,
};
use openiec61850_mms::ied::scl_inputs::{SclReportInputs, SclReportReference};
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, InputArraySelection, PublisherBindingLimits,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
mod lifecycle;
mod value_projection;
pub(super) use lifecycle::PendingSclReport;
pub use lifecycle::*;
pub(super) use value_projection::PendingSclProjection;
pub use value_projection::*;
pub(in crate::application) use value_projection::{encode_rows, sample_mappings};

/// Explicit terminal-array choice. Array-ancestor projections remain unsupported.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInputSelection {
    /// ExtRef row in the parsed engineering document.
    pub input: usize,
    /// Zero-based terminal element index.
    pub index: u32,
}
/// Copied input for one SCL report plan; no transport or subscription is activated.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclReportInput {
    /// Complete XML, at most 4 MiB.
    pub xml: OpenIec61850Bytes,
    /// Explicit extension icd/cid/scd/iid/sed.
    pub kind: OpenIec61850Bytes,
    /// Exact publication selector: 1,20,21,22, matching model_create.
    pub edition: u32,
    /// Ordered ExtRef rows, readable for row_count entries.
    pub rows: *const usize,
    /// 1..4096 unique rows, all from the same explicit report publisher.
    pub row_count: usize,
    /// Optional explicit terminal-array choices, copied before return.
    pub selections: *const OpenIec61850SclInputSelection,
    /// 0..4096 entries; NULL is accepted only for zero entries.
    pub selection_count: usize,
    /// 0 for nonindexed controls; 1..RptEnabled/max for indexed controls, current cap 16.
    pub instance: u16,
}
/// Owned immutable report binding plan. XML/rows/selections are not retained by pointer.
pub struct OpenIec61850SclReportInputs {
    plan: SclReportInputs,
    origin: Option<std::sync::Arc<()>>,
}
impl OpenIec61850SclReportInputs {
    pub(crate) fn from_prepared(plan: SclReportInputs, origin: std::sync::Arc<()>) -> Self {
        Self {
            plan,
            origin: Some(origin),
        }
    }
    pub(crate) fn from_engineering_paths(
        graph: &EngineeringDocument,
        rows: &[usize],
        choices: &[openiec61850_scl::engineering::InputPathArraySelection],
        instance: u16,
        origin: Option<std::sync::Arc<()>>,
    ) -> Result<Self, i32> {
        let plan = SclReportInputs::from_document_paths(
            graph,
            rows,
            choices,
            (instance != 0).then_some(instance),
            PublisherBindingLimits::default(),
        )
        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        Ok(Self { plan, origin })
    }
    pub(crate) fn array_projection(
        &self,
        row: usize,
        step: usize,
    ) -> Result<crate::OpenIec61850SclArrayProjection, i32> {
        describe_array(
            self.plan
                .inputs()
                .get(row)
                .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            step,
        )
    }
    pub(crate) fn from_engineering(
        graph: &EngineeringDocument,
        rows: &[usize],
        choices: &[InputArraySelection],
        instance: u16,
        origin: Option<std::sync::Arc<()>>,
    ) -> Result<Self, i32> {
        let plan = SclReportInputs::from_document(
            graph,
            rows,
            choices,
            (instance != 0).then_some(instance),
            PublisherBindingLimits::default(),
        )
        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        Ok(Self { plan, origin })
    }
    pub(crate) fn matches_engineering(&self, origin: &std::sync::Arc<()>) -> bool {
        self.origin
            .as_ref()
            .is_some_and(|stored| std::sync::Arc::ptr_eq(stored, origin))
    }
}
pub(crate) fn describe_array(
    row: &openiec61850_scl::engineering::PublisherBinding,
    step: usize,
) -> Result<crate::OpenIec61850SclArrayProjection, i32> {
    let selected = row.projection_arrays.get(step);
    if selected.is_none() && !(step == 0 && row.projection_arrays.is_empty()) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(crate::OpenIec61850SclArrayProjection {
        steps: row.projection_arrays.len(),
        has_indexed_count: u8::from(row.indexed_array_count.is_some()),
        indexed_count: row.indexed_array_count.unwrap_or(0),
        has_step: u8::from(selected.is_some()),
        before_component: selected.map_or(0, |a| a.before_component),
        count: selected.map_or(0, |a| a.count),
        index: selected.map_or(0, |a| a.index),
    })
}
/// Plan or selected-row metadata; all fields are copied scalars.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclReportProjection {
    /// 0=URCB,1=BRCB.
    pub buffered: u8,
    /// Expected ConfRev.
    pub configuration_revision: u32,
    /// Full publisher column count.
    pub members: usize,
    /// Number of selected input rows.
    pub inputs: usize,
    /// Original ExtRef row index.
    pub input: usize,
    /// Publisher column index.
    pub member: usize,
    /// Number of named components to extract from this column.
    pub components: usize,
    /// 1 when array_index identifies an explicitly selected source element.
    pub has_array_index: u8,
    /// Explicit source index, zero when absent.
    pub array_index: u32,
    /// 1 when the payload requires indexing after component extraction.
    pub has_payload_index: u8,
    /// Payload element index; absent for already indexed FCDA.
    pub payload_index: u32,
}
pub(super) unsafe fn entries<T: Copy>(pointer: *const T, count: usize) -> Result<Vec<T>, i32> {
    let length = count
        .checked_mul(std::mem::size_of::<T>())
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    if count > 4096
        || !crate::valid_byte_range(pointer.cast(), length)
        || (count != 0 && !pointer.is_aligned())
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(if count == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(pointer, count) }.to_vec()
    })
}
/// Prepare a report plan atomically. No I/O; default structural/resource limits apply.
/// On failure output is untouched. Input spans/arrays are copied before return.
/// # Safety
/// All nonempty spans/arrays readable and initialized; output aligned/writable and disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_inputs_create(
    input: OpenIec61850SclReportInput,
    out: *mut *mut OpenIec61850SclReportInputs,
) -> i32 {
    boundary(|| {
        if out.is_null() || !out.is_aligned() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let xml = unsafe { bytes(input.xml, 4 * 1024 * 1024)? };
        let kind = DocumentKind::from_extension(&unsafe { text(input.kind, 4)? })
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let edition = match input.edition {
            1 => SclEdition::Edition1,
            20 => SclEdition::Edition2_0,
            21 => SclEdition::Edition2_1,
            22 => SclEdition::Edition2_2,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        let rows = unsafe { entries(input.rows, input.row_count)? };
        let choices = unsafe { entries(input.selections, input.selection_count)? }
            .into_iter()
            .map(|choice| InputArraySelection {
                input: choice.input,
                index: choice.index,
            })
            .collect::<Vec<_>>();
        let graph = EngineeringDocument::parse(
            &xml,
            kind,
            CompatibilityPolicy::Exact(edition),
            EngineeringLimits::default(),
        )
        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let plan = OpenIec61850SclReportInputs::from_engineering(
            &graph,
            &rows,
            &choices,
            input.instance,
            None,
        )?;
        unsafe { output(out, plan) }
    })
}
/// Copy scalar metadata for one selected row; index is in requested row order.
/// # Safety
/// Live exclusive plan; initialized writable output disjoint from its allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_inputs_projection(
    plan: *mut OpenIec61850SclReportInputs,
    index: usize,
    out: *mut OpenIec61850SclReportProjection,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || crate::ranges_overlap(
                plan.cast(),
                std::mem::size_of::<OpenIec61850SclReportInputs>(),
                out.cast(),
                std::mem::size_of::<OpenIec61850SclReportProjection>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let plan = &unsafe { handle(plan)? }.plan;
        let input = plan
            .inputs()
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let result = OpenIec61850SclReportProjection {
            buffered: u8::from(matches!(plan.reference(), SclReportReference::Buffered(_))),
            configuration_revision: plan.configuration_revision(),
            members: plan.members(),
            inputs: plan.inputs().len(),
            input: input.input.input,
            member: input.member,
            components: input.projection.len(),
            has_array_index: u8::from(input.array_index.is_some()),
            array_index: input.array_index.unwrap_or(0),
            has_payload_index: u8::from(input.payload_array_index.is_some()),
            payload_index: input.payload_array_index.unwrap_or(0),
        };
        unsafe {
            out.write(result);
        }
        Ok(())
    })
}
/// Copy text: field=0 exact DataSet,1 selected FC,2 named projection component.
/// index selects an input row for fields 1/2; component selects a path element for field 2.
/// Size probing preserves the plan and writes required length on BUFFER_TOO_SMALL.
/// # Safety
/// Live exclusive plan; writable output/required extents mutually disjoint from plan.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_inputs_text(
    plan: *mut OpenIec61850SclReportInputs,
    field: u32,
    index: usize,
    component: usize,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let value = &unsafe { handle(plan)? }.plan;
        let text = match field {
            0 => value.data_set(),
            1 => {
                &value
                    .inputs()
                    .get(index)
                    .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?
                    .functional_constraint
            }
            2 => value
                .inputs()
                .get(index)
                .and_then(|row| row.projection.get(component))
                .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        unsafe { copy_result(plan, text.as_bytes(), buffer, capacity, required) }
    })
}
/// Destroy a plan. Existing admitted operations retain their own copy; NULL is harmless.
/// # Safety
/// NULL or live exclusively owned plan, destroyed exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_inputs_destroy(
    plan: *mut OpenIec61850SclReportInputs,
) {
    if !plan.is_null() && plan.is_aligned() {
        unsafe {
            drop(Box::from_raw(plan));
        }
    }
}
