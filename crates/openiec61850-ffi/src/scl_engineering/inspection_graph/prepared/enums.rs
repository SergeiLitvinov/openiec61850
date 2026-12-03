//! Copy the original ordered EnumVal declarations and decoded labels as one transaction.
use super::{
    ARGUMENT, EngineeringError, OpenIec61850SclEngineeringOperation,
    OpenIec61850SclInspectionGraphInfo, OpenIec61850SclInspectionNodeId,
    OpenIec61850SclInspectionTypes, boundary, id, key, query, region,
};
use crate::OpenIec61850FrameSpan;

/// One choice in source order. The label span addresses the caller's UTF-8 byte buffer.
#[repr(C)]
pub struct OpenIec61850SclEnumChoice {
    /// Original EnumVal in the prepared document.
    pub declaration: OpenIec61850SclInspectionNodeId,
    /// Explicit signed SCL ordinal.
    pub ordinal: i32,
    /// Decoded label, without a terminating NUL.
    pub label: OpenIec61850FrameSpan,
}

/// Copy all choices of one original EnumType, without requiring an assigned instance value.
/// On short capacity only required_rows and required_bytes are written. Invalid or ambiguous
/// catalogs fail as a whole; no IEC-wide enum defaults or ordinal inference are applied.
/// # Safety
/// Live owner/token and aligned disjoint writable outputs outside owned memory.
/// Null row/text buffers are accepted only at zero capacity. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_types_enum_choices(
    owner: *const OpenIec61850SclInspectionTypes,
    enum_type: OpenIec61850SclInspectionNodeId,
    control: OpenIec61850SclEngineeringOperation,
    rows: *mut OpenIec61850SclEnumChoice,
    row_capacity: usize,
    text: *mut u8,
    byte_capacity: usize,
    required_rows: *mut usize,
    required_bytes: *mut usize,
    info: *mut OpenIec61850SclInspectionGraphInfo,
) -> i32 {
    boundary(|| {
        let regions = [
            region(rows, row_capacity).ok_or(ARGUMENT)?,
            region(text, byte_capacity).ok_or(ARGUMENT)?,
            region(required_rows, 1).ok_or(ARGUMENT)?,
            region(required_bytes, 1).ok_or(ARGUMENT)?,
        ];
        unsafe {
            query(owner, control, &regions, info, |owner, work| {
                let node = key(owner, enum_type)?;
                let span = owner.shared.document().node(node)?.opening;
                let choices = owner
                    .shared
                    .view()
                    .enum_choices_with_work(node, work)?
                    .ok_or_else(|| EngineeringError {
                        span,
                        code: "SCL_ENUM",
                        detail: "invalid enum catalog".into(),
                    })?;
                let bytes = choices
                    .iter()
                    .map(|choice| choice.label.len())
                    .sum::<usize>();
                let copy_bytes = choices
                    .len()
                    .saturating_mul(core::mem::size_of::<OpenIec61850SclEnumChoice>())
                    .saturating_add(bytes);
                if copy_bytes > owner.shared.limits().max_query_bytes {
                    return Err(EngineeringError {
                        span,
                        code: "SCL_LIMIT",
                        detail: "enum choice output bytes".into(),
                    });
                }
                work.checkpoint(span, copy_bytes)?;
                required_rows.write(choices.len());
                required_bytes.write(bytes);
                if row_capacity < choices.len() || byte_capacity < bytes {
                    return Err(EngineeringError {
                        span,
                        code: "SCL_SHORT",
                        detail: String::new(),
                    });
                }
                let mut offset = 0;
                for (i, choice) in choices.iter().enumerate() {
                    let length = choice.label.len();
                    rows.add(i).write(OpenIec61850SclEnumChoice {
                        declaration: id(owner, choice.declaration.enum_value.index()),
                        ordinal: choice.declaration.ordinal,
                        label: OpenIec61850FrameSpan { offset, length },
                    });
                    if length != 0 {
                        core::ptr::copy_nonoverlapping(
                            choice.label.as_ptr(),
                            text.add(offset),
                            length,
                        );
                    }
                    offset += length;
                }
                Ok(())
            })
        }
    })
}
