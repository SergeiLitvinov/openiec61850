//! Scalar interpretation of original prepared declarations. No live model or unit inference.
use super::instances::{argument, copy_choices, optional_id, selection};
use super::{
    ARGUMENT, EngineeringError, OpenIec61850SclEngineeringOperation,
    OpenIec61850SclInspectionGraphInfo, OpenIec61850SclInspectionNodeId,
    OpenIec61850SclInspectionTypes, OpenIec61850SclInstanceQuery, SourceSpan, boundary, id, key,
    query, region,
};
use crate::OpenIec61850Bytes;
use openiec61850_scl::engineering::inspection::{
    InstanceArraySelection, InstanceEnumRefusal as E, InstanceNumericRefusal as R,
    InstanceNumericValue as V, InstancePage, ObjRefProfile, ObjRefRequest,
};

/// Copied scalar metadata. Inactive numeric fields are zero. Absent IDs have index SIZE_MAX.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclScalarMetadata {
    /// 0=refused, 1=signed, 2=unsigned, 3=FLOAT32, 4=FLOAT64, 5=enum ordinal.
    pub kind: u32,
    /// 0=ok, 1=path, 2=scope, 3=instance, 4=value origin, 5=unsupported type,
    /// 6=invalid number, 7=invalid enum definition.
    pub refusal: u32,
    /// FCDA link state or ObjRef resolution state, as in the corresponding inspection query.
    pub source_state: u32,
    /// ObjRef reason; zero for FCDA.
    pub reference_reason: u32,
    /// Original path diagnostic.
    pub path_diagnostic: u32,
    /// Instance state for a unique scalar row, else UINT32_MAX.
    pub instance_state: u32,
    /// Selected value origin for a unique scalar row, else UINT32_MAX.
    pub value_origin: u32,
    /// Failed path component or SIZE_MAX.
    pub failed_component: usize,
    /// Leaf declaration when a unique scalar row exists.
    pub declaration: OpenIec61850SclInspectionNodeId,
    /// Original selected Val, if available.
    pub selected_value: OpenIec61850SclInspectionNodeId,
    /// EnumType on successful enum selection.
    pub enum_type: OpenIec61850SclInspectionNodeId,
    /// EnumVal on successful enum selection.
    pub enum_value: OpenIec61850SclInspectionNodeId,
    /// Signed integer or signed enum ordinal.
    pub signed_value: i64,
    /// Unsigned integer.
    pub unsigned_value: u64,
    /// Original floating-point bits: low 32 for FLOAT32, full 64 for FLOAT64.
    pub float_bits: u64,
}

impl OpenIec61850SclScalarMetadata {
    fn source(owner: &OpenIec61850SclInspectionTypes, page: Option<&InstancePage<'_>>) -> Self {
        let row = page
            .filter(|p| p.total == 1)
            .and_then(|p| p.rows.first())
            .filter(|r| !r.whole_array_scope);
        Self {
            source_state: page.map_or(u32::MAX, |p| p.source_state as u32),
            path_diagnostic: page.map_or(0, |p| p.path_diagnostic),
            failed_component: page.map_or(usize::MAX, |p| p.failed_component),
            instance_state: row.map_or(u32::MAX, |r| r.state as u32),
            value_origin: row.map_or(u32::MAX, |r| r.value_origin as u32),
            declaration: optional_id(owner, row.map(|r| r.declaration)),
            selected_value: optional_id(owner, row.and_then(|r| r.selected_value)),
            enum_type: id(owner, usize::MAX),
            enum_value: id(owner, usize::MAX),
            ..Default::default()
        }
    }
    fn number(&mut self, value: Result<V, R>) {
        match value {
            Ok(V::Signed(v)) => {
                self.kind = 1;
                self.signed_value = v;
            }
            Ok(V::Unsigned(v)) => {
                self.kind = 2;
                self.unsigned_value = v;
            }
            Ok(V::Float32(v)) => {
                self.kind = 3;
                self.float_bits = u64::from(v.to_bits());
            }
            Ok(V::Float64(v)) => {
                self.kind = 4;
                self.float_bits = v.to_bits();
            }
            Err(r) => {
                self.refusal = match r {
                    R::Path => 1,
                    R::Scope => 2,
                    R::Instance(_) => 3,
                    R::Origin(_) => 4,
                    R::UnsupportedType => 5,
                    R::InvalidNumber => 6,
                }
            }
        }
    }
}
/// Interpret a single original FCDA numeric value. Use offset=limit=0 for scalar queries.
/// Local interpretation refusal is a successful query with kind=0. Global failure preserves output.
/// # Safety
/// Live owner/token, readable choices and aligned disjoint writable output/info.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_types_fcda_numeric_metadata(
    owner: *const OpenIec61850SclInspectionTypes,
    declaration: OpenIec61850SclInspectionNodeId,
    input: OpenIec61850SclInstanceQuery,
    control: OpenIec61850SclEngineeringOperation,
    output: *mut OpenIec61850SclScalarMetadata,
    info: *mut OpenIec61850SclInspectionGraphInfo,
) -> i32 {
    boundary(|| {
        if input.offset != 0 || input.limit != 0 {
            return Err(ARGUMENT);
        }
        let regions = [
            region(output, 1).ok_or(ARGUMENT)?,
            region(input.choices, input.choice_count).ok_or(ARGUMENT)?,
        ];
        unsafe {
            query(owner, control, &regions, info, |owner, work| {
                let mut buffer = [InstanceArraySelection {
                    component: 0,
                    index: 0,
                }; 64];
                let choices = copy_choices(input, &mut buffer, work)?;
                let m = owner.shared.view().fcda_numeric_metadata_with_work(
                    key(owner, declaration)?,
                    choices,
                    selection(input)?,
                    work,
                )?;
                let mut result = OpenIec61850SclScalarMetadata::source(owner, Some(&m.source));
                result.number(m.number);
                work.checkpoint(
                    SourceSpan { start: 0, end: 0 },
                    core::mem::size_of_val(&result),
                )?;
                output.write(result);
                Ok(())
            })
        }
    })
}
/// Interpret one DeclaredDataV1 ObjRef: mode 0=numeric, 1=enum. Use {0,SIZE_MAX} for any AP.
/// Indices are in the UTF-8 path; offset, limit and choice_count must be zero.
/// Global failure preserves output; local refusal returns kind=0 and diagnostics.
/// # Safety
/// Live owner/token, readable lexical span and disjoint aligned writable output/info.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_types_objref_metadata(
    owner: *const OpenIec61850SclInspectionTypes,
    mode: u32,
    lexical: OpenIec61850Bytes,
    access_point: OpenIec61850SclInspectionNodeId,
    input: OpenIec61850SclInstanceQuery,
    control: OpenIec61850SclEngineeringOperation,
    output: *mut OpenIec61850SclScalarMetadata,
    info: *mut OpenIec61850SclInspectionGraphInfo,
) -> i32 {
    boundary(|| {
        if mode > 1 || input.offset != 0 || input.limit != 0 || input.choice_count != 0 {
            return Err(ARGUMENT);
        }
        let regions = [
            region(output, 1).ok_or(ARGUMENT)?,
            region(lexical.data, lexical.length).ok_or(ARGUMENT)?,
        ];
        unsafe {
            query(owner, control, &regions, info, |owner, work| {
                let span = SourceSpan { start: 0, end: 0 };
                if lexical.length > owner.shared.limits().max_query_bytes {
                    return Err(EngineeringError {
                        span,
                        code: "SCL_LIMIT",
                        detail: "ObjRef input bytes".into(),
                    });
                }
                work.checkpoint(span, lexical.length)?;
                let bytes = if lexical.length == 0 {
                    &[]
                } else {
                    core::slice::from_raw_parts(lexical.data, lexical.length)
                };
                let request = ObjRefRequest {
                    lexical: core::str::from_utf8(bytes).map_err(|_| argument())?,
                    access_point: if access_point.document == 0 && access_point.index == usize::MAX
                    {
                        None
                    } else {
                        Some(key(owner, access_point)?)
                    },
                };
                let selected = selection(input)?;
                let view = owner.shared.view();
                let (mut result, reference) = if mode == 0 {
                    let m = view.objref_numeric_metadata_with_work(
                        ObjRefProfile::DeclaredDataV1,
                        request,
                        selected,
                        work,
                    )?;
                    let mut r = OpenIec61850SclScalarMetadata::source(owner, m.source.as_ref());
                    r.number(m.number);
                    (r, m.reference)
                } else {
                    let m = view.objref_enum_metadata_with_work(
                        ObjRefProfile::DeclaredDataV1,
                        request,
                        selected,
                        work,
                    )?;
                    let mut r = OpenIec61850SclScalarMetadata::source(owner, m.source.as_ref());
                    match m.value {
                        Ok(v) => {
                            r.kind = 5;
                            r.signed_value = i64::from(v.ordinal);
                            r.enum_type = id(owner, v.enum_type.index());
                            r.enum_value = id(owner, v.enum_value.index());
                        }
                        Err(e) => {
                            r.refusal = match e {
                                E::Path => 1,
                                E::Instance(_) => 3,
                                E::Origin(_) => 4,
                                E::UnsupportedType => 5,
                                E::Definition => 7,
                            }
                        }
                    }
                    (r, m.reference)
                };
                result.source_state = reference.state as u32;
                result.reference_reason = reference.reason as u32;
                result.failed_component = reference.failed_component;
                result.path_diagnostic = reference.path_diagnostic;
                work.checkpoint(span, core::mem::size_of_val(&result))?;
                output.write(result);
                Ok(())
            })
        }
    })
}
