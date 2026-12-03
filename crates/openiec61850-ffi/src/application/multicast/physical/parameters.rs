//! C descriptors delegate to the original Rust numeric parameter preparation and ownership.
use super::{
    ARG, EngineeringWork, Error, OpenIec61850FrameSpan, OpenIec61850SclEngineeringOperation,
    OpenIec61850SclMulticastSource, OpenIec61850SclPhysicalBinding, OpenIec61850SclPhysicalInfo,
    OpenIec61850SclPhysicalLimits, OpenIec61850SclPhysicalMapping, OpenIec61850SclPhysicalSpec,
    SourceSpan, boundary, create_mapping, handle, region, scalar, separate, slice, span,
};
use crate::OpenIec61850SclInstanceQuery;
use openiec61850_scl::engineering::inspection::{
    InstanceArraySelection, InstanceNumericValue, InstanceValueSelection,
};
use openiec61850_server::multicast::{
    SclPhysicalParameter as Parameter, SclPhysicalParameterField as Field,
    SclPhysicalParameterProvenance as Provenance,
};

/// Copied numeric parameter request in the original source document.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclPhysicalParameter {
    /// Destination measurement index.
    pub measurement: usize,
    /// 1 scale,2 offset,3 positive per-unit base. No unit/CDC meaning is inferred.
    pub field: u32,
    /// Original FCDA node index in this source, not another inspection graph.
    pub fcda: usize,
    /// Existing exact group/default/array selection; offset=0 and limit=1 required.
    pub query: OpenIec61850SclInstanceQuery,
}
/// Copied historical evidence, interpreted only with the owner's retained source XML.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclPhysicalParameterInfo {
    /// Destination measurement.
    pub measurement: usize,
    /// 1 scale,2 offset,3 base.
    pub field: u32,
    /// Original FCDA node, or SIZE_MAX for a declared-path parameter.
    pub fcda: usize,
    /// Original DA/BDA declaration.
    pub declaration: usize,
    /// Original selected Val node.
    pub value_node: usize,
    /// Original lexical span, including XML entity/CDATA syntax.
    pub source: OpenIec61850FrameSpan,
    /// 1 instance,2 explicitly selected template default.
    pub origin: u32,
    /// Exact selected group,zero when absent.
    pub setting_group: u32,
    /// bit0 group present,bit1 integer-to-binary64 conversion rounded,bit2 declared path.
    pub flags: u32,
    /// 1 signed64,2 unsigned64,3 IEEE32,4 IEEE64.
    pub number_kind: u32,
    /// Exact numeric representation: two's-complement signed bits, unsigned integer,
    /// low 32 IEEE32 bits or IEEE64 bits. No conversion through floating point.
    pub number_bits: u64,
}
impl From<Provenance> for OpenIec61850SclPhysicalParameterInfo {
    fn from(p: Provenance) -> Self {
        let (number_kind, number_bits) = match p.number {
            InstanceNumericValue::Signed(v) => (1, u64::from_ne_bytes(v.to_ne_bytes())),
            InstanceNumericValue::Unsigned(v) => (2, v),
            InstanceNumericValue::Float32(v) => (3, u64::from(v.to_bits())),
            InstanceNumericValue::Float64(v) => (4, v.to_bits()),
        };
        Self {
            measurement: p.measurement,
            field: match p.field {
                Field::Scale => 1,
                Field::Offset => 2,
                Field::Base => 3,
            },
            fcda: p.fcda,
            declaration: p.declaration,
            value_node: p.value_node,
            source: span(p.source),
            origin: p.origin as u32,
            setting_group: p.setting_group.unwrap_or(0),
            flags: u32::from(p.setting_group.is_some())
                | (u32::from(p.rounded) << 1)
                | (u32::from(p.fcda == usize::MAX) << 2),
            number_kind,
            number_bits,
        }
    }
}
pub(super) struct Copied {
    entries: Vec<(
        OpenIec61850SclPhysicalParameter,
        Vec<InstanceArraySelection>,
        Field,
    )>,
    bytes: usize,
}
impl Copied {
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }
    pub(super) fn rows(&self) -> Vec<Parameter<'_>> {
        self.entries
            .iter()
            .map(|(p, choices, field)| Parameter {
                measurement: p.measurement,
                field: *field,
                fcda: p.fcda,
                choices,
                selection: InstanceValueSelection {
                    setting_group: (p.query.has_setting_group != 0)
                        .then_some(p.query.setting_group),
                    allow_template_defaults: p.query.allow_template_defaults != 0,
                },
            })
            .collect()
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "one copied ABI request shares original operation and output-region checks"
)]
pub(super) unsafe fn copy_parameters(
    pointer: *const OpenIec61850SclPhysicalParameter,
    count: usize,
    measurements: usize,
    maximum: usize,
    control: OpenIec61850SclEngineeringOperation,
    out: *mut *mut OpenIec61850SclPhysicalMapping,
    info: *mut OpenIec61850SclPhysicalInfo,
    work: &mut EngineeringWork<'_>,
) -> Result<Copied, Error> {
    if count > measurements.saturating_mul(3) {
        return Err(Error::Limit);
    }
    let mut result = Copied {
        entries: Vec::new(),
        bytes: count.saturating_mul(
            std::mem::size_of::<(
                OpenIec61850SclPhysicalParameter,
                Vec<InstanceArraySelection>,
                Field,
            )>() + std::mem::size_of::<Parameter<'_>>(),
        ),
    };
    if result.bytes > maximum {
        return Err(Error::Limit);
    }
    work.checkpoint(SourceSpan { start: 0, end: 0 }, result.bytes)?;
    let raw = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(pointer, count) }
    };
    for p in raw {
        let q = p.query;
        let field = match p.field {
            1 => Field::Scale,
            2 => Field::Offset,
            3 => Field::Base,
            _ => return Err(Error::Argument("parameter field")),
        };
        if p.measurement >= measurements
            || q.offset != 0
            || q.limit != 1
            || q.has_setting_group > 1
            || q.allow_template_defaults > 1
            || (q.has_setting_group == 0 && q.setting_group != 0)
            || q.choice_count > 64
        {
            return Err(Error::Argument("parameter query"));
        }
        let choices =
            region(q.choices, q.choice_count).ok_or(Error::Argument("parameter choices"))?;
        if !separate(&[
            choices,
            region(out, 1).ok_or(Error::Argument("parameter out"))?,
            region(info, 1).ok_or(Error::Argument("parameter info"))?,
            region(
                control.cancellation,
                usize::from(!control.cancellation.is_null()),
            )
            .ok_or(Error::Argument("parameter token"))?,
        ]) {
            return Err(Error::Argument("parameter choices overlap"));
        }
        result.bytes = result
            .bytes
            .checked_add(
                q.choice_count
                    .saturating_mul(std::mem::size_of::<InstanceArraySelection>()),
            )
            .filter(|n| *n <= maximum)
            .ok_or(Error::Limit)?;
        work.checkpoint(
            SourceSpan { start: 0, end: 0 },
            q.choice_count.saturating_add(1),
        )?;
        let raw_choices = if q.choice_count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(q.choices, q.choice_count) }
        };
        let mut copied = Vec::new();
        for choice in raw_choices {
            work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
            copied.push(InstanceArraySelection {
                component: choice.component,
                index: choice.index,
            });
        }
        result.entries.push((*p, copied, field));
    }
    Ok(result)
}
/// Create the original physical mapping with bounded copied SCL numeric parameters.
/// Reuses original preparation/diagnostics; failure publishes no mapping. No I/O/readback.
/// # Safety
/// Live source/roles/token, readable initialized descriptor/choice arrays and disjoint writable
/// out/info outside owned storage; no mutation, destruction or callback reentry until return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_create_parameters(
    source: *const OpenIec61850SclMulticastSource,
    specs: *const OpenIec61850SclPhysicalSpec,
    count: usize,
    parameters: *const OpenIec61850SclPhysicalParameter,
    parameter_count: usize,
    limits: OpenIec61850SclPhysicalLimits,
    control: OpenIec61850SclEngineeringOperation,
    out: *mut *mut OpenIec61850SclPhysicalMapping,
    info: *mut OpenIec61850SclPhysicalInfo,
) -> i32 {
    unsafe {
        create_mapping(
            source,
            specs,
            count,
            parameters,
            parameter_count,
            limits,
            control,
            out,
            info,
        )
    }
}

/// Copy historical parameter count, even after retirement. No I/O or current authority.
/// # Safety
/// Live owner and disjoint writable output outside owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_parameter_count(
    owner: *mut OpenIec61850SclPhysicalMapping,
    out: *mut usize,
) -> i32 {
    boundary(|| {
        scalar(owner, out)?;
        let value = unsafe { handle(owner)? }.mapping.parameters().len();
        unsafe { out.write(value) };
        Ok(())
    })
}
/// Copy one original historical parameter; invalid index leaves output unchanged.
/// # Safety
/// Live owner and disjoint writable output outside owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_parameter(
    owner: *mut OpenIec61850SclPhysicalMapping,
    index: usize,
    out: *mut OpenIec61850SclPhysicalParameterInfo,
) -> i32 {
    boundary(|| {
        scalar(owner, out)?;
        let value = unsafe { handle(owner)? }
            .mapping
            .parameters()
            .get(index)
            .ok_or(ARG)?;
        unsafe { out.write((*value).into()) };
        Ok(())
    })
}
/// Copy receipt-retained historical parameter count after owner revocation.
/// # Safety
/// Live binding and disjoint writable output outside owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_binding_parameter_count(
    owner: *mut OpenIec61850SclPhysicalBinding,
    out: *mut usize,
) -> i32 {
    boundary(|| {
        scalar(owner, out)?;
        let value = unsafe { handle(owner)? }.binding.parameters().len();
        unsafe { out.write(value) };
        Ok(())
    })
}
/// Copy receipt-retained historical parameter; invalid index leaves output unchanged.
/// # Safety
/// Live binding and disjoint writable output outside owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_binding_parameter(
    owner: *mut OpenIec61850SclPhysicalBinding,
    index: usize,
    out: *mut OpenIec61850SclPhysicalParameterInfo,
) -> i32 {
    boundary(|| {
        scalar(owner, out)?;
        let value = unsafe { handle(owner)? }
            .binding
            .parameters()
            .get(index)
            .ok_or(ARG)?;
        unsafe { out.write((*value).into()) };
        Ok(())
    })
}
