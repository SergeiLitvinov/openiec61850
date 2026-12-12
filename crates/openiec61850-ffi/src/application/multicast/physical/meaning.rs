//! Explicit physical interpretation of a historical SCL row.
use super::{
    ARG, OpenIec61850SclPhysicalBinding, OpenIec61850SclPhysicalDefinition,
    OpenIec61850SclPhysicalMapping, boundary, openiec61850_scl_physical_binding_definition,
    openiec61850_scl_physical_mapping_definition, scalar,
};

/// Optional operator declarations about the final physical value. Zero means unknown.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850PhysicalMeaning {
    /// 1 current, 2 voltage, 3 active power, 4 reactive power, 5 apparent power,
    /// 6 frequency, 7 angle, 8 resistance, 9 temperature, 10 dimensionless ratio.
    pub quantity: u32,
    /// 1 instantaneous, 2 RMS. Supported for current and voltage only.
    pub form: u32,
    /// 1 phase-neutral, 2 line-line. Voltage only.
    pub connection: u32,
    /// 1 A, 2 B, 3 C, 4 AB, 5 BC, 6 CA, 7 BA, 8 CB, 9 AC.
    /// Voltage requires matching connection, current permits A/B/C only.
    pub phase: u32,
    /// Positive final active/reactive power means 1 import, 2 export.
    pub direction: u32,
}

/// Historical, scoped to the exact queried owner and row. No live admission.
/// Edition, instance and template context are those of the retained original XML.
/// Mask bits 0..6: quantity, form, connection, phase, direction, local output unit,
/// arithmetic sign (configuration.flags bit 1). Neither mask set means unknown.
#[repr(C)]
#[derive(Default)]
pub struct OpenIec61850PhysicalEvidence {
    /// Exact role proofs, revision and conversion policy.
    pub definition: OpenIec61850SclPhysicalDefinition,
    /// Validated declarations supplied for this query only.
    pub meaning: OpenIec61850PhysicalMeaning,
    /// Fields declared by the operator.
    pub declared: u32,
    /// Fields confirmed by the source. Currently always zero, even for SCL scale.
    pub confirmed: u32,
}

fn assess(
    d: &OpenIec61850SclPhysicalDefinition,
    m: OpenIec61850PhysicalMeaning,
) -> Option<OpenIec61850PhysicalEvidence> {
    let quantity = match d.configuration.unit {
        0 => 10,
        n @ 1..=7 => n,
        8 => 7,
        9 => 8,
        10 => 9,
        _ => return None,
    };
    if (m.quantity != 0 && m.quantity != quantity)
        || m.form > 2
        || (m.form != 0 && !matches!(m.quantity, 1 | 2))
        || m.connection > 2
        || (m.connection != 0 && m.quantity != 2)
        || m.direction > 2
        || (m.direction != 0 && !matches!(m.quantity, 3 | 4))
        || !matches!(
            (m.phase, m.quantity, m.connection),
            (0, _, _) | (1..=3, 1, 0) | (1..=3, 2, 1) | (4..=9, 2, 2)
        )
    {
        return None;
    }
    let mut declared = 96;
    for (i, v) in [m.quantity, m.form, m.connection, m.phase, m.direction]
        .into_iter()
        .enumerate()
    {
        if v != 0 {
            declared |= 1 << i;
        }
    }
    Some(OpenIec61850PhysicalEvidence {
        definition: *d,
        meaning: m,
        declared,
        confirmed: 0,
    })
}

/// Check operator declarations against one historical mapping row.
/// Invalid declarations or row leave output unchanged. No source inference or I/O.
/// # Safety
/// Live serialized owner and aligned writable disjoint output. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_evidence(
    owner: *mut OpenIec61850SclPhysicalMapping,
    index: usize,
    meaning: OpenIec61850PhysicalMeaning,
    out: *mut OpenIec61850PhysicalEvidence,
) -> i32 {
    boundary(|| {
        scalar(owner, out)?;
        let mut d = OpenIec61850SclPhysicalDefinition::default();
        let status =
            unsafe { openiec61850_scl_physical_mapping_definition(owner, index, &raw mut d) };
        if status != 0 {
            return Err(status);
        }
        let result = assess(&d, meaning).ok_or(ARG)?;
        unsafe {
            out.write(result);
        }
        Ok(())
    })
}

/// Check operator declarations against one historical binding row.
/// Invalid declarations or row leave output unchanged. No source inference or I/O.
/// # Safety
/// Live serialized owner and aligned writable disjoint output. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_binding_evidence(
    owner: *mut OpenIec61850SclPhysicalBinding,
    index: usize,
    meaning: OpenIec61850PhysicalMeaning,
    out: *mut OpenIec61850PhysicalEvidence,
) -> i32 {
    boundary(|| {
        scalar(owner, out)?;
        let mut d = OpenIec61850SclPhysicalDefinition::default();
        let status =
            unsafe { openiec61850_scl_physical_binding_definition(owner, index, &raw mut d) };
        if status != 0 {
            return Err(status);
        }
        let result = assess(&d, meaning).ok_or(ARG)?;
        unsafe {
            out.write(result);
        }
        Ok(())
    })
}
