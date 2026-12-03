//! Source provenance is independent of caller-region protocol runtime ownership.
#[cfg(feature = "hosted")]
pub(crate) type Origin = std::sync::Arc<()>;
// No source graph is constructible in this profile, so a native runtime can retain only None.
#[cfg(not(feature = "hosted"))]
pub(crate) type Origin = core::convert::Infallible;
/// Opaque hosted SCL graph identity. Caller-only builds accept NULL in optional graph checks;
/// a non-NULL graph is rejected without dereferencing it. Creation requires the hosted API.
#[cfg(not(feature = "hosted"))]
pub struct OpenIec61850SclEngineering {
    _unconstructible: core::convert::Infallible,
}
/// Never turns native C engineering into an authenticated hosted source identity.
pub(crate) unsafe fn matches(
    graph: *const crate::OpenIec61850SclEngineering,
    origin: Option<&Origin>,
) -> Result<bool, i32> {
    #[cfg(feature = "hosted")]
    {
        Ok(unsafe { crate::scl_engineering::view(graph)? }.matches_origin(origin))
    }
    #[cfg(not(feature = "hosted"))]
    {
        let _ = (graph, origin);
        Err(crate::OPENIEC61850_STATUS_INVALID_STATE)
    }
}

/// Opaque hosted DataSet plan. The caller-only profile requires NULL in optional plan fields.
#[cfg(not(feature = "hosted"))]
pub struct OpenIec61850SclDataSetPlan {
    _unconstructible: core::convert::Infallible,
}
/// Opaque hosted startup plan. SCL-derived control rebinding requires the hosted API.
#[cfg(not(feature = "hosted"))]
pub struct OpenIec61850SclCallerPlan {
    _unconstructible: core::convert::Infallible,
}
pub(crate) unsafe fn data_set_overlaps(
    plan: *const crate::OpenIec61850SclDataSetPlan,
    pointer: *const u8,
    length: usize,
) -> Result<bool, i32> {
    #[cfg(feature = "hosted")]
    {
        Ok(crate::scl_data_set::overlaps(
            unsafe { crate::scl_data_set::read(plan)? },
            pointer,
            length,
        ))
    }
    #[cfg(not(feature = "hosted"))]
    {
        let _ = (plan, pointer, length);
        Err(crate::OPENIEC61850_STATUS_INVALID_STATE)
    }
}
pub(crate) unsafe fn data_set_definition<'a>(
    plan: *const crate::OpenIec61850SclDataSetPlan,
    model: &openiec61850_mms::server::CallerMmsModel<'_, '_, '_, '_>,
) -> Result<openiec61850_mms::variable_access::BorrowedNamedVariableList<'a>, i32> {
    #[cfg(feature = "hosted")]
    {
        unsafe { crate::scl_data_set::read(plan)? }
            .plan
            .definition_for_model(model)
            .map_err(|_| crate::OPENIEC61850_STATUS_INVALID_STATE)
    }
    #[cfg(not(feature = "hosted"))]
    {
        let _ = (plan, model);
        Err(crate::OPENIEC61850_STATUS_INVALID_STATE)
    }
}
pub(crate) unsafe fn control_overlaps(
    plan: *const crate::OpenIec61850SclCallerPlan,
    pointer: *const u8,
    length: usize,
) -> Result<bool, i32> {
    #[cfg(feature = "hosted")]
    {
        Ok(unsafe { crate::scl_engineering::read_caller_plan(plan)? }
            .overlaps_storage(pointer, length))
    }
    #[cfg(not(feature = "hosted"))]
    {
        let _ = (plan, pointer, length);
        Err(crate::OPENIEC61850_STATUS_INVALID_STATE)
    }
}
