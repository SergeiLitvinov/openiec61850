//! Explicit declaration policy; existing configuration layouts remain unchanged.
use super::{
    BuildOptions, INVALID, OK, OpenIec61850SclTypes, OpenIec61850SclTypesConfig,
    OpenIec61850SclTypesResult, TypeProfile, create, region, separate,
};

/// Supported declaration profile; INT128 requires an explicit legacy choice.
pub const OPENIEC61850_SCL_TYPES_PROFILE_SUPPORTED: u32 = 0;
/// Retain/validate legacy INT128 engineering declarations; enables no 128-bit MMS runtime.
pub const OPENIEC61850_SCL_TYPES_PROFILE_LEGACY_INT128: u32 = 1;

/// Create strict templates with an explicit declaration profile, independently of edition.
/// Profile 0 is the supported default; 1 admits INT128 engineering values. This does not
/// enable INT128 IED/MMS storage or alter the selected XML edition. Unknown profiles leave
/// both outputs unchanged. Token NULL disables cancellation; no partial handle is published.
/// # Safety
/// Same readable XML/aligned disjoint outputs/live cancellation-token contract as types_create.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_create_profile(
    config: OpenIec61850SclTypesConfig,
    profile: u32,
    input: *const u8,
    length: usize,
    token: *const crate::OpenIec61850Cancellation,
    output: *mut *mut OpenIec61850SclTypes,
    result: *mut OpenIec61850SclTypesResult,
) -> i32 {
    let profile = match profile {
        OPENIEC61850_SCL_TYPES_PROFILE_SUPPORTED => TypeProfile::Supported,
        OPENIEC61850_SCL_TYPES_PROFILE_LEGACY_INT128 => TypeProfile::LegacyInt128,
        _ => return INVALID,
    };
    unsafe {
        create(
            config,
            input,
            length,
            token,
            output,
            result,
            BuildOptions {
                profile,
                ..Default::default()
            },
        )
    }
}
/// Copy the retained declaration profile (0 supported, 1 legacy INT128). This is distinct
/// from strict-versus-inspection status and grants no normative or runtime compatibility.
/// # Safety
/// Live immutable type handle and aligned writable output, mutually disjoint through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_declaration_profile(
    handle: *const OpenIec61850SclTypes,
    output: *mut u32,
) -> i32 {
    let (Some(a), Some(b)) = (region(handle, 1), region(output, 1)) else {
        return INVALID;
    };
    if !separate(&[a, b]) {
        return INVALID;
    }
    let profile = match unsafe { &*handle }.declaration_profile {
        TypeProfile::Supported => OPENIEC61850_SCL_TYPES_PROFILE_SUPPORTED,
        TypeProfile::LegacyInt128 => OPENIEC61850_SCL_TYPES_PROFILE_LEGACY_INT128,
    };
    unsafe {
        output.write(profile);
    }
    OK
}
