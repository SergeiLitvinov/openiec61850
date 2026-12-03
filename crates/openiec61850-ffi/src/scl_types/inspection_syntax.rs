//! Explicit unverified syntax provenance; no XML rewriting or native model identity.
use super::{
    BuildOptions, INVALID, OK, OpenIec61850FrameSpan, OpenIec61850SclInspectionConfig,
    OpenIec61850SclTypes, OpenIec61850SclTypesResult, SMALL, TypeInspectionProfile, create, ptr,
    region, separate,
};

pub(super) fn admission(
    config: super::OpenIec61850SclTypesConfig,
    options: BuildOptions,
) -> Result<
    (
        Option<openiec61850_scl::model::DocumentKind>,
        Option<openiec61850_scl::version::CompatibilityPolicy>,
    ),
    i32,
> {
    let legacy = options.inspection.is_some()
        && options.inspection_profile == TypeInspectionProfile::LegacyNoNamespace;
    let policy = if legacy {
        if config.core.edition != 0 || config.core.compatibility_policy != 0 {
            return Err(INVALID);
        }
        None
    } else {
        Some(
            crate::scl::compatibility_policy(config.core.compatibility_policy, config.core.edition)
                .ok_or(INVALID)?,
        )
    };
    let kind = if legacy && config.document_kind == 0 {
        None
    } else {
        Some(crate::scl::document_kind(config.document_kind).ok_or(INVALID)?)
    };
    Ok((kind, policy))
}
/// Ordinary inspection: exact SCL namespace and a recognized caller-admitted edition.
pub const OPENIEC61850_SCL_INSPECTION_NAMESPACE_STANDARD: u32 = 0;
/// Explicit no-namespace inspection: unverified source, unknown edition, unchanged source bytes.
pub const OPENIEC61850_SCL_INSPECTION_LEGACY_NO_NAMESPACE: u32 = 1;

/// Copied original root evidence; a successful path never creates whole-document/source authority.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInspectionSource {
    /// 0=ordinary SCL-namespace inspection,1=explicit legacy no-namespace inspection.
    pub profile: u32,
    /// 1/20/21/22 only for fingerprinted namespace admission; zero is unknown for legacy sources.
    pub edition: u32,
    /// Bit0=unverified inspection (always set); bits1/2/3=version/revision/release present.
    pub flags: u32,
    /// Exact opening/empty root bytes in the original XML, without inserted/removed bytes.
    pub source: OpenIec61850FrameSpan,
}
/// Inspect explicitly selected syntax using the original bounded parser and path resolvers.
/// Profile 0 keeps existing namespace/edition policy. Profile 1 requires core.edition=0 and
/// compatibility_policy=0; document_kind=0 is allowed, without inventing an edition/exchange role.
/// It accepts only an SCL root without namespace, retains unknown edition and a diagnostic 212,
/// and never creates a validated graph/model source token. Private/vendor subtrees stay opaque.
/// Strict constructors and legacy INT128 declaration policy are unchanged. No partial handle.
/// # Safety
/// Readable original XML/live optional token and aligned writable disjoint outputs, retained
/// through return. Only token requests may run concurrently; do not overwrite a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_create_inspection_profile(
    config: OpenIec61850SclInspectionConfig,
    profile: u32,
    input: *const u8,
    length: usize,
    token: *const crate::OpenIec61850Cancellation,
    output: *mut *mut OpenIec61850SclTypes,
    result: *mut OpenIec61850SclTypesResult,
) -> i32 {
    let inspection_profile = match profile {
        0 => TypeInspectionProfile::SclNamespace,
        1 => TypeInspectionProfile::LegacyNoNamespace,
        _ => return INVALID,
    };
    if config.max_diagnostics == 0 || config.max_work == 0 {
        return INVALID;
    }
    unsafe {
        create(
            config.types,
            input,
            length,
            token,
            output,
            result,
            BuildOptions {
                inspection: Some((config.max_diagnostics, config.max_work)),
                inspection_profile,
                ..Default::default()
            },
        )
    }
}
/// Copy original inspection syntax/edition/root evidence. Strict construction handles return
/// INVALID_STATE and leave output unchanged; no source evidence is synthesized from config.
/// # Safety
/// Live immutable handle and aligned writable result outside every owned allocation; no destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_inspection_source(
    handle: *const OpenIec61850SclTypes,
    output: *mut OpenIec61850SclInspectionSource,
) -> i32 {
    let (Some(a), Some(b)) = (region(handle, 1), region(output, 1)) else {
        return INVALID;
    };
    if !separate(&[a, b]) {
        return INVALID;
    }
    let Some(source) = (unsafe { &*handle }).inspection_source.as_ref() else {
        return crate::OPENIEC61850_STATUS_INVALID_STATE;
    };
    let edition = match source.edition {
        None => 0,
        Some(openiec61850_scl::version::SclEdition::Edition1) => 1,
        Some(openiec61850_scl::version::SclEdition::Edition2_0) => 20,
        Some(openiec61850_scl::version::SclEdition::Edition2_1) => 21,
        Some(openiec61850_scl::version::SclEdition::Edition2_2) => 22,
    };
    unsafe {
        output.write(OpenIec61850SclInspectionSource {
            profile: match source.profile {
                TypeInspectionProfile::SclNamespace => 0,
                TypeInspectionProfile::LegacyNoNamespace => 1,
            },
            edition,
            flags: 1
                | (u32::from(source.version.is_some()) << 1)
                | (u32::from(source.revision.is_some()) << 2)
                | (u32::from(source.release.is_some()) << 3),
            source: OpenIec61850FrameSpan {
                offset: source.span.start,
                length: source.span.end - source.span.start,
            },
        });
    }
    OK
}
/// Copy original undecoded root version(1),revision(2),release(3). No terminator is added.
/// Presence flags distinguish absent/empty attributes. A short buffer updates only required;
/// invalid field/arguments or absent inspection evidence preserve all outputs. No allocation/I/O.
/// # Safety
/// Live immutable handle and initialized writable buffer/required, all outside owned allocations
/// and mutually disjoint. NULL buffer only for zero capacity; no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_inspection_source_text(
    handle: *const OpenIec61850SclTypes,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    let (Some(a), Some(b), Some(c)) = (
        region(handle, 1),
        region(buffer, capacity),
        region(required, 1),
    ) else {
        return INVALID;
    };
    if !separate(&[a, b, c]) {
        return INVALID;
    }
    let Some(source) = (unsafe { &*handle }).inspection_source.as_ref() else {
        return crate::OPENIEC61850_STATUS_INVALID_STATE;
    };
    let value = match field {
        1 => source.version.as_deref(),
        2 => source.revision.as_deref(),
        3 => source.release.as_deref(),
        _ => return INVALID,
    }
    .unwrap_or("")
    .as_bytes();
    let Some(read) = region(value.as_ptr(), value.len()) else {
        return INVALID;
    };
    if !separate(&[read, b, c]) {
        return INVALID;
    }
    unsafe {
        required.write(value.len());
    }
    if capacity < value.len() {
        return SMALL;
    }
    if !value.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(value.as_ptr(), buffer, value.len());
        }
    }
    OK
}
