//! C ABI for bounded core SCL validation.
//!
//! Standard baseline: IEC 61850-6:2009+A1:2018+A2:2024 CSV Edition 2.2.
//! Verification: `PROVISIONAL`.

use std::mem;
use std::ptr;
use std::slice;

use openiec61850_scl::namespace::NamespaceError;
use openiec61850_scl::validation::{
    ValidationError, ValidationErrorKind, ValidationLimits, validate,
};
use openiec61850_scl::version::{CompatibilityPolicy, SclEdition, SclFingerprint, VersionError};
use openiec61850_scl::{XmlErrorKind, XmlLimits};

use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_OK,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, ranges_overlap, valid_byte_range,
};

/// Require exactly the configured SCL publication edition.
pub const OPENIEC61850_SCL_POLICY_EXACT: u8 = 0;
/// Accept recognized SCL editions through the configured maximum.
pub const OPENIEC61850_SCL_POLICY_THROUGH: u8 = 1;

/// IEC 61850-6 Edition 1 selector.
pub const OPENIEC61850_SCL_EDITION_1: u8 = 1;
/// IEC 61850-6 Edition 2.0 selector.
pub const OPENIEC61850_SCL_EDITION_2_0: u8 = 2;
/// IEC 61850-6 Edition 2.1 selector.
pub const OPENIEC61850_SCL_EDITION_2_1: u8 = 3;
/// IEC 61850-6 Edition 2.2 selector.
pub const OPENIEC61850_SCL_EDITION_2_2: u8 = 4;

/// Edition 1 SCL fingerprint.
pub const OPENIEC61850_SCL_FINGERPRINT_EDITION_1: u8 = 1;
/// Edition 2.0 revision A SCL fingerprint.
pub const OPENIEC61850_SCL_FINGERPRINT_EDITION_2_0_REVISION_A: u8 = 2;
/// Edition 2.0 SCL fingerprint.
pub const OPENIEC61850_SCL_FINGERPRINT_EDITION_2_0: u8 = 3;
/// Edition 2.1 SCL fingerprint.
pub const OPENIEC61850_SCL_FINGERPRINT_EDITION_2_1: u8 = 4;
/// Edition 2.2 SCL fingerprint.
pub const OPENIEC61850_SCL_FINGERPRINT_EDITION_2_2: u8 = 5;

/// No SCL diagnostic; validation succeeded.
pub const OPENIEC61850_SCL_DIAGNOSTIC_NONE: u32 = 0;
/// SCL edition fingerprinting failed.
pub const OPENIEC61850_SCL_DIAGNOSTIC_VERSION: u32 = 1;
/// XML or namespace processing failed.
pub const OPENIEC61850_SCL_DIAGNOSTIC_NAMESPACE: u32 = 2;
/// The compatibility policy rejected the detected edition.
pub const OPENIEC61850_SCL_DIAGNOSTIC_INCOMPATIBLE_EDITION: u32 = 3;
/// The SCL root is invalid.
pub const OPENIEC61850_SCL_DIAGNOSTIC_INVALID_ROOT: u32 = 4;
/// A required attribute is absent.
pub const OPENIEC61850_SCL_DIAGNOSTIC_MISSING_ATTRIBUTE: u32 = 5;
/// An identifier attribute contains an entity reference.
pub const OPENIEC61850_SCL_DIAGNOSTIC_ENCODED_ATTRIBUTE: u32 = 6;
/// A required root child is absent.
pub const OPENIEC61850_SCL_DIAGNOSTIC_MISSING_ELEMENT: u32 = 7;
/// A singleton root child is duplicated.
pub const OPENIEC61850_SCL_DIAGNOSTIC_DUPLICATE_ELEMENT: u32 = 8;
/// A top-level element violates SCL ordering.
pub const OPENIEC61850_SCL_DIAGNOSTIC_ROOT_ELEMENT_ORDER: u32 = 9;
/// An unsupported top-level SCL element was found.
pub const OPENIEC61850_SCL_DIAGNOSTIC_UNEXPECTED_ROOT_ELEMENT: u32 = 10;
/// Non-whitespace text occurs directly below the SCL root.
pub const OPENIEC61850_SCL_DIAGNOSTIC_UNEXPECTED_ROOT_TEXT: u32 = 11;
/// An IED or substation key is duplicated.
pub const OPENIEC61850_SCL_DIAGNOSTIC_DUPLICATE_KEY: u32 = 12;
/// A `ConnectedAP` references an unknown IED.
pub const OPENIEC61850_SCL_DIAGNOSTIC_UNKNOWN_IED_REFERENCE: u32 = 13;
/// A configured XML or semantic resource limit was exceeded.
pub const OPENIEC61850_SCL_DIAGNOSTIC_RESOURCE_LIMIT: u32 = 14;

/// Compatibility policy and resource limits for core SCL validation.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850SclConfig {
    /// `OPENIEC61850_SCL_POLICY_EXACT` or `OPENIEC61850_SCL_POLICY_THROUGH`.
    pub compatibility_policy: u8,
    /// One `OPENIEC61850_SCL_EDITION_*` value.
    pub edition: u8,
    /// Reserved for ABI-compatible extension; initialize to zero.
    pub reserved_0: [u8; 6],
    /// Maximum complete XML document size.
    pub max_document_octets: usize,
    /// Maximum XML element depth.
    pub max_depth: usize,
    /// Maximum attributes on one XML element.
    pub max_attributes: usize,
    /// Maximum XML qualified-name length.
    pub max_name_octets: usize,
    /// Maximum text or CDATA event length.
    pub max_text_octets: usize,
    /// Maximum top-level IED elements.
    pub max_ieds: usize,
    /// Maximum top-level substation elements.
    pub max_substations: usize,
    /// Maximum `ConnectedAP` references.
    pub max_connected_ap_references: usize,
}

pub(super) fn validation_limits(config: OpenIec61850SclConfig) -> ValidationLimits {
    ValidationLimits {
        xml: XmlLimits {
            max_document_size: config.max_document_octets,
            max_depth: config.max_depth,
            max_attributes: config.max_attributes,
            max_name_length: config.max_name_octets,
            max_text_length: config.max_text_octets,
        },
        max_ieds: config.max_ieds,
        max_substations: config.max_substations,
        max_connected_ap_references: config.max_connected_ap_references,
    }
}

pub(super) fn document_kind(value: u32) -> Option<openiec61850_scl::model::DocumentKind> {
    use openiec61850_scl::model::DocumentKind;
    match value {
        1 => Some(DocumentKind::Icd),
        2 => Some(DocumentKind::Cid),
        3 => Some(DocumentKind::Scd),
        4 => Some(DocumentKind::Iid),
        5 => Some(DocumentKind::Sed),
        _ => None,
    }
}

/// Summary or diagnostic returned by core SCL validation.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850SclValidationResult {
    /// One `OPENIEC61850_SCL_FINGERPRINT_*` value, or zero on failure.
    pub fingerprint: u8,
    /// Detected `OPENIEC61850_SCL_EDITION_*` value, or zero on failure.
    pub edition: u8,
    /// Reserved for ABI-compatible extension; always zero.
    pub reserved_0: [u8; 2],
    /// One `OPENIEC61850_SCL_DIAGNOSTIC_*` value.
    pub diagnostic: u32,
    /// First byte of the half-open diagnostic range.
    pub diagnostic_start: usize,
    /// First byte after the half-open diagnostic range.
    pub diagnostic_end: usize,
    /// Required bytes for `Header/@id`, excluding a C string terminator.
    pub header_id_octets: usize,
    /// Number of validated top-level IED definitions.
    pub ied_count: usize,
    /// Number of validated top-level substation definitions.
    pub substation_count: usize,
    /// Number of validated `ConnectedAP` references.
    pub connected_ap_count: usize,
}

/// Validates built-in core SCL semantics and copies `Header/@id` to caller-owned storage.
///
/// This does not invoke the optional external XSD backend. No header bytes are written on failure.
/// `result` is initialized after argument validation, including for malformed input, resource-limit
/// failures, and `OPENIEC61850_STATUS_BUFFER_TOO_SMALL`. The copied header is not NUL-terminated.
///
/// # Safety
///
/// `result` must be valid, aligned, and writable. Non-zero input/output lengths require valid
/// readable/writable pointers for those extents. Input, output, and result ranges must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_validate_core(
    config: OpenIec61850SclConfig,
    input: *const u8,
    input_octets: usize,
    header_id_output: *mut u8,
    header_id_capacity: usize,
    result: *mut OpenIec61850SclValidationResult,
) -> i32 {
    let result_octets = mem::size_of::<OpenIec61850SclValidationResult>();
    if result.is_null()
        || !result.is_aligned()
        || config.reserved_0 != [0; 6]
        || !valid_byte_range(input, input_octets)
        || !valid_byte_range(header_id_output.cast_const(), header_id_capacity)
        || !valid_byte_range(result.cast::<u8>(), result_octets)
        || ranges_overlap(
            input,
            input_octets,
            header_id_output.cast_const(),
            header_id_capacity,
        )
        || ranges_overlap(input, input_octets, result.cast::<u8>(), result_octets)
        || ranges_overlap(
            header_id_output.cast_const(),
            header_id_capacity,
            result.cast::<u8>(),
            result_octets,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(policy) = compatibility_policy(config.compatibility_policy, config.edition) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let input = if input_octets == 0 {
        &[]
    } else {
        // SAFETY: the checked caller contract provides a readable non-null extent.
        unsafe { slice::from_raw_parts(input, input_octets) }
    };
    let limits = ValidationLimits {
        xml: XmlLimits {
            max_document_size: config.max_document_octets,
            max_depth: config.max_depth,
            max_attributes: config.max_attributes,
            max_name_length: config.max_name_octets,
            max_text_length: config.max_text_octets,
        },
        max_ieds: config.max_ieds,
        max_substations: config.max_substations,
        max_connected_ap_references: config.max_connected_ap_references,
    };
    let summary = match validate(input, policy, limits) {
        Ok(summary) => summary,
        Err(error) => {
            // SAFETY: the checked caller contract provides one writable aligned result.
            unsafe { result.write(error_result(&error)) };
            return validation_status(&error);
        }
    };
    let (fingerprint, edition) = fingerprint_codes(summary.fingerprint);
    let summary_result = OpenIec61850SclValidationResult {
        fingerprint,
        edition,
        reserved_0: [0; 2],
        diagnostic: OPENIEC61850_SCL_DIAGNOSTIC_NONE,
        diagnostic_start: 0,
        diagnostic_end: 0,
        header_id_octets: summary.header_id.len(),
        ied_count: summary.ied_count,
        substation_count: summary.substation_count,
        connected_ap_count: summary.connected_ap_count,
    };
    if header_id_capacity < summary.header_id.len() {
        // SAFETY: the checked caller contract provides one writable aligned result.
        unsafe { result.write(summary_result) };
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if !summary.header_id.is_empty() {
        // SAFETY: capacity is sufficient and all overlap was rejected.
        unsafe {
            ptr::copy_nonoverlapping(
                summary.header_id.as_ptr(),
                header_id_output,
                summary.header_id.len(),
            );
        };
    }
    // SAFETY: the checked caller contract provides one writable aligned result.
    unsafe { result.write(summary_result) };
    OPENIEC61850_STATUS_OK
}

pub(super) fn compatibility_policy(kind: u8, edition: u8) -> Option<CompatibilityPolicy> {
    let edition = match edition {
        OPENIEC61850_SCL_EDITION_1 => SclEdition::Edition1,
        OPENIEC61850_SCL_EDITION_2_0 => SclEdition::Edition2_0,
        OPENIEC61850_SCL_EDITION_2_1 => SclEdition::Edition2_1,
        OPENIEC61850_SCL_EDITION_2_2 => SclEdition::Edition2_2,
        _ => return None,
    };
    match kind {
        OPENIEC61850_SCL_POLICY_EXACT => Some(CompatibilityPolicy::Exact(edition)),
        OPENIEC61850_SCL_POLICY_THROUGH => Some(CompatibilityPolicy::Through(edition)),
        _ => None,
    }
}

fn fingerprint_codes(fingerprint: SclFingerprint) -> (u8, u8) {
    match fingerprint {
        SclFingerprint::Edition1 => (
            OPENIEC61850_SCL_FINGERPRINT_EDITION_1,
            OPENIEC61850_SCL_EDITION_1,
        ),
        SclFingerprint::Edition2_0RevisionA => (
            OPENIEC61850_SCL_FINGERPRINT_EDITION_2_0_REVISION_A,
            OPENIEC61850_SCL_EDITION_2_0,
        ),
        SclFingerprint::Edition2_0 => (
            OPENIEC61850_SCL_FINGERPRINT_EDITION_2_0,
            OPENIEC61850_SCL_EDITION_2_0,
        ),
        SclFingerprint::Edition2_1 => (
            OPENIEC61850_SCL_FINGERPRINT_EDITION_2_1,
            OPENIEC61850_SCL_EDITION_2_1,
        ),
        SclFingerprint::Edition2_2 => (
            OPENIEC61850_SCL_FINGERPRINT_EDITION_2_2,
            OPENIEC61850_SCL_EDITION_2_2,
        ),
    }
}

pub(super) fn error_result(error: &ValidationError) -> OpenIec61850SclValidationResult {
    OpenIec61850SclValidationResult {
        fingerprint: 0,
        edition: 0,
        reserved_0: [0; 2],
        diagnostic: diagnostic_code(&error.kind),
        diagnostic_start: error.span.start,
        diagnostic_end: error.span.end,
        header_id_octets: 0,
        ied_count: 0,
        substation_count: 0,
        connected_ap_count: 0,
    }
}

fn diagnostic_code(kind: &ValidationErrorKind) -> u32 {
    if validation_is_cancelled(kind) {
        return 15;
    }
    if validation_is_resource_limit(kind) {
        return OPENIEC61850_SCL_DIAGNOSTIC_RESOURCE_LIMIT;
    }
    match kind {
        ValidationErrorKind::Version(_) => OPENIEC61850_SCL_DIAGNOSTIC_VERSION,
        ValidationErrorKind::Namespace(_) => OPENIEC61850_SCL_DIAGNOSTIC_NAMESPACE,
        ValidationErrorKind::IncompatibleEdition(_) => {
            OPENIEC61850_SCL_DIAGNOSTIC_INCOMPATIBLE_EDITION
        }
        ValidationErrorKind::InvalidRoot => OPENIEC61850_SCL_DIAGNOSTIC_INVALID_ROOT,
        ValidationErrorKind::MissingAttribute(_) => OPENIEC61850_SCL_DIAGNOSTIC_MISSING_ATTRIBUTE,
        ValidationErrorKind::EncodedAttribute(_) => OPENIEC61850_SCL_DIAGNOSTIC_ENCODED_ATTRIBUTE,
        ValidationErrorKind::MissingElement(_) => OPENIEC61850_SCL_DIAGNOSTIC_MISSING_ELEMENT,
        ValidationErrorKind::DuplicateElement(_) => OPENIEC61850_SCL_DIAGNOSTIC_DUPLICATE_ELEMENT,
        ValidationErrorKind::RootElementOrder => OPENIEC61850_SCL_DIAGNOSTIC_ROOT_ELEMENT_ORDER,
        ValidationErrorKind::UnexpectedRootElement(_) => {
            OPENIEC61850_SCL_DIAGNOSTIC_UNEXPECTED_ROOT_ELEMENT
        }
        ValidationErrorKind::UnexpectedRootText => OPENIEC61850_SCL_DIAGNOSTIC_UNEXPECTED_ROOT_TEXT,
        ValidationErrorKind::DuplicateKey { .. } => OPENIEC61850_SCL_DIAGNOSTIC_DUPLICATE_KEY,
        ValidationErrorKind::UnknownIedReference(_) => {
            OPENIEC61850_SCL_DIAGNOSTIC_UNKNOWN_IED_REFERENCE
        }
        ValidationErrorKind::ResourceLimitExceeded { .. } => {
            OPENIEC61850_SCL_DIAGNOSTIC_RESOURCE_LIMIT
        }
    }
}

pub(super) fn validation_status(error: &ValidationError) -> i32 {
    if validation_is_cancelled(&error.kind) {
        return crate::OPENIEC61850_STATUS_CANCELLED;
    }
    if validation_is_resource_limit(&error.kind) {
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    } else {
        OPENIEC61850_STATUS_MALFORMED_INPUT
    }
}

fn validation_is_resource_limit(kind: &ValidationErrorKind) -> bool {
    match kind {
        ValidationErrorKind::ResourceLimitExceeded { .. } => true,
        ValidationErrorKind::Namespace(error) => namespace_is_resource_limit(error),
        ValidationErrorKind::Version(VersionError::Namespace(error)) => {
            namespace_is_resource_limit(error)
        }
        _ => false,
    }
}

fn validation_is_cancelled(kind: &ValidationErrorKind) -> bool {
    matches!(
        kind,
        ValidationErrorKind::Namespace(NamespaceError::Cancelled)
            | ValidationErrorKind::Version(VersionError::Namespace(NamespaceError::Cancelled))
    )
}

pub(super) fn namespace_is_resource_limit(error: &NamespaceError) -> bool {
    matches!(
        error,
        NamespaceError::Xml(xml)
            if matches!(xml.kind, XmlErrorKind::ResourceLimitExceeded { .. })
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;

    const VALID: &[u8] = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="C" release="5"><Header id="station"/><IED name="IED1"/></SCL>"#;

    fn config() -> OpenIec61850SclConfig {
        OpenIec61850SclConfig {
            compatibility_policy: OPENIEC61850_SCL_POLICY_EXACT,
            edition: OPENIEC61850_SCL_EDITION_2_2,
            reserved_0: [0; 6],
            max_document_octets: 4096,
            max_depth: 16,
            max_attributes: 16,
            max_name_octets: 128,
            max_text_octets: 1024,
            max_ieds: 8,
            max_substations: 8,
            max_connected_ap_references: 8,
        }
    }

    #[test]
    fn reports_capacity_then_copies_header_id() {
        let mut short = [0x55; 2];
        let mut result = MaybeUninit::uninit();
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_scl_validate_core(
                    config(),
                    VALID.as_ptr(),
                    VALID.len(),
                    short.as_mut_ptr(),
                    short.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(short, [0x55; 2]);
        // SAFETY: buffer-too-small initializes the result.
        let summary = unsafe { result.assume_init() };
        assert_eq!(summary.header_id_octets, 7);
        assert_eq!(summary.ied_count, 1);
        assert_eq!(
            summary.fingerprint,
            OPENIEC61850_SCL_FINGERPRINT_EDITION_2_2
        );

        let mut header = [0; 7];
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_scl_validate_core(
                    config(),
                    VALID.as_ptr(),
                    VALID.len(),
                    header.as_mut_ptr(),
                    header.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_OK
        );
        assert_eq!(&header, b"station");
    }

    #[test]
    fn returns_diagnostic_and_rejects_overlap() {
        let invalid = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="C" release="5"><IED name="IED1"/></SCL>"#;
        let mut result = MaybeUninit::uninit();
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_scl_validate_core(
                    config(),
                    invalid.as_ptr(),
                    invalid.len(),
                    ptr::null_mut(),
                    0,
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_MALFORMED_INPUT
        );
        // SAFETY: classified validation failures initialize the result.
        assert_eq!(
            unsafe { result.assume_init() }.diagnostic,
            OPENIEC61850_SCL_DIAGNOSTIC_MISSING_ELEMENT
        );

        let mut limited = config();
        limited.max_document_octets = 1;
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_scl_validate_core(
                    limited,
                    VALID.as_ptr(),
                    VALID.len(),
                    ptr::null_mut(),
                    0,
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_RESOURCE_LIMIT
        );
        // SAFETY: classified validation failures initialize the result.
        assert_eq!(
            unsafe { result.assume_init() }.diagnostic,
            OPENIEC61850_SCL_DIAGNOSTIC_RESOURCE_LIMIT
        );

        let mut input = VALID.to_vec();
        // SAFETY: live input/output overlap is intentionally supplied for rejection.
        assert_eq!(
            unsafe {
                openiec61850_scl_validate_core(
                    config(),
                    input.as_ptr(),
                    input.len(),
                    input.as_mut_ptr(),
                    input.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
}
