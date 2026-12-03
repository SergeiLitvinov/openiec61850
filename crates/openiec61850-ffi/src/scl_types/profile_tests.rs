//! Explicit profile selection, retained policy and atomic native refusal/cancellation.
use super::*;
fn config() -> OpenIec61850SclTypesConfig {
    let base = super::config();
    OpenIec61850SclTypesConfig {
        core: crate::OpenIec61850SclConfig {
            edition: crate::OPENIEC61850_SCL_EDITION_2_1,
            ..base.core
        },
        document_kind: 2,
        ..base
    }
}
fn source(kind: &str, value: &str) -> String {
    include_str!("../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid")
        .replace("bType=\"BOOLEAN\"", &format!("bType=\"{kind}\""))
        .replace("<Val>false</Val>", &format!("<Val>{value}</Val>"))
}
#[test]
fn default_and_explicit_legacy_have_distinct_diagnostics_and_retained_profiles() {
    let source = source("INT128", "170141183460469231731687303715884105727");
    let mut model = ptr::null_mut();
    let mut result = OpenIec61850SclTypesResult::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create(
                config(),
                source.as_ptr(),
                source.len(),
                &raw mut model,
                &raw mut result,
            )
        },
        MALFORMED
    );
    assert!(model.is_null());
    assert_eq!(result.diagnostic, 210);
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_profile(
                config(),
                OPENIEC61850_SCL_TYPES_PROFILE_LEGACY_INT128,
                source.as_ptr(),
                source.len(),
                ptr::null(),
                &raw mut model,
                &raw mut result,
            )
        },
        OK
    );
    let mut profile = 99;
    assert_eq!(
        unsafe { openiec61850_scl_types_declaration_profile(model, &raw mut profile) },
        OK
    );
    assert_eq!(profile, OPENIEC61850_SCL_TYPES_PROFILE_LEGACY_INT128);
    let mut unchanged = model;
    result.diagnostic = 99;
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_profile(
                config(),
                77,
                source.as_ptr(),
                source.len(),
                ptr::null(),
                &raw mut unchanged,
                &raw mut result,
            )
        },
        INVALID
    );
    assert_eq!(unchanged, model);
    assert_eq!(result.diagnostic, 99);
    assert_eq!(
        unsafe { openiec61850_scl_types_declaration_profile(model, model.cast()) },
        INVALID
    );
    unsafe {
        openiec61850_scl_types_destroy(model);
    }
}
#[test]
fn unsupported_special_value_is_not_reported_as_a_valid_nonempty_string() {
    let source = source("PhyComAddr", "not-an-address");
    let mut model = ptr::null_mut();
    let mut result = OpenIec61850SclTypesResult::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_profile(
                config(),
                OPENIEC61850_SCL_TYPES_PROFILE_SUPPORTED,
                source.as_ptr(),
                source.len(),
                ptr::null(),
                &raw mut model,
                &raw mut result,
            )
        },
        MALFORMED
    );
    assert!(model.is_null());
    assert_eq!(result.diagnostic, 211);
    assert_eq!(
        &source.as_bytes()[result.source.offset..result.source.offset + result.source.length],
        b"not-an-address"
    );
}
#[test]
fn explicit_profile_preserves_shared_cancellation_without_publishing_handle() {
    let source = source("INT128", "0");
    let mut token = ptr::null_mut();
    let mut model = ptr::null_mut();
    let mut result = OpenIec61850SclTypesResult::default();
    unsafe {
        assert_eq!(crate::openiec61850_cancellation_create(&raw mut token), OK);
        assert_eq!(crate::openiec61850_cancellation_request(token), OK);
        assert_eq!(
            openiec61850_scl_types_create_profile(
                config(),
                OPENIEC61850_SCL_TYPES_PROFILE_LEGACY_INT128,
                source.as_ptr(),
                source.len(),
                token,
                &raw mut model,
                &raw mut result
            ),
            crate::OPENIEC61850_STATUS_CANCELLED
        );
        assert!(model.is_null());
        assert_eq!(result.diagnostic, 15);
        crate::openiec61850_cancellation_destroy(token);
    }
}

#[test]
fn inspection_retains_issues_without_promoting_their_paths_to_valid_declarations() {
    for (kind, value, diagnostic) in [("INT128", "0", 210), ("PhyComAddr", "unknown-format", 211)] {
        let source = source(kind, value);
        let mut model = ptr::null_mut();
        let mut result = OpenIec61850SclTypesResult::default();
        assert_eq!(
            unsafe {
                openiec61850_scl_types_create_inspection(
                    OpenIec61850SclInspectionConfig {
                        types: config(),
                        max_diagnostics: 32,
                        max_work: 10000,
                    },
                    source.as_ptr(),
                    source.len(),
                    ptr::null(),
                    &raw mut model,
                    &raw mut result,
                )
            },
            OK
        );
        let mut issue = OpenIec61850SclTypeDiagnostic::default();
        assert_eq!(
            unsafe { openiec61850_scl_types_diagnostic(model, 0, &raw mut issue) },
            OK
        );
        assert_eq!(issue.diagnostic, diagnostic);
        let components = ["Mod", "stVal"].map(|name| OpenIec61850SclPathComponent {
            name: crate::OpenIec61850Bytes {
                data: name.as_ptr(),
                length: name.len(),
            },
            index: 0,
            has_index: 0,
        });
        let mut resolved = OpenIec61850SclPathResult::default();
        assert_eq!(
            unsafe {
                openiec61850_scl_types_resolve_with_fc(
                    model,
                    0,
                    components.as_ptr(),
                    components.len(),
                    crate::OpenIec61850Bytes {
                        data: b"ST".as_ptr(),
                        length: 2,
                    },
                    &raw mut resolved,
                )
            },
            MALFORMED
        );
        assert_eq!(resolved.diagnostic, 10);
        let mut declaration_profile = 99;
        assert_eq!(
            unsafe {
                openiec61850_scl_types_declaration_profile(model, &raw mut declaration_profile)
            },
            OK
        );
        assert_eq!(
            declaration_profile,
            OPENIEC61850_SCL_TYPES_PROFILE_SUPPORTED
        );
        unsafe {
            openiec61850_scl_types_destroy(model);
        }
    }
}
