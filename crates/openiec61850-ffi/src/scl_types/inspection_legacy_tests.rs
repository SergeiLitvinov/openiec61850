//! Explicit unverified root evidence and the original native nested/FC/whole-object resolver.
use super::*;
use crate::{
    OpenIec61850Bytes, OpenIec61850SclInspectionSource,
    openiec61850_scl_types_create_inspection_profile, openiec61850_scl_types_inspection_source,
    openiec61850_scl_types_inspection_source_text,
};
const SOURCE: &[u8] =
    include_bytes!("../../../openiec61850-scl/tests/fixtures/v1/legacy_templates.xml");
#[test]
fn omitted_duplicate_ids_keep_native_diagnostics_and_cannot_publish_unique_references() {
    for declarations in [
        "<DOType id='T'/><DOType id='T'/>",
        "<DOType id='T' cdc='SPS'><DA name='stVal' bType='BOOLEAN' fc='ST'/></DOType><DOType id='T'/>",
        "<DOType id='T'/><DOType id='T' cdc='SPS'><DA name='stVal' bType='BOOLEAN' fc='ST'/></DOType>",
    ] {
        let source = format!(
            "<SCL><DataTypeTemplates><LNodeType id='LN' lnClass='LLN0'><DO name='ambiguous' type='T'/><DO name='good' type='G'/></LNodeType>{declarations}<DOType id='G' cdc='SPS'><DA name='stVal' bType='BOOLEAN' fc='ST'/></DOType></DataTypeTemplates></SCL>"
        );
        let handle = create(source.as_bytes());
        let model = unsafe { &*handle };
        let duplicates: Vec<_> = model
            .diagnostics
            .iter()
            .filter(|value| value.diagnostic == 202)
            .collect();
        assert_eq!(duplicates.len(), 1);
        let second = source.match_indices("<DOType id='T'").nth(1).unwrap().0;
        assert_eq!(duplicates[0].source.offset, second);
        if !declarations.contains("cdc=") {
            assert_eq!(duplicates[0].node_index, usize::MAX);
        }
        let reference = model
            .rows
            .iter()
            .find(|row| row.node.kind == 5 && row.fields[0] == "ambiguous")
            .unwrap();
        assert_eq!(reference.node.reference, usize::MAX);
        let (status, path) = resolve(handle, &[("ambiguous", None), ("stVal", None)], Some("ST"));
        assert_eq!(status, MALFORMED);
        assert_eq!(
            path.diagnostic,
            if declarations.contains("cdc=") { 7 } else { 6 }
        );
        assert_eq!(
            resolve(handle, &[("good", None), ("stVal", None)], Some("ST")).0,
            OK
        );
        unsafe {
            openiec61850_scl_types_destroy(handle);
        }
    }
}
fn legacy_config() -> OpenIec61850SclInspectionConfig {
    let mut types = config();
    types.core.edition = 0;
    types.core.compatibility_policy = 0;
    types.document_kind = 0;
    OpenIec61850SclInspectionConfig {
        types,
        max_diagnostics: 64,
        max_work: 100_000,
    }
}
fn create(source: &[u8]) -> *mut OpenIec61850SclTypes {
    let mut out = ptr::null_mut();
    let mut info = OpenIec61850SclTypesResult::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_inspection_profile(
                legacy_config(),
                1,
                source.as_ptr(),
                source.len(),
                ptr::null(),
                &raw mut out,
                &raw mut info,
            )
        },
        OK,
        "{info:?}"
    );
    out
}
fn resolve(
    model: *const OpenIec61850SclTypes,
    names: &[(&str, Option<u32>)],
    fc: Option<&str>,
) -> (i32, OpenIec61850SclPathResult) {
    let path: Vec<_> = names
        .iter()
        .map(|(name, index)| path_component(name, *index))
        .collect();
    let mut result = OpenIec61850SclPathResult::default();
    let status = unsafe {
        match fc {
            Some(fc) => openiec61850_scl_types_resolve_with_fc(
                model,
                0,
                path.as_ptr(),
                path.len(),
                OpenIec61850Bytes {
                    data: fc.as_ptr(),
                    length: fc.len(),
                },
                &raw mut result,
            ),
            None => {
                openiec61850_scl_types_resolve(model, 0, path.as_ptr(), path.len(), &raw mut result)
            }
        }
    };
    (status, result)
}
#[test]
fn legacy_native_provenance_is_owned_unknown_and_never_a_strict_source() {
    let mut source = SOURCE.to_vec();
    let model = create(&source);
    source.fill(0);
    drop(source);
    let mut source = OpenIec61850SclInspectionSource::default();
    assert_eq!(
        unsafe { openiec61850_scl_types_inspection_source(model, &raw mut source) },
        OK
    );
    assert_eq!((source.profile, source.edition, source.flags), (1, 0, 15));
    assert!(SOURCE[source.source.offset..].starts_with(b"<SCL "));
    let mut inspection = OpenIec61850SclInspectionInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_types_inspection_info(model, &raw mut inspection) },
        OK
    );
    assert_eq!(inspection.profile, 1);
    assert_eq!(inspection.diagnostics, 1);
    let mut diagnostic = OpenIec61850SclTypeDiagnostic::default();
    assert_eq!(
        unsafe { openiec61850_scl_types_diagnostic(model, 0, &raw mut diagnostic) },
        OK
    );
    assert_eq!(diagnostic.diagnostic, 212);
    assert_eq!(diagnostic.node_index, usize::MAX);
    assert_eq!(diagnostic.source, source.source);
    let mut text = [0xa5; 32];
    let mut required = 99;
    assert_eq!(
        unsafe {
            openiec61850_scl_types_inspection_source_text(
                model,
                1,
                text.as_mut_ptr(),
                1,
                &raw mut required,
            )
        },
        SMALL
    );
    assert_eq!(required, 13);
    assert_eq!(text, [0xa5; 32]);
    assert_eq!(
        unsafe {
            openiec61850_scl_types_inspection_source_text(
                model,
                3,
                text.as_mut_ptr(),
                32,
                &raw mut required,
            )
        },
        OK
    );
    assert_eq!(&text[..required], b"Z&amp;1");
    assert_eq!(
        unsafe {
            openiec61850_scl_types_inspection_source_text(
                model,
                2,
                ptr::null_mut(),
                0,
                &raw mut required,
            )
        },
        OK
    );
    assert_eq!(required, 0);
    let saved = source;
    assert_eq!(
        unsafe { openiec61850_scl_types_inspection_source(model, model.cast()) },
        INVALID
    );
    assert_eq!(source, saved);
    unsafe {
        openiec61850_scl_types_destroy(model);
    }
}
#[test]
fn legacy_nested_arrays_fc_whole_object_and_refusals_use_the_original_resolver() {
    let model = create(SOURCE);
    for (path, fc) in [
        (vec![("Mod", None)], None),
        (vec![("Mod", None), ("measurements", None)], Some("MX")),
        (
            vec![
                ("Mod", None),
                ("child", Some(1)),
                ("magnitude", None),
                ("more", Some(2)),
                ("flag", None),
            ],
            Some("MX"),
        ),
    ] {
        let (status, result) = resolve(model, &path, fc);
        assert_eq!(status, OK, "{path:?}: {result:?}");
        assert_eq!(result.diagnostic, 0);
    }
    for (path, fc, diagnostic) in [
        // Whole DO has no single owning DA/FC; do not fabricate one for this API.
        (vec![("Mod", None)], Some("ST"), 9),
        (
            vec![("Mod", None), ("child", None), ("magnitude", None)],
            Some("MX"),
            4,
        ),
        (vec![("Mod", None), ("child", Some(2))], None, 3),
        (vec![("Mod", None), ("stVal", Some(0))], Some("ST"), 2),
        (vec![("Mod", None), ("measurements", None)], Some("ST"), 9),
        (vec![("hidden", None)], None, 1),
    ] {
        let (status, result) = resolve(model, &path, fc);
        assert_eq!(status, MALFORMED);
        assert_eq!(result.diagnostic, diagnostic);
    }
    let mut source = OpenIec61850SclInspectionSource::default();
    assert_eq!(
        unsafe { openiec61850_scl_types_inspection_source(model, &raw mut source) },
        OK
    );
    assert_eq!(source.edition, 0);
    unsafe {
        openiec61850_scl_types_destroy(model);
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Retain one original inspection handle across strict/profile/argument/token/quota refusal checks"
)]
fn existing_strict_profiles_unknown_arguments_cancellation_and_limits_preserve_outputs() {
    let model = create(SOURCE);
    let mut out = model;
    let mut result = OpenIec61850SclTypesResult::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create(
                config(),
                SOURCE.as_ptr(),
                SOURCE.len(),
                &raw mut out,
                &raw mut result,
            )
        },
        MALFORMED
    );
    assert_eq!(out, model);
    let mut strict_inspection = legacy_config();
    strict_inspection.types = config();
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_inspection(
                strict_inspection,
                SOURCE.as_ptr(),
                SOURCE.len(),
                ptr::null(),
                &raw mut out,
                &raw mut result,
            )
        },
        MALFORMED
    );
    assert_eq!(out, model);
    let saved = result;
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_inspection_profile(
                legacy_config(),
                99,
                SOURCE.as_ptr(),
                SOURCE.len(),
                ptr::null(),
                &raw mut out,
                &raw mut result,
            )
        },
        INVALID
    );
    assert_eq!(result, saved);
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_inspection_profile(
                strict_inspection,
                1,
                SOURCE.as_ptr(),
                SOURCE.len(),
                ptr::null(),
                &raw mut out,
                &raw mut result,
            )
        },
        INVALID
    );
    assert_eq!(out, model);
    let mut token = ptr::null_mut();
    unsafe {
        assert_eq!(crate::openiec61850_cancellation_create(&raw mut token), OK);
        assert_eq!(crate::openiec61850_cancellation_request(token), OK);
    }
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_inspection_profile(
                legacy_config(),
                1,
                SOURCE.as_ptr(),
                SOURCE.len(),
                token,
                &raw mut out,
                &raw mut result,
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(out, model);
    let mut limit = legacy_config();
    limit.max_work = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_inspection_profile(
                limit,
                1,
                SOURCE.as_ptr(),
                SOURCE.len(),
                ptr::null(),
                &raw mut out,
                &raw mut result,
            )
        },
        LIMIT
    );
    assert_eq!(out, model);
    unsafe {
        crate::openiec61850_cancellation_destroy(token);
        openiec61850_scl_types_destroy(model);
    }
}
