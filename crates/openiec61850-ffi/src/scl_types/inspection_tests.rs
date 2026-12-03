//! Permissive declarations never imply full validity or fabricated successful paths.
use super::*;
fn xml(extra: &str) -> String {
    format!(
        r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="inspection"/><DataTypeTemplates>
<LNodeType id="LN" lnClass="LLN0"><DO name="Mod" type="good"/></LNodeType>
<DOType id="good" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"/><DA name="arr" bType="Struct" type="detail" count="2" fc="MX"/><DA name="mode" bType="Enum" type="enum" fc="ST"/></DOType>
<DAType id="detail"><BDA name="value" bType="INT32" count="3"/></DAType><EnumType id="enum"><EnumVal ord="1">one</EnumVal></EnumType>{extra}</DataTypeTemplates></SCL>"#
    )
}
fn inspect(input: &str) -> *mut OpenIec61850SclTypes {
    let mut output = ptr::null_mut();
    let mut result = OpenIec61850SclTypesResult::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_inspection(
                OpenIec61850SclInspectionConfig {
                    types: config(),
                    max_diagnostics: 32,
                    max_work: 10000,
                },
                input.as_ptr(),
                input.len(),
                ptr::null(),
                &raw mut output,
                &raw mut result,
            )
        },
        OK
    );
    assert!(!output.is_null());
    output
}
fn path(
    handle: *const OpenIec61850SclTypes,
    names: &[(&str, Option<u32>)],
    fc: &str,
) -> (i32, OpenIec61850SclPathResult) {
    let components: Vec<_> = names
        .iter()
        .map(|(name, index)| OpenIec61850SclPathComponent {
            name: crate::OpenIec61850Bytes {
                data: name.as_ptr(),
                length: name.len(),
            },
            index: index.unwrap_or(0),
            has_index: u32::from(index.is_some()),
        })
        .collect();
    let mut result = OpenIec61850SclPathResult::default();
    let status = unsafe {
        openiec61850_scl_types_resolve_with_fc(
            handle,
            0,
            components.as_ptr(),
            components.len(),
            crate::OpenIec61850Bytes {
                data: fc.as_ptr(),
                length: fc.len(),
            },
            &raw mut result,
        )
    };
    (status, result)
}
#[test]
fn lookup_by_label_handles_numeric_empty_and_non_ascii_text() {
    let source = xml(r#"<EnumType id="other"><EnumVal ord="1">absent here</EnumVal></EnumType>"#)
        .replace(
            ">one</EnumVal>",
            ">+001</EnumVal><EnumVal ord=\"-3\"></EnumVal><EnumVal ord=\"9\">фаза А</EnumVal>",
        );
    let handle = inspect(&source);
    // SAFETY: handle is live throughout; input spans and result are disjoint and valid.
    unsafe {
        let catalog = (*handle)
            .rows
            .iter()
            .position(|r| r.node.kind == 4)
            .unwrap();
        for (bytes, expected, status) in [
            (b" \t+001\r".as_slice(), catalog + 1, OK),
            (b"1", usize::MAX, OK),
            (b"", catalog + 2, OK),
            ("фаза А".as_bytes(), catalog + 3, OK),
            (b"absent here", usize::MAX, OK),
            (&[0xff], 42, INVALID),
        ] {
            let label = crate::OpenIec61850Bytes {
                data: if bytes.is_empty() {
                    ptr::null()
                } else {
                    bytes.as_ptr()
                },
                length: bytes.len(),
            };
            let mut index = 42;
            assert_eq!(
                openiec61850_scl_types_enum_by_label(handle, catalog, label, &raw mut index),
                status
            );
            assert_eq!(index, expected);
        }
        openiec61850_scl_types_destroy(handle);
    }
}

#[test]
fn ordinal_lookup_stays_within_selected_catalog_and_refuses_ambiguous_values() {
    for (extra, status) in [
        (r#"<EnumVal ord="-1">negative</EnumVal>"#, OK),
        (r#"<EnumVal ord="1">duplicate</EnumVal>"#, MALFORMED),
    ] {
        let source = xml(r#"<EnumType id="other"><EnumVal ord="2">two</EnumVal></EnumType>"#)
            .replace("one</EnumVal>", &format!("one</EnumVal>{extra}"));
        let handle = inspect(&source);
        // SAFETY: exclusively owned handle, retained until both lookups complete.
        unsafe {
            let catalog = (*handle)
                .rows
                .iter()
                .position(|r| r.node.kind == 4)
                .unwrap();
            let mut index = 42;
            assert_eq!(
                openiec61850_scl_types_enum_by_ordinal(handle, catalog, 1, &raw mut index),
                status
            );
            if status == OK {
                assert_eq!(index, catalog + 1);
                assert_eq!(
                    openiec61850_scl_types_enum_by_ordinal(handle, catalog, 2, &raw mut index),
                    OK
                );
                assert_eq!(index, usize::MAX);
                (*handle).maximum_work = 1;
                assert_eq!(
                    openiec61850_scl_types_enum_by_ordinal(handle, catalog, 1, &raw mut index),
                    LIMIT
                );
                assert_eq!(index, usize::MAX);
            } else {
                assert_eq!(index, 42);
            }
            openiec61850_scl_types_destroy(handle);
        }
    }
}

#[test]
fn invalid_unused_templates_keep_proven_paths_diagnostics_sources_and_owned_metadata() {
    let mut input = xml(
        r#"<DOType id="unused" cdc="SPS"><DA name="bad" bType="VendorUnknown" fc="ST"/><DA name="missing" bType="Struct" type="absent" fc="ST"/></DOType>"#,
    );
    let mut strict = ptr::null_mut();
    let mut result = OpenIec61850SclTypesResult::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create(
                config(),
                input.as_ptr(),
                input.len(),
                &raw mut strict,
                &raw mut result,
            )
        },
        MALFORMED
    );
    assert!(strict.is_null());
    let handle = inspect(&input);
    let original = input.clone();
    input.clear();
    drop(input);
    let mut info = OpenIec61850SclInspectionInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_types_inspection_info(handle, &raw mut info) },
        OK
    );
    assert_eq!(info.profile, 1);
    assert!(info.diagnostics >= 2);
    let (status, path) = path(handle, &[("Mod", None), ("stVal", None)], "ST");
    assert_eq!(status, OK);
    let mut source = OpenIec61850SclTypeDiagnostic::default();
    assert_eq!(
        unsafe { openiec61850_scl_types_node_diagnostic(handle, path.node_index, &raw mut source) },
        OK
    );
    assert_eq!(source.has_source, 1);
    assert_eq!(source.diagnostic, 0);
    assert!(
        original[source.source.offset..source.source.offset + source.source.length]
            .starts_with("<DA name=\"stVal\"")
    );
    let mut codes = Vec::new();
    for index in 0..info.diagnostics {
        let mut diagnostic = OpenIec61850SclTypeDiagnostic::default();
        assert_eq!(
            unsafe { openiec61850_scl_types_diagnostic(handle, index, &raw mut diagnostic) },
            OK
        );
        assert_eq!(diagnostic.has_source, 1);
        codes.push(diagnostic.diagnostic);
    }
    assert!(codes.contains(&203));
    assert!(codes.contains(&206));
    unsafe {
        openiec61850_scl_types_destroy(handle);
    }
}
#[test]
fn inspection_arrays_struct_enum_and_exact_inherited_fc_refuse_unsupported_paths() {
    let handle = inspect(&xml(""));
    for (names, fc, expected) in [
        (vec![("Mod", None), ("stVal", None)], "ST", 0),
        (vec![("Mod", None), ("stVal", None)], "MX", 9),
        (
            vec![("Mod", None), ("arr", None), ("value", Some(1))],
            "MX",
            4,
        ),
        (
            vec![("Mod", None), ("arr", Some(1)), ("value", Some(2))],
            "MX",
            0,
        ),
        (
            vec![("Mod", None), ("arr", Some(2)), ("value", Some(1))],
            "MX",
            3,
        ),
        (
            vec![("Mod", None), ("arr", Some(0)), ("value", None)],
            "MX",
            0,
        ),
        (vec![("Mod", None), ("mode", None)], "ST", 0),
        (vec![("Mod", None), ("stVal", Some(0))], "ST", 2),
    ] {
        let (status, result) = path(handle, &names, fc);
        assert_eq!(result.diagnostic, expected);
        assert_eq!(status, if expected == 0 { OK } else { MALFORMED });
        if expected != 0 {
            assert_eq!(result.node_index, usize::MAX);
        }
    }
    unsafe {
        openiec61850_scl_types_destroy(handle);
    }
}
#[test]
fn ambiguous_references_cycles_invalid_fc_and_missing_declarations_never_fabricate_types() {
    for (extra, expected) in [
        (
            r#"<DAType id="detail"><BDA name="value" bType="INT32"/></DAType>"#,
            7,
        ),
        ("", 0),
    ] {
        let handle = inspect(&xml(extra));
        let (_, result) = path(
            handle,
            &[("Mod", None), ("arr", Some(0)), ("value", Some(0))],
            "MX",
        );
        assert_eq!(result.diagnostic, expected);
        unsafe {
            openiec61850_scl_types_destroy(handle);
        }
    }
    let cyclic = xml("").replace(
        r#"<BDA name="value" bType="INT32" count="3"/>"#,
        r#"<BDA name="value" bType="Struct" type="detail"/>"#,
    );
    let handle = inspect(&cyclic);
    assert_eq!(
        path(handle, &[("Mod", None), ("arr", Some(0))], "MX")
            .1
            .diagnostic,
        8
    );
    unsafe {
        openiec61850_scl_types_destroy(handle);
    }
    let missing = xml("").replace(r#"type="detail" count="2""#, r#"type="absent" count="2""#);
    let handle = inspect(&missing);
    assert_eq!(
        path(handle, &[("Mod", None), ("arr", Some(0))], "MX")
            .1
            .diagnostic,
        6
    );
    assert_eq!(path(handle, &[("Mod", None), ("stVal", None)], "ST").0, OK);
    unsafe {
        openiec61850_scl_types_destroy(handle);
    }
    let invalid = xml("").replace(r#"fc="ST""#, r#"fc="ZZ""#);
    let handle = inspect(&invalid);
    assert_eq!(
        path(handle, &[("Mod", None), ("stVal", None)], "ST")
            .1
            .diagnostic,
        9
    );
    unsafe {
        openiec61850_scl_types_destroy(handle);
    }
    let absent = xml("").replace(
        r#"<DA name="stVal" bType="BOOLEAN" fc="ST"/>"#,
        r#"<DA name="stVal" fc="ST"/>"#,
    );
    let handle = inspect(&absent);
    assert_eq!(
        path(handle, &[("Mod", None), ("stVal", None)], "ST")
            .1
            .diagnostic,
        1
    );
    assert_eq!(path(handle, &[("Mod", None), ("mode", None)], "ST").0, OK);
    unsafe {
        openiec61850_scl_types_destroy(handle);
    }
}
#[test]
fn malformed_cancelled_resource_and_alias_refusals_publish_no_inspection_handle() {
    let input = xml("");
    let cfg = OpenIec61850SclInspectionConfig {
        types: config(),
        max_diagnostics: 32,
        max_work: 10000,
    };
    let mut result = OpenIec61850SclTypesResult::default();
    let mut handle = ptr::null_mut();
    for (source, cfg, expected) in [
        (input[..input.len() - 2].to_owned(), cfg, MALFORMED),
        (
            input.clone(),
            OpenIec61850SclInspectionConfig { max_work: 1, ..cfg },
            LIMIT,
        ),
        (
            xml(
                r#"<DOType id="bad" cdc="SPS"><DA name="a" bType="Unknown" fc="ST"/><DA name="b" bType="Unknown" fc="ST"/></DOType>"#,
            ),
            OpenIec61850SclInspectionConfig {
                max_diagnostics: 1,
                ..cfg
            },
            LIMIT,
        ),
    ] {
        assert_eq!(
            unsafe {
                openiec61850_scl_types_create_inspection(
                    cfg,
                    source.as_ptr(),
                    source.len(),
                    ptr::null(),
                    &raw mut handle,
                    &raw mut result,
                )
            },
            expected
        );
        assert!(handle.is_null());
    }
    let mut token = ptr::null_mut();
    unsafe {
        assert_eq!(crate::openiec61850_cancellation_create(&raw mut token), OK);
        assert_eq!(crate::openiec61850_cancellation_request(token), OK);
    }
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_inspection(
                cfg,
                input.as_ptr(),
                input.len(),
                token,
                &raw mut handle,
                &raw mut result,
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert!(handle.is_null());
    unsafe {
        crate::openiec61850_cancellation_destroy(token);
    }
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create_inspection(
                cfg,
                input.as_ptr(),
                input.len(),
                ptr::null(),
                &raw mut handle,
                ptr::from_mut(&mut handle).cast(),
            )
        },
        INVALID
    );
    assert!(handle.is_null());
}
