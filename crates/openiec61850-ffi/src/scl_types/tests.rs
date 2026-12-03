use super::*;
#[path = "inspection_tests.rs"]
mod inspection_cases;
#[path = "inspection_legacy_tests.rs"]
mod legacy_cases;
#[path = "profile_tests.rs"]
mod profile_cases;

#[test]
fn template_diagnostics_copy_the_offending_element_span() {
    let original = String::from_utf8(document()).unwrap();
    let source = original.replace("<Val>two</Val>", "<Val sGroup=\"3\">invalid</Val>");
    let mut model = ptr::null_mut();
    let mut result = OpenIec61850SclTypesResult::default();
    // SAFETY: stable input and disjoint aligned outputs.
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
    assert_eq!(result.diagnostic, 208);
    let tag = "invalid";
    assert_eq!(
        result.source,
        OpenIec61850FrameSpan {
            offset: source.find(tag).unwrap(),
            length: tag.len()
        }
    );
}
use openiec61850_scl::model::DocumentKind;

#[test]
fn types_use_shared_permanent_cancellation_token() {
    let input = document();
    let mut token = ptr::null_mut();
    let mut model = ptr::null_mut();
    let mut result = OpenIec61850SclTypesResult::default();
    // SAFETY: disjoint writable storage and live handles; no concurrent destruction.
    unsafe {
        assert_eq!(crate::openiec61850_cancellation_create(&raw mut token), OK);
        assert_eq!(
            openiec61850_scl_types_create_cancellable(
                config(),
                input.as_ptr(),
                input.len(),
                token,
                &raw mut model,
                &raw mut result
            ),
            OK
        );
        openiec61850_scl_types_destroy(model);
        model = ptr::null_mut();
        assert_eq!(crate::openiec61850_cancellation_request(token), OK);
        assert_eq!(
            openiec61850_scl_types_create_cancellable(
                config(),
                input.as_ptr(),
                input.len(),
                token,
                &raw mut model,
                &raw mut result
            ),
            crate::OPENIEC61850_STATUS_CANCELLED
        );
        assert!(model.is_null());
        assert_eq!(result.diagnostic, 15);
        assert_eq!(result.node_count, 0);
        // Intentional token/output alias is rejected before dereferencing or writing the token.
        assert_eq!(
            openiec61850_scl_types_create_cancellable(
                config(),
                input.as_ptr(),
                input.len(),
                token,
                token.cast(),
                &raw mut result
            ),
            INVALID
        );
        crate::openiec61850_cancellation_destroy(token);
    }
}

#[test]
fn conversion_can_cancel_during_rows_and_reference_indexing() {
    let input = document();
    let model = type_model::generate(
        &input,
        DocumentKind::Icd,
        openiec61850_scl::version::CompatibilityPolicy::Exact(
            openiec61850_scl::version::SclEdition::Edition2_0,
        ),
        TypeModelLimits::default(),
    )
    .unwrap();
    let mut total = 0;
    assert!(
        flatten(model.clone(), &mut || {
            total += 1;
            false
        })
        .is_some()
    );
    assert!(total >= 30);
    for stop in 0..total {
        let mut calls = 0;
        assert!(
            flatten(model.clone(), &mut || {
                let cancel = calls == stop;
                calls += 1;
                cancel
            })
            .is_none()
        );
        assert_eq!(calls, stop + 1);
    }
}

fn path_component(name: &str, index: Option<u32>) -> OpenIec61850SclPathComponent {
    OpenIec61850SclPathComponent {
        name: crate::OpenIec61850Bytes {
            data: name.as_ptr(),
            length: name.len(),
        },
        index: index.unwrap_or(0),
        has_index: u32::from(index.is_some()),
    }
}

#[test]
fn resolves_nested_arrays_and_fc_without_recursive_expansion() {
    let input = document();
    let mut model = ptr::null_mut();
    let mut created = OpenIec61850SclTypesResult::default();
    // SAFETY: disjoint valid storage.
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create(
                config(),
                input.as_ptr(),
                input.len(),
                &raw mut model,
                &raw mut created,
            )
        },
        OK
    );
    for (names, expected_node, expected_fc, selected) in [
        (vec![("Pos", None)], 1, usize::MAX, None),
        (vec![("Pos", None), ("stVal", None)], 3, 3, None),
        (vec![("Pos", None), ("detail", None)], 7, 7, None),
        (vec![("Pos", None), ("detail", Some(1))], 7, 7, Some(1)),
        (
            vec![
                ("Pos", None),
                ("child", Some(2)),
                ("detail", Some(0)),
                ("inner", None),
                ("mode", None),
            ],
            9,
            7,
            None,
        ),
    ] {
        let path: Vec<_> = names.iter().map(|(n, i)| path_component(n, *i)).collect();
        let mut result = OpenIec61850SclPathResult::default();
        // SAFETY: stable name strings and separate aligned output.
        assert_eq!(
            unsafe {
                openiec61850_scl_types_resolve(model, 0, path.as_ptr(), path.len(), &raw mut result)
            },
            OK
        );
        assert_eq!(
            (result.node_index, result.fc_node_index),
            (expected_node, expected_fc)
        );
        assert_eq!(result.failed_component, usize::MAX);
        assert_eq!(
            (result.index, result.has_index),
            (selected.unwrap_or(0), u32::from(selected.is_some()))
        );
    }
    for (names, code, position) in [
        (vec![("unknown", None)], 1, 0),
        (vec![("Pos", Some(0))], 2, 0),
        (vec![("Pos", None), ("detail", Some(2))], 3, 1),
        (vec![("Pos", None), ("detail", None), ("mode", None)], 4, 1),
        (vec![("Pos", None), ("stVal", None), ("x", None)], 5, 1),
        (
            vec![
                ("Pos", None),
                ("detail", Some(0)),
                ("mode", None),
                ("two", None),
            ],
            5,
            2,
        ),
    ] {
        let path: Vec<_> = names.iter().map(|(n, i)| path_component(n, *i)).collect();
        let mut result = OpenIec61850SclPathResult::default();
        // SAFETY: valid immutable input and disjoint output.
        assert_eq!(
            unsafe {
                openiec61850_scl_types_resolve(model, 0, path.as_ptr(), path.len(), &raw mut result)
            },
            MALFORMED
        );
        assert_eq!(
            (result.diagnostic, result.failed_component),
            (code, position)
        );
        assert_eq!(
            (result.node_index, result.fc_node_index),
            (usize::MAX, usize::MAX)
        );
    }
    // SAFETY: exclusive ownership with no active users.
    unsafe { openiec61850_scl_types_destroy(model) };
}

#[test]
fn path_limits_invalid_names_and_nested_alias_are_atomic() {
    let input = document();
    let mut model = ptr::null_mut();
    let mut created = OpenIec61850SclTypesResult::default();
    // SAFETY: readable input and disjoint outputs.
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create(
                config(),
                input.as_ptr(),
                input.len(),
                &raw mut model,
                &raw mut created,
            )
        },
        OK
    );
    let mut path = vec![path_component("Pos", None)];
    path.extend((0..63).map(|_| path_component("child", Some(0))));
    let mut result = OpenIec61850SclPathResult::default();
    // SAFETY: valid bounded path through a cyclic type reference.
    assert_eq!(
        unsafe {
            openiec61850_scl_types_resolve(model, 0, path.as_ptr(), path.len(), &raw mut result)
        },
        OK
    );
    let sentinel = result;
    path.push(path_component("child", Some(0)));
    // SAFETY: valid memory, excessive component count rejected.
    assert_eq!(
        unsafe {
            openiec61850_scl_types_resolve(model, 0, path.as_ptr(), path.len(), &raw mut result)
        },
        LIMIT
    );
    assert_eq!(result, sentinel);
    let large = "x".repeat(4097);
    let bad_utf8 = [0xff];
    for (component, expected) in [
        (path_component("", None), INVALID),
        (path_component(&large, None), LIMIT),
        (
            OpenIec61850SclPathComponent {
                has_index: 2,
                ..path_component("Pos", None)
            },
            INVALID,
        ),
        (
            OpenIec61850SclPathComponent {
                index: 1,
                ..path_component("Pos", None)
            },
            INVALID,
        ),
        (
            OpenIec61850SclPathComponent {
                name: crate::OpenIec61850Bytes {
                    data: bad_utf8.as_ptr(),
                    length: 1,
                },
                ..path_component("Pos", None)
            },
            INVALID,
        ),
    ] {
        // SAFETY: valid extents; content validation must precede writes.
        assert_eq!(
            unsafe {
                openiec61850_scl_types_resolve(model, 0, &raw const component, 1, &raw mut result)
            },
            expected
        );
        assert_eq!(result, sentinel);
    }
    let output = &raw mut result;
    let aliased = OpenIec61850SclPathComponent {
        name: crate::OpenIec61850Bytes {
            data: output.cast(),
            length: 1,
        },
        ..path_component("Pos", None)
    };
    // SAFETY: deliberately aliased readable allocation is rejected before references/writes.
    assert_eq!(
        unsafe { openiec61850_scl_types_resolve(model, 0, &raw const aliased, 1, output) },
        INVALID
    );
    assert_eq!(result, sentinel);
    // SAFETY: valid storage, invalid starting kind.
    assert_eq!(
        unsafe { openiec61850_scl_types_resolve(model, 2, path.as_ptr(), 1, output) },
        INVALID
    );
    assert_eq!(result, sentinel);
    // SAFETY: exclusive ownership returned once.
    unsafe { openiec61850_scl_types_destroy(model) };
}

fn config() -> OpenIec61850SclTypesConfig {
    OpenIec61850SclTypesConfig {
        core: OpenIec61850SclConfig {
            compatibility_policy: 0,
            edition: 2,
            reserved_0: [0; 6],
            max_document_octets: 8192,
            max_depth: 16,
            max_attributes: 16,
            max_name_octets: 128,
            max_text_octets: 1024,
            max_ieds: 8,
            max_substations: 8,
            max_connected_ap_references: 8,
        },
        document_kind: 1,
        max_array_count: 8,
        max_types_per_kind: 8,
        max_members: 32,
        max_initial_values: 8,
    }
}
fn document() -> Vec<u8> {
    br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="types"/><DataTypeTemplates><LNodeType id="LN" lnClass="XCBR"><DO name="Pos" type="T" transient="true"/></LNodeType><DOType id="T" cdc="DPS"><DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true" qchg="true" dupd="true" valKind="Conf" valImport="true"><Val>true</Val><Val sGroup="2">false</Val></DA><SDO name="child" type="T" count="3"/><DA name="detail" bType="Struct" type="T" fc="DC" count="2"/></DOType><DAType id="T"><BDA name="mode" bType="Enum" type="T"><Val>two</Val></BDA><BDA name="inner" bType="Struct" type="T"/></DAType><EnumType id="T"><EnumVal ord="-1">one</EnumVal><EnumVal ord="2">two</EnumVal></EnumType></DataTypeTemplates></SCL>"#.to_vec()
}

#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn preserves_types_links_arrays_flags_values_and_ownership() {
    let mut input = document();
    let mut model = ptr::null_mut();
    let mut result = OpenIec61850SclTypesResult::default();
    // SAFETY: readable input and disjoint writable outputs.
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create(
                config(),
                input.as_ptr(),
                input.len(),
                &raw mut model,
                &raw mut result,
            )
        },
        OK
    );
    assert_eq!(result.node_count, 15);
    input.fill(0);
    drop(input);
    let mut nodes = Vec::new();
    let mut strings = Vec::new();
    for i in 0..result.node_count {
        let mut node = OpenIec61850SclTypeNode::default();
        let mut bytes = [0xaa; 64];
        // SAFETY: live model and valid aligned output; null/zero is a capacity query.
        assert_eq!(
            unsafe { openiec61850_scl_types_node(model, i, ptr::null_mut(), 0, &raw mut node) },
            SMALL
        );
        // SAFETY: live disjoint output extents; insufficient capacity must not write text.
        assert_eq!(
            unsafe {
                openiec61850_scl_types_node(
                    model,
                    i,
                    bytes.as_mut_ptr(),
                    node.text_octets - 1,
                    &raw mut node,
                )
            },
            SMALL
        );
        assert_eq!(bytes, [0xaa; 64]);
        // SAFETY: sufficient disjoint caller buffers.
        assert_eq!(
            unsafe {
                openiec61850_scl_types_node(
                    model,
                    i,
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    &raw mut node,
                )
            },
            OK
        );
        strings
            .push(node.fields.map(|f| {
                String::from_utf8(bytes[f.offset..f.offset + f.length].to_vec()).unwrap()
            }));
        nodes.push(node);
    }
    assert_eq!(
        nodes.iter().map(|n| n.kind).collect::<Vec<_>>(),
        [1, 5, 2, 7, 10, 10, 6, 7, 3, 8, 10, 8, 4, 9, 9]
    );
    assert_eq!(
        [
            nodes[1].reference,
            nodes[6].reference,
            nodes[7].reference,
            nodes[9].reference,
            nodes[11].reference
        ],
        [2, 2, 8, 12, 8]
    );
    assert_eq!(
        (nodes[1].flags, nodes[3].flags, nodes[3].value_kind),
        (65, 158, 2)
    );
    assert_eq!(
        (nodes[5].flags, nodes[5].setting_group, nodes[5].parent),
        (32, 2, 3)
    );
    assert_eq!((nodes[6].count, nodes[7].count), (3, 2));
    assert_eq!(
        (nodes[9].flags, nodes[9].count, nodes[9].value_kind),
        (64, 0, 4)
    );
    assert_eq!((nodes[13].ordinal, nodes[14].ordinal), (-1, 2));
    let catalog = nodes[9].reference;
    for (row, ordinal, status, expected) in [
        (catalog, -1, OK, 13),
        (catalog, 2, OK, 14),
        (catalog, 0, OK, usize::MAX),
        (9, -1, INVALID, 42),
        (usize::MAX, -1, INVALID, 42),
    ] {
        let mut index = 42;
        // SAFETY: live handle and disjoint writable index.
        assert_eq!(
            unsafe { openiec61850_scl_types_enum_by_ordinal(model, row, ordinal, &raw mut index) },
            status
        );
        assert_eq!(index, expected);
    }
    assert_eq!(strings[3], ["stVal", "BOOLEAN", "", "ST"]);
    assert_eq!(strings[5][0], "false");
    assert_eq!(strings[10][0], "two");
    assert!(
        nodes
            .iter()
            .filter(|n| n.kind <= 4)
            .all(|n| n.parent == usize::MAX)
    );
    assert_eq!(nodes[3].reference, usize::MAX);
    // SAFETY: ownership returned exactly once, no active readers.
    unsafe {
        openiec61850_scl_types_destroy(model);
        openiec61850_scl_types_destroy(ptr::null_mut());
    }
}

#[test]
fn rejects_bad_references_values_limits_and_edition_without_partial_handle() {
    let source = String::from_utf8(document()).unwrap();
    for (input, cfg, status, code) in [
        (
            source.replace("type=\"T\"", "type=\"missing\""),
            config(),
            MALFORMED,
            205,
        ),
        (
            source.replace("<Val>two</Val>", "<Val>absent</Val>"),
            config(),
            MALFORMED,
            208,
        ),
        (
            source.replace("fc=\"ST\"", "fc=\"XX\""),
            config(),
            MALFORMED,
            204,
        ),
        (
            source.clone(),
            OpenIec61850SclTypesConfig {
                max_array_count: 1,
                ..config()
            },
            LIMIT,
            14,
        ),
        (
            source.clone(),
            OpenIec61850SclTypesConfig {
                max_initial_values: 1,
                ..config()
            },
            LIMIT,
            14,
        ),
        (
            source.clone(),
            OpenIec61850SclTypesConfig {
                core: OpenIec61850SclConfig {
                    edition: 4,
                    ..config().core
                },
                ..config()
            },
            MALFORMED,
            3,
        ),
    ] {
        let mut model = ptr::null_mut();
        let mut result = OpenIec61850SclTypesResult::default();
        // SAFETY: readable input with disjoint writable outputs.
        assert_eq!(
            unsafe {
                openiec61850_scl_types_create(
                    cfg,
                    input.as_ptr(),
                    input.len(),
                    &raw mut model,
                    &raw mut result,
                )
            },
            status
        );
        assert!(model.is_null());
        assert_eq!(result.diagnostic, code);
        assert_eq!(result.node_count, 0);
        assert!(result.source.offset + result.source.length <= input.len());
    }
}

#[test]
fn rejects_aliases_invalid_config_index_and_extent() {
    let input = document();
    let mut model = ptr::null_mut();
    let mut result = OpenIec61850SclTypesResult {
        node_count: 99,
        ..Default::default()
    };
    // SAFETY: invalid role with otherwise valid pointers must not modify outputs.
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create(
                OpenIec61850SclTypesConfig {
                    document_kind: 0,
                    ..config()
                },
                input.as_ptr(),
                input.len(),
                &raw mut model,
                &raw mut result,
            )
        },
        INVALID
    );
    assert_eq!(result.node_count, 99);
    let output = &raw mut result;
    // SAFETY: intentionally aliased output allocation is rejected before use.
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create(
                config(),
                input.as_ptr(),
                input.len(),
                output.cast(),
                output,
            )
        },
        INVALID
    );
    assert_eq!(result.node_count, 99);
    // SAFETY: valid disjoint storage.
    assert_eq!(
        unsafe {
            openiec61850_scl_types_create(
                config(),
                input.as_ptr(),
                input.len(),
                &raw mut model,
                &raw mut result,
            )
        },
        OK
    );
    let mut node = OpenIec61850SclTypeNode {
        kind: 99,
        ..Default::default()
    };
    let output = &raw mut node;
    // SAFETY: intentional overlap rejected before writes.
    assert_eq!(
        unsafe { openiec61850_scl_types_node(model, 0, output.cast(), 1, output) },
        INVALID
    );
    // SAFETY: out-of-range index is checked before output writes.
    assert_eq!(
        unsafe { openiec61850_scl_types_node(model, usize::MAX, ptr::null_mut(), 0, output) },
        INVALID
    );
    // SAFETY: impossible null extent is checked before use.
    assert_eq!(
        unsafe { openiec61850_scl_types_node(model, 0, ptr::null_mut(), usize::MAX, output) },
        INVALID
    );
    assert_eq!(node.kind, 99);
    // SAFETY: sole owner, no readers remain.
    unsafe { openiec61850_scl_types_destroy(model) };
}
