use super::*;

#[test]
fn namespace_error_span_survives_c_abi() {
    let source = String::from_utf8(document())
        .unwrap()
        .replace("<IED name=\"A\">", "<IED name=\"A\" x:bad=\"v\">");
    let tag = "<IED name=\"A\" x:bad=\"v\">";
    let expected = OpenIec61850FrameSpan {
        offset: source.find(tag).unwrap(),
        length: tag.len(),
    };
    let mut model = ptr::null_mut();
    let mut result = OpenIec61850SclRuntimeResult::default();
    // SAFETY: readable input and separate aligned writable outputs.
    assert_eq!(
        unsafe {
            openiec61850_scl_runtime_create(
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
    assert_eq!(result.diagnostic, 2);
    assert_eq!(result.source, expected);
}

#[test]
fn root_diagnostics_preserve_byte_spans_in_both_c_models() {
    let prefix = "<!-- non-ASCII: Ж -->\n";
    let root = "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"C\" release=\"5\"/>";
    let input = format!("{prefix}{root}");
    let mut runtime = ptr::null_mut();
    let mut result = OpenIec61850SclRuntimeResult::default();
    let mut types = ptr::null_mut();
    let mut type_result = crate::OpenIec61850SclTypesResult::default();
    let types_config = crate::OpenIec61850SclTypesConfig {
        core: config().core,
        document_kind: 3,
        max_array_count: 8,
        max_types_per_kind: 8,
        max_members: 8,
        max_initial_values: 8,
    };
    // SAFETY: all input and output allocations are live and disjoint; failures publish no handles.
    unsafe {
        assert_eq!(
            openiec61850_scl_runtime_create(
                config(),
                input.as_ptr(),
                input.len(),
                &raw mut runtime,
                &raw mut result
            ),
            MALFORMED
        );
        assert_eq!(
            crate::openiec61850_scl_types_create(
                types_config,
                input.as_ptr(),
                input.len(),
                &raw mut types,
                &raw mut type_result
            ),
            MALFORMED
        );
    }
    let expected = OpenIec61850FrameSpan {
        offset: prefix.len(),
        length: root.len(),
    };
    assert!(runtime.is_null() && types.is_null());
    assert_eq!((result.diagnostic, result.source), (3, expected));
    assert_eq!((type_result.diagnostic, type_result.source), (3, expected));
}
use openiec61850_scl::model::DocumentKind;

#[test]
fn cancellation_token_stops_loading_without_publishing_handle() {
    let input = document();
    let mut token = ptr::null_mut();
    let mut handle = ptr::null_mut();
    let mut result = OpenIec61850SclRuntimeResult::default();
    // SAFETY: all storage is live, aligned and disjoint; handles are exclusively owned.
    unsafe {
        assert_eq!(crate::openiec61850_cancellation_create(&raw mut token), OK);
        assert_eq!(
            openiec61850_scl_runtime_create_cancellable(
                config(),
                input.as_ptr(),
                input.len(),
                token,
                &raw mut handle,
                &raw mut result
            ),
            OK
        );
        openiec61850_scl_runtime_destroy(handle);
        handle = ptr::null_mut();
        assert_eq!(crate::openiec61850_cancellation_request(token), OK);
        assert_eq!(
            openiec61850_scl_runtime_create_cancellable(
                config(),
                input.as_ptr(),
                input.len(),
                token,
                &raw mut handle,
                &raw mut result
            ),
            crate::OPENIEC61850_STATUS_CANCELLED
        );
        assert!(handle.is_null());
        assert_eq!(result.diagnostic, 15);
        assert_eq!(result.node_count, 0);
        let previous = result;
        assert_eq!(
            openiec61850_scl_runtime_create_cancellable(
                OpenIec61850SclRuntimeConfig {
                    document_kind: 0,
                    ..config()
                },
                input.as_ptr(),
                input.len(),
                token,
                &raw mut handle,
                &raw mut result
            ),
            INVALID
        );
        assert_eq!(result, previous);
        crate::openiec61850_cancellation_destroy(token);
    }
}

#[test]
fn conversion_can_cancel_between_every_hierarchy_row() {
    let input = document();
    let model = runtime::generate(
        &input,
        DocumentKind::Scd,
        openiec61850_scl::version::CompatibilityPolicy::Exact(
            openiec61850_scl::version::SclEdition::Edition2_0,
        ),
        RuntimeLimits::default(),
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
    assert!(total >= 7);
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

fn config() -> OpenIec61850SclRuntimeConfig {
    OpenIec61850SclRuntimeConfig {
        core: OpenIec61850SclConfig {
            compatibility_policy: 0,
            edition: 2,
            reserved_0: [0; 6],
            max_document_octets: 4096,
            max_depth: 16,
            max_attributes: 16,
            max_name_octets: 128,
            max_text_octets: 1024,
            max_ieds: 8,
            max_substations: 8,
            max_connected_ap_references: 8,
        },
        document_kind: 3,
        max_access_points: 8,
        max_logical_devices: 8,
        max_logical_nodes: 8,
        max_lnode_types: 8,
    }
}
fn document() -> Vec<u8> {
    br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="P"/><IED name="A"><AccessPoint name="P"><Server><LDevice inst="LD0" ldName="Named"><LN0 lnClass="LLN0" inst="" lnType="T0"/><LN prefix="Q" lnClass="XCBR" inst="1" lnType="T1"/></LDevice></Server></AccessPoint><AccessPoint name="Client"><LN lnClass="XCBR" inst="2" lnType="T1"/></AccessPoint></IED><DataTypeTemplates><LNodeType id="T0" lnClass="LLN0"><DO name="Beh" type="D0"/></LNodeType><LNodeType id="T1" lnClass="XCBR"><DO name="Pos" type="D1"/></LNodeType></DataTypeTemplates></SCL>"#.to_vec()
}

#[test]
fn owned_hierarchy_capacity_retry_and_client_parent() {
    let input = document();
    let mut handle = ptr::null_mut();
    let mut result = OpenIec61850SclRuntimeResult::default();
    // SAFETY: separate live input, handle and summary storage.
    assert_eq!(
        unsafe {
            openiec61850_scl_runtime_create(
                config(),
                input.as_ptr(),
                input.len(),
                &raw mut handle,
                &raw mut result,
            )
        },
        OK
    );
    assert_eq!(result.node_count, 8);
    drop(input);
    let expected = [
        (0, usize::MAX, "P"),
        (1, 0, "A"),
        (2, 1, "P"),
        (3, 2, "LD0Named"),
        (4, 3, "LLN0T0"),
        (5, 3, "QXCBR1T1"),
        (2, 1, "Client"),
        (5, 6, "XCBR2T1"),
    ];
    for (i, (kind, parent, joined)) in expected.iter().enumerate() {
        let mut node = OpenIec61850SclRuntimeNode::default();
        let mut text = [0xaa; 64];
        // SAFETY: live model, separate writable output extents; null/zero capacity query.
        assert_eq!(
            unsafe { openiec61850_scl_runtime_node(handle, i, ptr::null_mut(), 0, &raw mut node) },
            SMALL
        );
        assert_eq!(
            (node.kind, node.parent, node.text_octets),
            (*kind, *parent, joined.len())
        );
        // SAFETY: valid output buffer and disjoint metadata.
        assert_eq!(
            unsafe {
                openiec61850_scl_runtime_node(
                    handle,
                    i,
                    text.as_mut_ptr(),
                    joined.len() - 1,
                    &raw mut node,
                )
            },
            SMALL
        );
        assert_eq!(text, [0xaa; 64]);
        // SAFETY: sufficient writable buffer with separate metadata.
        assert_eq!(
            unsafe {
                openiec61850_scl_runtime_node(
                    handle,
                    i,
                    text.as_mut_ptr(),
                    text.len(),
                    &raw mut node,
                )
            },
            OK
        );
        assert_eq!(&text[..node.text_octets], joined.as_bytes());
        if i == 3 {
            assert_eq!(node.flags, 1);
            assert_eq!(node.fields[1].length, 5);
        }
        if i == 5 {
            assert_eq!(node.fields.map(|s| s.length), [1, 4, 1, 2]);
        }
    }
    let mut node = OpenIec61850SclRuntimeNode {
        kind: 99,
        ..Default::default()
    };
    // SAFETY: valid live handle and output; index intentionally out of range.
    assert_eq!(
        unsafe { openiec61850_scl_runtime_node(handle, 8, ptr::null_mut(), 0, &raw mut node) },
        INVALID
    );
    assert_eq!(node.kind, 99);
    // SAFETY: ownership released exactly once, with no active readers.
    unsafe {
        openiec61850_scl_runtime_destroy(handle);
        openiec61850_scl_runtime_destroy(ptr::null_mut());
    }
}

#[test]
fn semantic_and_resource_errors_never_publish_partial_handle() {
    let input = document();
    for (bytes, cfg, status, code) in [
        (
            String::from_utf8(input.clone())
                .unwrap()
                .replace("lnType=\"T1\"", "lnType=\"missing\"")
                .into_bytes(),
            config(),
            MALFORMED,
            104,
        ),
        (
            input.clone(),
            OpenIec61850SclRuntimeConfig {
                max_logical_nodes: 1,
                ..config()
            },
            LIMIT,
            14,
        ),
        (
            input.clone(),
            OpenIec61850SclRuntimeConfig {
                core: OpenIec61850SclConfig {
                    edition: 4,
                    ..config().core
                },
                ..config()
            },
            MALFORMED,
            3,
        ),
        (vec![0xff], config(), MALFORMED, 1),
    ] {
        let mut handle = ptr::null_mut();
        let mut result = OpenIec61850SclRuntimeResult::default();
        // SAFETY: separate readable input and aligned writable outputs.
        assert_eq!(
            unsafe {
                openiec61850_scl_runtime_create(
                    cfg,
                    bytes.as_ptr(),
                    bytes.len(),
                    &raw mut handle,
                    &raw mut result,
                )
            },
            status
        );
        assert!(handle.is_null());
        assert_eq!(result.diagnostic, code);
        assert_eq!(result.node_count, 0);
        assert!(result.source.offset + result.source.length <= bytes.len());
    }
}

#[test]
fn invalid_arguments_and_output_alias_leave_storage_unchanged() {
    let input = document();
    let mut handle = ptr::null_mut();
    let mut result = OpenIec61850SclRuntimeResult {
        node_count: 123,
        ..Default::default()
    };
    let invalid = OpenIec61850SclRuntimeConfig {
        document_kind: 0,
        ..config()
    };
    // SAFETY: valid storage; invalid role must fail without writes.
    assert_eq!(
        unsafe {
            openiec61850_scl_runtime_create(
                invalid,
                input.as_ptr(),
                input.len(),
                &raw mut handle,
                &raw mut result,
            )
        },
        INVALID
    );
    assert_eq!(result.node_count, 123);
    // SAFETY: valid, disjoint input and outputs.
    assert_eq!(
        unsafe {
            openiec61850_scl_runtime_create(
                config(),
                input.as_ptr(),
                input.len(),
                &raw mut handle,
                &raw mut result,
            )
        },
        OK
    );
    let mut node = OpenIec61850SclRuntimeNode {
        kind: 99,
        ..Default::default()
    };
    let pointer = &raw mut node;
    // SAFETY: valid allocation; intentional overlap is rejected before dereference/write.
    assert_eq!(
        unsafe {
            openiec61850_scl_runtime_node(
                handle,
                0,
                pointer.cast(),
                size_of::<OpenIec61850SclRuntimeNode>(),
                pointer,
            )
        },
        INVALID
    );
    assert_eq!(node.kind, 99);
    // SAFETY: exclusive ownership returned exactly once.
    unsafe { openiec61850_scl_runtime_destroy(handle) };
}
