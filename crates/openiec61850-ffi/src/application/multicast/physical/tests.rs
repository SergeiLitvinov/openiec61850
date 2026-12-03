//! Source-bound copied C definitions, owner release and atomic preparation refusal.
use super::*;
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, InputArraySelection, PublisherBindingLimits,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use openiec61850_server::multicast::SclMulticastSchemaSource;
const XML: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../openiec61850-server/tests/fixtures/multicast_schema.cid"
));
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one C request/owner lifecycle verifies copied paths, AP scope and atomic short/argument/cancellation refusal"
)]
fn native_parameter_paths_copy_requests_and_keep_historical_scopes() {
    let xml = XML.replace(
        "count=\"3\"/>",
        "count=\"3\"/><DA name=\"factor\" bType=\"FLOAT64\" fc=\"CF\"><Val>2.5</Val></DA>",
    );
    let source = source_xml(&xml);
    let ap = source
        .source
        .document()
        .nodes
        .iter()
        .position(|n| n.name == "AccessPoint")
        .unwrap();
    let mut role = ptr::null_mut();
    let mut info = OpenIec61850SclPhysicalInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_role_create(
                &raw const *source,
                1,
                control(),
                &raw mut role,
                &raw mut info,
            )
        },
        0
    );
    let selected = spec(role);
    let mut reference = b"PeerLD0/LLN0.Samples.factor".to_vec();
    let parameter = OpenIec61850SclPhysicalPathParameter {
        measurement: 0,
        field: 1,
        reference: OpenIec61850Bytes {
            data: reference.as_ptr(),
            length: reference.len(),
        },
        access_point: usize::MAX,
        query: crate::OpenIec61850SclInstanceQuery {
            offset: 0,
            limit: 1,
            setting_group: 0,
            has_setting_group: 0,
            allow_template_defaults: 1,
            choices: ptr::null(),
            choice_count: 0,
        },
    };
    let scoped = OpenIec61850SclPhysicalPathParameter {
        field: 2,
        access_point: ap,
        ..parameter
    };
    let parameters = [parameter, scoped];
    let mut mapping = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_create_parameter_paths(
                &raw const *source,
                &raw const selected,
                1,
                ptr::null(),
                0,
                parameters.as_ptr(),
                2,
                limits(),
                control(),
                &raw mut mapping,
                &raw mut info,
            )
        },
        0
    );
    let mut proof = OpenIec61850SclPhysicalParameterInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_physical_mapping_parameter(mapping, 0, &raw mut proof) },
        0
    );
    assert_eq!(proof.fcda, usize::MAX);
    assert_eq!(proof.flags & 4, 4);
    for variant in 0..5 {
        let mut invalid = parameter;
        match variant {
            0 => invalid.field = 0,
            1 => invalid.query.choice_count = 1,
            2 => invalid.query.allow_template_defaults = 2,
            3 => {
                invalid.reference = OpenIec61850Bytes {
                    data: b"\xff".as_ptr(),
                    length: 1,
                }
            }
            _ => {
                invalid.reference = OpenIec61850Bytes {
                    data: (&raw mut info).cast(),
                    length: 1,
                }
            }
        }
        let mut refused = mapping;
        info.diagnostic = 777;
        assert_eq!(
            unsafe {
                openiec61850_scl_physical_mapping_create_parameter_paths(
                    &raw const *source,
                    &raw const selected,
                    1,
                    ptr::null(),
                    0,
                    &raw const invalid,
                    1,
                    limits(),
                    control(),
                    &raw mut refused,
                    &raw mut info,
                )
            },
            ARG
        );
        assert_eq!(refused, mapping);
        assert_eq!(info.diagnostic, 777);
    }
    let mut duplicate = mapping;
    let duplicate_parameters = [parameter, parameter];
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_create_parameter_paths(
                &raw const *source,
                &raw const selected,
                1,
                ptr::null(),
                0,
                duplicate_parameters.as_ptr(),
                2,
                limits(),
                control(),
                &raw mut duplicate,
                &raw mut info,
            )
        },
        MALFORMED
    );
    assert_eq!(duplicate, mapping);
    assert_eq!(info.diagnostic, 6);
    let mut required = 77;
    let mut path_info = OpenIec61850SclPhysicalPathInfo {
        parameter: 99,
        access_point: 17,
    };
    let sentinel = path_info;
    info.diagnostic = 777;
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_parameter_path(
                mapping,
                0,
                control(),
                ptr::null_mut(),
                0,
                &raw mut required,
                &raw mut path_info,
                &raw mut info,
            )
        },
        crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(required, reference.len());
    assert_eq!(path_info, sentinel);
    assert_eq!(info.diagnostic, 777);
    let mut buffer = [0xa5; 128];
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_parameter_path(
                mapping,
                1,
                control(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut required,
                &raw mut path_info,
                &raw mut info,
            )
        },
        0
    );
    assert_eq!(&buffer[..required], reference.as_slice());
    assert_eq!(
        path_info,
        OpenIec61850SclPhysicalPathInfo {
            parameter: 1,
            access_point: ap
        }
    );
    required = 77;
    let original = path_info;
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_parameter_path(
                mapping,
                99,
                control(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut required,
                &raw mut path_info,
                &raw mut info,
            )
        },
        ARG
    );
    assert_eq!(required, 77);
    assert_eq!(path_info, original);
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_parameter_path(
                mapping,
                0,
                control(),
                (&raw mut required).cast(),
                std::mem::size_of::<usize>(),
                &raw mut required,
                &raw mut path_info,
                &raw mut info,
            )
        },
        ARG
    );
    assert_eq!(required, 77);
    let mut token = ptr::null_mut();
    assert_eq!(
        unsafe { crate::openiec61850_cancellation_create(&raw mut token) },
        0
    );
    assert_eq!(
        unsafe { crate::openiec61850_cancellation_request(token) },
        0
    );
    let cancelled = OpenIec61850SclEngineeringOperation {
        cancellation: token,
        ..control()
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_parameter_path(
                mapping,
                0,
                cancelled,
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut required,
                &raw mut path_info,
                &raw mut info,
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(required, 77);
    assert_eq!(path_info, original);
    assert_eq!(info.diagnostic, 18);
    unsafe { crate::openiec61850_cancellation_destroy(token) };
    reference.fill(b'x');
    drop(reference);
    unsafe { openiec61850_scl_physical_role_destroy(role) };
    drop(source);
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_parameter_path(
                mapping,
                0,
                control(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut required,
                &raw mut path_info,
                &raw mut info,
            )
        },
        0
    );
    assert_eq!(&buffer[..required], b"PeerLD0/LLN0.Samples.factor");
    assert_eq!(path_info.access_point, usize::MAX);
    unsafe { openiec61850_scl_physical_mapping_destroy(mapping) };
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one native source lifetime covers parameter creation, copying, alias refusal and historical inspection"
)]
fn copied_numeric_parameter_abi_preserves_original_source_and_atomic_refusals() {
    let xml=XML.replace("count=\"3\"/>","count=\"3\"/><DA name=\"factor\" bType=\"FLOAT64\" fc=\"CF\"><Val>2.5</Val></DA>")
        .replace("<GSEControl","<DataSet name=\"metadata\"><FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Samples\" daName=\"factor\" fc=\"CF\"/></DataSet><GSEControl");
    let source = source_xml(&xml);
    let fcda = source
        .source
        .document()
        .nodes
        .iter()
        .position(|n| {
            n.name == "FCDA"
                && n.attributes
                    .iter()
                    .any(|a| a.name == "daName" && a.value == "factor")
        })
        .unwrap();
    let mut role = ptr::null_mut();
    let mut info = OpenIec61850SclPhysicalInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_role_create(
                &raw const *source,
                1,
                control(),
                &raw mut role,
                &raw mut info,
            )
        },
        0
    );
    let selected = spec(role);
    let parameter = OpenIec61850SclPhysicalParameter {
        measurement: 0,
        field: 1,
        fcda,
        query: crate::OpenIec61850SclInstanceQuery {
            offset: 0,
            limit: 1,
            setting_group: 0,
            has_setting_group: 0,
            allow_template_defaults: 1,
            choices: ptr::null(),
            choice_count: 0,
        },
    };
    let mut mapping = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_create_parameters(
                &raw const *source,
                &raw const selected,
                1,
                &raw const parameter,
                1,
                limits(),
                control(),
                &raw mut mapping,
                &raw mut info,
            )
        },
        0
    );
    let mut count = usize::MAX;
    assert_eq!(
        unsafe { openiec61850_scl_physical_mapping_parameter_count(mapping, &raw mut count) },
        0
    );
    assert_eq!(count, 1);
    let mut proof = OpenIec61850SclPhysicalParameterInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_physical_mapping_parameter(mapping, 0, &raw mut proof) },
        0
    );
    assert_eq!(
        (
            proof.field,
            proof.fcda,
            proof.origin,
            proof.number_kind,
            proof.number_bits
        ),
        (1, fcda, 2, 4, 2.5f64.to_bits())
    );
    let mut definition = OpenIec61850SclPhysicalDefinition::default();
    assert_eq!(
        unsafe { openiec61850_scl_physical_mapping_definition(mapping, 0, &raw mut definition) },
        0
    );
    assert_eq!(definition.configuration.scale, 2.5);
    assert_eq!(definition.metadata_origin, 2);
    let original = proof;
    assert_eq!(
        unsafe { openiec61850_scl_physical_mapping_parameter(mapping, 1, &raw mut proof) },
        ARG
    );
    assert_eq!(proof, original);
    for variant in 0..6 {
        let mut invalid = parameter;
        match variant {
            0 => invalid.field = 0,
            1 => invalid.query.has_setting_group = 2,
            2 => invalid.query.limit = 2,
            3 => invalid.query.choice_count = 65,
            4 => invalid.measurement = 1,
            _ => {
                invalid.query.choices = (&raw mut info).cast();
                invalid.query.choice_count = 1;
            }
        }
        let mut refused = ptr::null_mut();
        info.diagnostic = 777;
        assert_eq!(
            unsafe {
                openiec61850_scl_physical_mapping_create_parameters(
                    &raw const *source,
                    &raw const selected,
                    1,
                    &raw const invalid,
                    1,
                    limits(),
                    control(),
                    &raw mut refused,
                    &raw mut info,
                )
            },
            ARG
        );
        assert!(refused.is_null());
        assert_eq!(info.diagnostic, 777);
    }
    let mut tight = limits();
    tight.max_bytes = std::mem::size_of::<Spec>();
    let mut refused = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_create_parameters(
                &raw const *source,
                &raw const selected,
                1,
                &raw const parameter,
                1,
                tight,
                control(),
                &raw mut refused,
                &raw mut info,
            )
        },
        crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert!(refused.is_null());
    assert_eq!(info.diagnostic, 4);
    unsafe { openiec61850_scl_physical_role_destroy(role) };
    drop(source);
    assert_eq!(
        unsafe { openiec61850_scl_physical_mapping_retire(mapping) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_physical_mapping_parameter(mapping, 0, &raw mut proof) },
        0
    );
    assert_eq!(proof, original);
    unsafe { openiec61850_scl_physical_mapping_destroy(mapping) };
}
#[allow(
    clippy::unnecessary_box_returns,
    reason = "keep the exact C owner at a stable address across facade calls"
)]
fn source() -> Box<OpenIec61850SclMulticastSource> {
    source_xml(XML)
}
#[allow(
    clippy::unnecessary_box_returns,
    reason = "stable C owner shared by native source fixtures"
)]
fn source_xml(xml: &str) -> Box<OpenIec61850SclMulticastSource> {
    let doc = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    Box::new(OpenIec61850SclMulticastSource {
        source: SclMulticastSchemaSource::from_document(
            doc,
            &[0, 1],
            &[
                InputArraySelection { input: 1, index: 1 },
                InputArraySelection { input: 3, index: 1 },
            ],
            0,
            super::super::Profile::Goose,
            PublisherBindingLimits::default(),
        )
        .unwrap(),
    })
}
fn control() -> OpenIec61850SclEngineeringOperation {
    OpenIec61850SclEngineeringOperation {
        cancellation: ptr::null(),
        max_work_units: 128_000_000,
        timeout_ms: 0,
    }
}
fn limits() -> OpenIec61850SclPhysicalLimits {
    OpenIec61850SclPhysicalLimits {
        max_measurements: 8,
        max_bytes: 16 * 1024 * 1024,
        max_work_units: 16 * 1024 * 1024,
    }
}
fn spec(role: *const OpenIec61850SclPhysicalRole) -> OpenIec61850SclPhysicalSpec {
    OpenIec61850SclPhysicalSpec {
        value: role,
        quality: ptr::null(),
        utc: ptr::null(),
        configuration: OpenIec61850MeasurementConfig {
            unit: 1,
            exponent: 0,
            scale: 1.0,
            offset: 0.0,
            base: 0.0,
            flags: 0,
            allowed_validities: 1,
            rejected_quality_flags: 0x1ffc,
            maximum_accuracy: 24,
            allowed_sample_sync: 6,
        },
    }
}
#[test]
fn copied_native_mapping_keeps_original_source_after_role_and_source_release() {
    let source = source();
    let mut role = ptr::null_mut();
    let mut info = OpenIec61850SclPhysicalInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_role_create(
                &raw const *source,
                1,
                control(),
                &raw mut role,
                &raw mut info,
            )
        },
        0
    );
    let selected = spec(role);
    let mut mapping = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_create(
                &raw const *source,
                &raw const selected,
                1,
                limits(),
                control(),
                &raw mut mapping,
                &raw mut info,
            )
        },
        0
    );
    unsafe {
        openiec61850_scl_physical_role_destroy(role);
    }
    let mut row = OpenIec61850SclPhysicalDefinition::default();
    assert_eq!(
        unsafe { openiec61850_scl_physical_mapping_definition(mapping, 0, &raw mut row) },
        0
    );
    assert_eq!(
        (
            row.value.array_count,
            row.value.array_index,
            row.value.has_array_index,
            row.flags
        ),
        (3, 1, 1, 0)
    );
    assert!(unsafe { &*mapping }.mapping.is_current());
    drop(source);
    assert!(!unsafe { &*mapping }.mapping.is_current());
    let mut required = 0;
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_source(
                mapping,
                control(),
                ptr::null_mut(),
                0,
                &raw mut required,
                &raw mut info,
            )
        },
        crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(required, XML.len());
    let mut bytes = vec![0; required];
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_source(
                mapping,
                control(),
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut required,
                &raw mut info,
            )
        },
        0
    );
    assert_eq!(bytes, XML.as_bytes());
    let mut historic = OpenIec61850SclPhysicalDefinition::default();
    assert_eq!(
        unsafe { openiec61850_scl_physical_mapping_definition(mapping, 0, &raw mut historic) },
        0
    );
    assert_eq!(historic, row);
    unsafe {
        openiec61850_scl_physical_mapping_destroy(mapping);
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one source-bound handle verifies independent atomic refusal paths"
)]
fn foreign_roles_work_cancel_and_invalid_metadata_preserve_output_handles() {
    let source = source();
    let foreign = self::source();
    let mut role = ptr::null_mut();
    let mut info = OpenIec61850SclPhysicalInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_role_create(
                &raw const *foreign,
                1,
                control(),
                &raw mut role,
                &raw mut info,
            )
        },
        0
    );
    let mut selected = spec(role);
    let sentinel = ptr::dangling_mut();
    let mut mapping = sentinel;
    info.diagnostic = 77;
    let original = info;
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_create(
                &raw const *source,
                &raw const selected,
                1,
                limits(),
                control(),
                &raw mut mapping,
                &raw mut info,
            )
        },
        ARG
    );
    assert_eq!(mapping, sentinel);
    assert_eq!(info, original);
    unsafe {
        openiec61850_scl_physical_role_destroy(role);
    }
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_role_create(
                &raw const *source,
                1,
                control(),
                &raw mut role,
                &raw mut info,
            )
        },
        0
    );
    selected.value = role;
    let mut tiny = control();
    tiny.max_work_units = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_create(
                &raw const *source,
                &raw const selected,
                1,
                limits(),
                tiny,
                &raw mut mapping,
                &raw mut info,
            )
        },
        crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(mapping, sentinel);
    let mut token = ptr::null_mut();
    assert_eq!(
        unsafe { crate::application::openiec61850_cancellation_create(&raw mut token) },
        0
    );
    assert_eq!(
        unsafe { crate::application::openiec61850_cancellation_request(token) },
        0
    );
    let mut cancelled = control();
    cancelled.cancellation = token;
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_create(
                &raw const *source,
                &raw const selected,
                1,
                limits(),
                cancelled,
                &raw mut mapping,
                &raw mut info,
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(mapping, sentinel);
    assert_eq!(info.diagnostic, 18);
    unsafe {
        crate::application::openiec61850_cancellation_destroy(token);
        openiec61850_scl_physical_role_destroy(role);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one public C owner lifecycle checks atomic failure and retained path evidence"
)]
fn native_path_source_mapping_and_historical_array_proof_share_core_resolver() {
    use crate::{
        OpenIec61850SclArrayProjection, OpenIec61850SclMulticastInput,
        OpenIec61850SclPathArraySelection as Choice,
    };
    let xml = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../openiec61850-server/tests/fixtures/physical_array_paths.cid"
    ));
    let rows = [0, 1, 2];
    let choices: Vec<_> = (0..3)
        .flat_map(|input| {
            [(1, 1, 1), (2, 0, 2), (2, 1, 3)].map(|(kind, component, index)| Choice {
                input,
                kind,
                component,
                index,
            })
        })
        .collect();
    let input = OpenIec61850SclMulticastInput {
        xml: OpenIec61850Bytes {
            data: xml.as_ptr(),
            length: xml.len(),
        },
        kind: OpenIec61850Bytes {
            data: b"cid".as_ptr(),
            length: 3,
        },
        edition: 21,
        rows: rows.as_ptr(),
        row_count: rows.len(),
        selections: ptr::null(),
        selection_count: 0,
        endpoint: 0,
    };
    let mut source = ptr::null_mut();
    assert_ne!(
        unsafe {
            super::super::openiec61850_scl_multicast_source_create(
                input,
                1,
                ptr::null(),
                &raw mut source,
            )
        },
        0
    );
    assert!(source.is_null());
    assert_eq!(
        unsafe {
            super::super::openiec61850_scl_multicast_source_create_paths(
                input,
                1,
                ptr::null(),
                choices.as_ptr(),
                choices.len(),
                &raw mut source,
            )
        },
        0
    );
    let mut roles = [ptr::null_mut(); 3];
    let mut info = OpenIec61850SclPhysicalInfo::default();
    for (index, out) in roles.iter_mut().enumerate() {
        assert_eq!(
            unsafe {
                openiec61850_scl_physical_role_create(source, index, control(), out, &raw mut info)
            },
            0
        );
    }
    let mut selected = spec(roles[0]);
    selected.quality = roles[1];
    selected.utc = roles[2];
    let mut mapping = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_create(
                source,
                &raw const selected,
                1,
                limits(),
                control(),
                &raw mut mapping,
                &raw mut info,
            )
        },
        0
    );
    for row in 0..3 {
        for step in 0..3 {
            let mut proof = OpenIec61850SclArrayProjection::default();
            assert_eq!(
                unsafe {
                    openiec61850_scl_physical_mapping_array_projection(
                        mapping,
                        row,
                        step,
                        &raw mut proof,
                    )
                },
                0
            );
            assert_eq!(
                (
                    proof.steps,
                    proof.before_component,
                    proof.count,
                    proof.index
                ),
                (3, step + 1, [2, 3, 4][step], [1, 2, 3][step])
            );
        }
    }
    let mut untouched = OpenIec61850SclArrayProjection {
        steps: 999,
        ..Default::default()
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_array_projection(mapping, 0, 3, &raw mut untouched)
        },
        ARG
    );
    assert_eq!(untouched.steps, 999);
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_array_projection(mapping, 3, 0, &raw mut untouched)
        },
        ARG
    );
    assert_eq!(untouched.steps, 999);
    // An omitted dimension or pre-cancelled construction never replaces a live output handle.
    let mut saved = source;
    assert_ne!(
        unsafe {
            super::super::openiec61850_scl_multicast_source_create_paths(
                input,
                1,
                ptr::null(),
                choices.as_ptr(),
                choices.len() - 1,
                &raw mut saved,
            )
        },
        0
    );
    assert_eq!(saved, source);
    let mut token = ptr::null_mut();
    assert_eq!(
        unsafe { crate::application::openiec61850_cancellation_create(&raw mut token) },
        0
    );
    assert_eq!(
        unsafe { crate::application::openiec61850_cancellation_request(token) },
        0
    );
    assert_eq!(
        unsafe {
            super::super::openiec61850_scl_multicast_source_create_paths(
                input,
                1,
                token,
                choices.as_ptr(),
                choices.len(),
                &raw mut saved,
            )
        },
        crate::OPENIEC61850_STATUS_CANCELLED
    );
    assert_eq!(saved, source);
    unsafe {
        crate::application::openiec61850_cancellation_destroy(token);
        for role in roles {
            openiec61850_scl_physical_role_destroy(role);
        }
        super::super::openiec61850_scl_multicast_source_destroy(source);
    }
    let mut historical = OpenIec61850SclArrayProjection::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_physical_mapping_array_projection(mapping, 2, 2, &raw mut historical)
        },
        0
    );
    assert_eq!((historical.count, historical.index), (4, 3));
    unsafe {
        openiec61850_scl_physical_mapping_destroy(mapping);
    }
}
