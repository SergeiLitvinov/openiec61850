//! Original prefix-mapping, native ownership and shared-converter fixtures.
use super::*;
use crate::application::{
    OpenIec61850ProjectedValue, OpenIec61850SclMulticastInput,
    openiec61850_projected_values_destroy, openiec61850_projected_values_get,
    openiec61850_scl_multicast_inputs_create, openiec61850_scl_multicast_inputs_destroy,
};
use openiec61850_mms::variable_access::type_description::{
    TypeComponent, TypeDescription as T, TypeLimits, encode_type,
};
fn span(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
fn node(kind: u32, value: usize) -> OpenIec61850SampleMapping {
    OpenIec61850SampleMapping { kind, value }
}
fn mappings(nodes: &[OpenIec61850SampleMapping], columns: usize) -> Result<Vec<M>, i32> {
    mappings_with_depth(
        nodes,
        columns,
        InputProjectionLimits::default().data.max_depth,
    )
}

#[test]
fn public_c_projection_decodes_signed_and_unsigned_24_bit_fields() {
    for (basic_type, schema, code, scaled, expected) in [
        ("INT24", T::Integer(24), 13, true, (5, -2, 0)),
        ("INT24U", T::Unsigned(24), 14, false, (6, 0, 16_777_215)),
    ] {
        let xml = fixture(false)
            .replace(
                "daName=\"stVal\" serviceType",
                "daName=\"detail.value\" serviceType",
            )
            .replace("bType=\"INT8\"", &format!("bType=\"{basic_type}\""));
        let row = 0;
        let input = OpenIec61850SclMulticastInput {
            xml: span(xml.as_bytes()),
            kind: span(b"cid"),
            edition: 21,
            rows: &raw const row,
            row_count: 1,
            selections: std::ptr::null(),
            selection_count: 0,
            endpoint: 0,
        };
        let mut plan = std::ptr::null_mut();
        let [boolean, structure] = projection_schemas(schema);
        let schemas = [span(&boolean), span(&structure)];
        let mapping = [node(0, 0), node(2, 1), node(0, 1)];
        let mut projection = std::ptr::null_mut();
        let mut result = std::ptr::null_mut();
        let mut value = OpenIec61850ProjectedValue::default();
        unsafe {
            assert_eq!(
                openiec61850_scl_multicast_inputs_create(input, &raw mut plan),
                0
            );
            let status = if scaled {
                let mut scale = OpenIec61850SampleIntegerScale {
                    field: 1,
                    numerator: 2,
                    denominator: 0,
                };
                let mut create = |scale: &OpenIec61850SampleIntegerScale| {
                    openiec61850_scl_sample_projection_create_scaled(
                        plan,
                        schemas.as_ptr(),
                        schemas.len(),
                        span(&[5, code]),
                        mapping.as_ptr(),
                        mapping.len(),
                        scale,
                        1,
                        &raw mut projection,
                    )
                };
                assert_eq!(create(&scale), OPENIEC61850_STATUS_MALFORMED_INPUT);
                scale.denominator = 1;
                create(&scale)
            } else {
                openiec61850_scl_sample_projection_create(
                    plan,
                    schemas.as_ptr(),
                    schemas.len(),
                    span(&[5, code]),
                    mapping.as_ptr(),
                    mapping.len(),
                    &raw mut projection,
                )
            };
            assert_eq!(status, 0);
            openiec61850_scl_multicast_inputs_destroy(plan);
            assert_eq!(
                openiec61850_scl_sample_projection_decode(
                    projection,
                    span(&[1, 255, 255, 255]),
                    &raw mut result
                ),
                0
            );
            let mut unchanged = result;
            assert_ne!(
                openiec61850_scl_sample_projection_decode(
                    projection,
                    span(&[1, 255, 255]),
                    &raw mut unchanged
                ),
                0
            );
            assert_eq!(unchanged, result);
            openiec61850_scl_sample_projection_destroy(projection);
            assert_eq!(
                openiec61850_projected_values_get(result, 0, &raw mut value),
                0
            );
            assert_eq!((value.kind, value.integer, value.unsigned_value), expected);
            openiec61850_projected_values_destroy(result);
        }
    }
}

fn projection_schemas(field_type: T) -> [Vec<u8>; 2] {
    [
        T::Boolean,
        T::Structure(vec![TypeComponent {
            name: Some(b"value".to_vec()),
            description: field_type,
        }]),
    ]
    .map(|schema| {
        let mut encoded = Vec::new();
        encode_type(&schema, TypeLimits::default(), &mut encoded).unwrap();
        encoded
    })
}

#[test]
fn l2_sample_codes_13_and_14_decode_three_octet_fields() {
    use openiec61850_ethernet::sample_layout::SampleValue;
    let layout = super::l2::sample_layout(vec![13, 14]).unwrap();
    let sample = [0x80, 0, 0, 0xff, 0xff, 0xff];
    assert_eq!(layout.byte_len(), sample.len());
    assert_eq!(
        layout.value(&sample, 0),
        Ok(SampleValue::Signed(-8_388_608))
    );
    assert_eq!(
        layout.value(&sample, 1),
        Ok(SampleValue::Unsigned(16_777_215))
    );
    assert!(layout.value(&sample[..5], 1).is_err());
}

#[test]
fn l2_sample_code_12_retains_an_unsigned_64_bit_value() {
    use openiec61850_ethernet::sample_layout::SampleValue;
    let layout = super::l2::sample_layout(vec![12]).unwrap();
    assert_eq!(layout.byte_len(), 8);
    assert_eq!(
        layout.value(&u64::MAX.to_be_bytes(), 0),
        Ok(SampleValue::Unsigned(u64::MAX))
    );
    assert!(layout.value(&[0; 7], 0).is_err());
}

#[test]
fn prefix_forest_rejects_trailing_missing_unknown_overflow_and_depth() {
    let parsed = mappings(
        &[node(2, 2), node(1, 2), node(0, 1), node(0, 0), node(0, 2)],
        1,
    )
    .unwrap();
    let M::Structure(children) = &parsed[0] else {
        panic!("structure");
    };
    assert_eq!(children.len(), 2);
    let M::Array(elements) = &children[0] else {
        panic!("array");
    };
    assert!(matches!(elements.as_slice(), [M::Field(1), M::Field(0)]));
    for nodes in [
        vec![],
        vec![node(0, 0), node(0, 1)],
        vec![node(2, 2), node(0, 0)],
        vec![node(1, usize::MAX)],
        vec![node(5, 0)],
    ] {
        assert!(mappings(&nodes, 1).is_err());
    }
    let mut deep = vec![node(1, 1); InputProjectionLimits::default().data.max_depth];
    deep.push(node(0, 0));
    assert!(mappings(&deep, 1).is_err());
    assert!(mappings(&[node(0, 0)], 2).is_err());
}
fn fixture(array: bool) -> String {
    let count = if array { r#" count="2""# } else { "" };
    format!(
        r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4"><Header id="authored-raw-projection"/>
<Communication><SubNetwork name="p"><ConnectedAP iedName="TestIED" apName="AP1"><SMV ldInst="LD0" cbName="sv"><Address><P type="MAC-Address">01-0c-cd-04-00-01</P><P type="APPID">4001</P></Address></SMV></ConnectedAP></SubNetwork></Communication>
<IED name="TestIED"><AccessPoint name="AP1"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="ln0"><Inputs><ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="SMV" srcCBName="sv"/></Inputs>
<DataSet name="events"><FCDA ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" fc="ST"/><FCDA ldInst="LD0" lnClass="LLN0" doName="Mod" daName="detail" fc="ST"/></DataSet><SampledValueControl name="sv" smvID="authored-sv" datSet="events" confRev="1" nofASDU="1" smpRate="4000" smpMod="SmpPerSec" multicast="true"/></LN0></LDevice></Server></AccessPoint></IED>
<DataTypeTemplates><LNodeType id="ln0" lnClass="LLN0"><DO name="Mod" type="sps"/></LNodeType><DOType id="sps" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"{count}/><DA name="detail" bType="Struct" type="detail" fc="ST"/></DOType><DAType id="detail"><BDA name="value" bType="INT8"/></DAType></DataTypeTemplates></SCL>"#
    )
}
unsafe fn compiled(array: bool) -> *mut OpenIec61850SclSampleProjection {
    let xml = fixture(array);
    let row = 0;
    let choice = crate::application::OpenIec61850SclInputSelection { input: 0, index: 1 };
    let input = OpenIec61850SclMulticastInput {
        xml: span(xml.as_bytes()),
        kind: span(b"cid"),
        edition: 21,
        rows: &raw const row,
        row_count: 1,
        selections: if array {
            &raw const choice
        } else {
            std::ptr::null()
        },
        selection_count: usize::from(array),
        endpoint: 0,
    };
    let mut plan = std::ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_multicast_inputs_create(input, &raw mut plan) },
        0
    );
    let boolean = if array {
        T::Array {
            count: 2,
            element: Box::new(T::Boolean),
        }
    } else {
        T::Boolean
    };
    let detail = T::Structure(vec![TypeComponent {
        name: Some(b"value".to_vec()),
        description: T::Integer(8),
    }]);
    let mut schemas = Vec::new();
    for schema in [boolean, detail] {
        let mut bytes = Vec::new();
        encode_type(&schema, TypeLimits::default(), &mut bytes).unwrap();
        schemas.push(bytes);
    }
    let spans: Vec<_> = schemas.iter().map(|schema| span(schema)).collect();
    let (types, mapping) = if array {
        (
            vec![5, 5, 2],
            vec![node(1, 2), node(0, 1), node(0, 0), node(2, 1), node(0, 2)],
        )
    } else {
        (vec![2, 5], vec![node(0, 1), node(2, 1), node(0, 0)])
    };
    let mut projection = std::ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_sample_projection_create(
                plan,
                spans.as_ptr(),
                2,
                span(&types),
                mapping.as_ptr(),
                mapping.len(),
                &raw mut projection,
            )
        },
        0
    );
    let mut sentinel = projection;
    assert_ne!(
        unsafe {
            openiec61850_scl_sample_projection_create(
                plan,
                spans.as_ptr(),
                2,
                span(&types),
                mapping.as_ptr(),
                mapping.len() - 1,
                &raw mut sentinel,
            )
        },
        0
    );
    assert_eq!(sentinel, projection);
    unsafe {
        reject_field_coverage(plan, &spans, &types, &mapping, projection, array);
    }
    unsafe {
        openiec61850_scl_multicast_inputs_destroy(plan);
    }
    projection
}
unsafe fn reject_field_coverage(
    plan: *mut OpenIec61850SclMulticastInputs,
    schemas: &[OpenIec61850Bytes],
    types: &[u8],
    mapping: &[OpenIec61850SampleMapping],
    original: *mut OpenIec61850SclSampleProjection,
    array: bool,
) {
    let mut extra = types.to_vec();
    extra.push(5);
    let mut bad = mapping.to_vec();
    bad.iter_mut().find(|node| node.kind == 0).unwrap().value = usize::MAX;
    let mut variants = vec![(extra, mapping.to_vec()), (types.to_vec(), bad)];
    if array {
        let mut duplicate = mapping.to_vec();
        duplicate[2].value = duplicate[1].value;
        variants.push((types.to_vec(), duplicate));
    }
    for (types, mapping) in variants {
        let mut sentinel = original;
        assert_ne!(
            unsafe {
                openiec61850_scl_sample_projection_create(
                    plan,
                    schemas.as_ptr(),
                    schemas.len(),
                    span(&types),
                    mapping.as_ptr(),
                    mapping.len(),
                    &raw mut sentinel,
                )
            },
            0
        );
        assert_eq!(sentinel, original);
    }
}
#[test]
fn c_raw_conversion_detaches_reordered_array_results_and_checks_unselected_precision() {
    for array in [false, true] {
        unsafe {
            let projection = compiled(array);
            let mut bytes = if array {
                vec![1, 0, 0, 7]
            } else {
                vec![0, 7, 1]
            };
            let mut values = std::ptr::null_mut();
            assert_eq!(
                openiec61850_scl_sample_projection_decode(
                    projection,
                    span(&bytes),
                    &raw mut values
                ),
                0
            );
            let mut scalar = OpenIec61850ProjectedValue::default();
            assert_eq!(
                openiec61850_projected_values_get(values, 0, &raw mut scalar),
                0
            );
            assert_eq!((scalar.kind, scalar.unsigned_value), (3, 1));
            let mut sentinel = values;
            assert_ne!(
                openiec61850_scl_sample_projection_decode(
                    projection,
                    span(&bytes[..bytes.len() - 1]),
                    &raw mut sentinel
                ),
                0
            );
            assert_eq!(sentinel, values);
            let last = if array { 3 } else { 1 };
            bytes[last] = 128;
            assert_ne!(
                openiec61850_scl_sample_projection_decode(
                    projection,
                    span(&bytes),
                    &raw mut sentinel
                ),
                0
            );
            bytes.fill(2);
            assert_ne!(
                openiec61850_scl_sample_projection_decode(
                    projection,
                    span(&bytes),
                    &raw mut sentinel
                ),
                0
            );
            assert_eq!(
                openiec61850_scl_sample_projection_decode(
                    projection,
                    span(&bytes),
                    projection.cast()
                ),
                crate::OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            openiec61850_scl_sample_projection_destroy(projection);
            assert_eq!(
                openiec61850_projected_values_get(values, 0, &raw mut scalar),
                0
            );
            assert_eq!(scalar.unsigned_value, 1);
            openiec61850_projected_values_destroy(values);
        }
    }
}

#[test]
fn native_prefix_quality13_selectors_are_explicit_and_preserve_the_field_index() {
    for kind in [3, 4] {
        let result = mappings(&[node(kind, 7)], 1).unwrap();
        assert!(match result[0] {
            M::Quality13Msb(7) => kind == 3,
            M::Quality13Positions(7) => kind == 4,
            _ => false,
        });
    }
    assert!(mappings(&[node(3, 0), node(0, 1)], 1).is_err());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one public C lifecycle exhausts both explicit wire representations and verifies atomic refusal"
)]
fn native_quality13_words_preserve_all_8192_patterns_and_refuse_unassigned_bits() {
    let xml = fixture(false)
        .replace(
            "daName=\"stVal\" serviceType",
            "daName=\"detail.value\" serviceType",
        )
        .replace(
            "name=\"value\" bType=\"INT8\"",
            "name=\"value\" bType=\"Quality\"",
        );
    let row = 0;
    let input = OpenIec61850SclMulticastInput {
        xml: span(xml.as_bytes()),
        kind: span(b"cid"),
        edition: 21,
        rows: &raw const row,
        row_count: 1,
        selections: std::ptr::null(),
        selection_count: 0,
        endpoint: 0,
    };
    let mut plan = std::ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_multicast_inputs_create(input, &raw mut plan) },
        0
    );
    let mut schema_bytes = Vec::new();
    for schema in [
        T::Boolean,
        T::Structure(vec![TypeComponent {
            name: Some(b"value".to_vec()),
            description: T::BitString(-13),
        }]),
    ] {
        let mut encoded = Vec::new();
        encode_type(&schema, TypeLimits::default(), &mut encoded).unwrap();
        schema_bytes.push(encoded);
    }
    let spans: Vec<_> = schema_bytes.iter().map(|s| span(s)).collect();
    for kind in [3, 4] {
        let mapping = [node(0, 0), node(2, 1), node(kind, 1)];
        let mut projection = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                openiec61850_scl_sample_projection_create(
                    plan,
                    spans.as_ptr(),
                    2,
                    span(&[5, 10]),
                    mapping.as_ptr(),
                    mapping.len(),
                    &raw mut projection,
                )
            },
            0
        );
        for flags in 0_u32..8192 {
            let mut wire = 0_u16;
            for position in 0..13 {
                if flags & (1 << position) != 0 {
                    wire |= 0x8000 >> position;
                }
            }
            let word = if kind == 3 {
                u32::from(wire) << 16
            } else {
                flags
            };
            let mut raw = vec![1];
            raw.extend_from_slice(&word.to_be_bytes());
            let mut result = std::ptr::null_mut();
            assert_eq!(
                unsafe {
                    openiec61850_scl_sample_projection_decode(
                        projection,
                        span(&raw),
                        &raw mut result,
                    )
                },
                0
            );
            let mut value = OpenIec61850ProjectedValue::default();
            assert_eq!(
                unsafe { openiec61850_projected_values_get(result, 0, &raw mut value) },
                0
            );
            assert_eq!((value.kind, value.bits), (4, 13));
            let mut copied = [0_u8; 3];
            let mut required = 0;
            assert_eq!(
                unsafe {
                    crate::application::openiec61850_projected_values_copy(
                        result,
                        0,
                        1,
                        copied.as_mut_ptr(),
                        3,
                        &raw mut required,
                    )
                },
                0
            );
            assert_eq!(copied, [3, wire.to_be_bytes()[0], wire.to_be_bytes()[1]]);
            unsafe {
                openiec61850_projected_values_destroy(result);
            }
        }
        let mut saved = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                openiec61850_scl_sample_projection_decode(
                    projection,
                    span(&[1, 0, 0, 0, 0]),
                    &raw mut saved,
                )
            },
            0
        );
        for bit in 0..32 {
            if (kind == 3 && bit < 19) || (kind == 4 && bit >= 13) {
                let mut raw = vec![1];
                raw.extend_from_slice(&(1_u32 << bit).to_be_bytes());
                let mut untouched = saved;
                assert_ne!(
                    unsafe {
                        openiec61850_scl_sample_projection_decode(
                            projection,
                            span(&raw),
                            &raw mut untouched,
                        )
                    },
                    0
                );
                assert_eq!(untouched, saved);
            }
        }
        unsafe {
            openiec61850_projected_values_destroy(saved);
            openiec61850_scl_sample_projection_destroy(projection);
        }
    }
    unsafe {
        openiec61850_scl_multicast_inputs_destroy(plan);
    }
}
