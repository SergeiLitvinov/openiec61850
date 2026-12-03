//! Original local API/ownership/alias fixtures, not independent peer acceptance.
use super::*;
use crate::application::{
    OpenIec61850SclReportInput, openiec61850_scl_report_inputs_create,
    openiec61850_scl_report_inputs_destroy,
};
use openiec61850_mms::{
    data::{Data, encode_data},
    runner::OwnedData,
    variable_access::type_description::{TypeLimits, encode_type},
};
fn span(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
#[test]
fn c_schema_export_preserves_buffers_and_caller_compilation_has_no_live_admission() {
    use crate::application::OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    unsafe {
        let projection = projection_profile(true);
        let mut metadata = OpenIec61850SclProjectionInfo::default();
        assert_eq!(
            openiec61850_scl_value_projection_info(projection, &raw mut metadata),
            0
        );
        assert_eq!((metadata.members, metadata.inputs), (1, 1));
        assert_eq!(
            (metadata.admission, metadata.rcb_configuration_verified),
            (0, 0)
        );
        let mut expected = Vec::new();
        encode_type(
            &TypeDescription::Array {
                count: 2,
                element: Box::new(TypeDescription::Boolean),
            },
            TypeLimits::default(),
            &mut expected,
        )
        .unwrap();
        let mut required = 99;
        assert_eq!(
            openiec61850_scl_value_projection_schema(
                projection,
                0,
                std::ptr::null_mut(),
                0,
                &raw mut required
            ),
            OPENIEC61850_STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(required, expected.len());
        let mut bytes = vec![0xa5; required];
        assert_eq!(
            openiec61850_scl_value_projection_schema(
                projection,
                0,
                bytes.as_mut_ptr(),
                bytes.len() - 1,
                &raw mut required
            ),
            OPENIEC61850_STATUS_BUFFER_TOO_SMALL
        );
        assert!(bytes.iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            openiec61850_scl_value_projection_schema(
                projection,
                0,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut required
            ),
            0
        );
        assert_eq!(bytes, expected);
        required = 99;
        assert_eq!(
            openiec61850_scl_value_projection_schema(
                projection,
                usize::MAX,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut required
            ),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(required, 99);
        assert_eq!(bytes, expected);
        openiec61850_scl_value_projection_destroy(projection);
    }
}
#[test]
fn c_projection_source_and_alias_refusals_preserve_outputs() {
    use crate::application::OPENIEC61850_STATUS_INVALID_STATE;
    unsafe {
        let projection = projection_profile(true);
        let mut required = 99;
        let mut bytes = vec![0xa5; 16];
        let expected = bytes.clone();
        let mut metadata = OpenIec61850SclProjectionInfo::default();
        assert_eq!(
            openiec61850_scl_value_projection_source(
                projection,
                2,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut required
            ),
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(required, 99);
        assert_eq!(bytes, expected);
        assert_eq!(
            openiec61850_scl_value_projection_schema(
                projection,
                0,
                bytes.as_mut_ptr(),
                bytes.len(),
                projection.cast()
            ),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            openiec61850_scl_value_projection_info(projection, projection.cast()),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            openiec61850_scl_value_projection_info(projection, &raw mut metadata),
            0
        );
        let mut text = [0u8; 129];
        assert_eq!(
            openiec61850_scl_value_projection_source(
                projection,
                0,
                text.as_mut_ptr(),
                text.len(),
                &raw mut required
            ),
            0
        );
        assert_eq!(&text[..required], b"Events2");
        assert_eq!(
            openiec61850_scl_value_projection_source(
                projection,
                6,
                text.as_mut_ptr(),
                text.len(),
                &raw mut required
            ),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        openiec61850_scl_value_projection_destroy(projection);
    }
}
unsafe fn projection() -> *mut OpenIec61850SclValueProjection {
    unsafe { projection_profile(false) }
}
unsafe fn projection_profile(array: bool) -> *mut OpenIec61850SclValueProjection {
    let xml=include_str!("../../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid").replace("<DataSet name=",r#"<Inputs><ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="MMS" srcCBName="report"/></Inputs><DataSet name="#);
    let xml = if array {
        xml.replace(
            r#"<DA name="stVal" bType="BOOLEAN""#,
            r#"<DA name="stVal" count="2" bType="BOOLEAN""#,
        )
    } else {
        xml
    };
    let selection = super::super::OpenIec61850SclInputSelection { input: 0, index: 1 };
    let row = 0;
    let input = OpenIec61850SclReportInput {
        xml: span(xml.as_bytes()),
        kind: span(b"cid"),
        edition: 21,
        rows: &raw const row,
        row_count: 1,
        selections: if array {
            &raw const selection
        } else {
            std::ptr::null()
        },
        selection_count: usize::from(array),
        instance: 1,
    };
    let mut plan = std::ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_create(input, &raw mut plan) },
        0
    );
    let mut schema = Vec::new();
    let description = if array {
        TypeDescription::Array {
            count: 2,
            element: Box::new(TypeDescription::Boolean),
        }
    } else {
        TypeDescription::Boolean
    };
    encode_type(&description, TypeLimits::default(), &mut schema).unwrap();
    let schemas = [span(&schema)];
    let mut projection = std::ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_report_value_projection_create(
                plan,
                span(b"Events2"),
                schemas.as_ptr(),
                1,
                &raw mut projection,
            )
        },
        0
    );
    let mut sentinel = projection;
    assert_ne!(
        unsafe {
            openiec61850_scl_report_value_projection_create(
                plan,
                span(b"Events2"),
                schemas.as_ptr(),
                0,
                &raw mut sentinel,
            )
        },
        0
    );
    assert_eq!(sentinel, projection);
    unsafe {
        openiec61850_scl_report_inputs_destroy(plan);
    }
    projection
}
#[test]
fn c_columns_publish_detached_results_and_preserve_outputs_on_errors() {
    unsafe {
        let projection = projection();
        let mut encoded = vec![0x83, 1, 1];
        let columns = [span(&encoded)];
        let mut values = std::ptr::null_mut();
        assert_eq!(
            openiec61850_scl_value_projection_columns(
                projection,
                columns.as_ptr(),
                1,
                &raw mut values
            ),
            0
        );
        encoded.fill(0);
        let mut sentinel = values;
        assert_ne!(
            openiec61850_scl_value_projection_columns(
                projection,
                columns.as_ptr(),
                1,
                &raw mut sentinel
            ),
            0
        );
        assert_eq!(sentinel, values);
        assert_eq!(
            openiec61850_scl_value_projection_columns(
                projection,
                columns.as_ptr(),
                1,
                projection.cast()
            ),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            openiec61850_scl_value_projection_goose(
                projection,
                span(&[0x83, 1, 0]),
                1,
                &raw mut sentinel
            ),
            OPENIEC61850_STATUS_INVALID_STATE
        );
        openiec61850_scl_value_projection_destroy(projection);
        inspect_result(values);
        openiec61850_projected_values_destroy(values);
    }
}
#[test]
fn c_report_projection_checks_identity_revision_class_and_completeness() {
    use openiec61850_mms::{
        ied::{report_data::IedReport, report_monitor::ReportUpdate},
        variable_access::information_report::{InformationReportLimits, OwnedInformationReport},
    };
    let wire=b"\xa3\x29\xa0\x27\xa1\x05\x80\x03RPT\xa0\x1e\x8a\x07Events2\x84\x03\x06\x00\x00\x84\x02\x04\xf0\x83\x01\x00\x83\x01\x00\x83\x01\x00\x83\x01\x00";
    let owned = OwnedInformationReport::decode(wire, InformationReportLimits::default()).unwrap();
    let mut report = IedReport::decode(&owned, ReportClass::Unbuffered, 4).unwrap();
    report.data_set = Some("TestIEDLD0/LLN0$events".into());
    report.configuration_revision = Some(1);
    report.member_count = 1;
    report.members.truncate(1);
    unsafe {
        let projection = projection();
        for variant in 0..6 {
            let mut report = report.clone();
            match variant {
                0 => {}
                1 => report.report_id = "foreign".into(),
                2 => report.configuration_revision = Some(9),
                3 => report.class = ReportClass::Buffered,
                4 => report.members.clear(),
                _ => report.data_set = Some("foreign/LLN0$events".into()),
            }
            let monitor = typed_reports::snapshot(ReportUpdate {
                report,
                resynchronized: true,
            })
            .unwrap();
            let monitor = Box::into_raw(Box::new(monitor));
            let mut result = std::ptr::null_mut();
            let status =
                openiec61850_scl_value_projection_report(projection, monitor, &raw mut result);
            if variant == 0 {
                assert_eq!(status, 0);
                openiec61850_projected_values_destroy(result);
            } else {
                assert_ne!(status, 0);
                assert!(result.is_null());
            }
            drop(Box::from_raw(monitor));
        }
        openiec61850_scl_value_projection_destroy(projection);
    }
}
#[test]
fn scalar_metadata_preserves_ieee_integer_bits_and_composite_shape() {
    let cases = [
        OwnedData::Integer(-7),
        OwnedData::Unsigned(u64::MAX),
        OwnedData::FloatingPoint(vec![8, 0x7f, 0xc0, 0x12, 0x34]),
        OwnedData::FloatingPoint(vec![11, 0xff, 0xf8, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]),
        OwnedData::BitString {
            unused_bits: 3,
            bytes: vec![0xf8],
        },
        OwnedData::Array(vec![OwnedData::Boolean(true)]),
    ];
    let values = values::encode(cases.iter().map(OwnedData::borrow_data).collect()).unwrap();
    let values = Box::into_raw(Box::new(values));
    let mut metadata = OpenIec61850ProjectedValue::default();
    unsafe {
        assert_eq!(
            openiec61850_projected_values_get(values, 0, &raw mut metadata),
            0
        );
        assert_eq!(metadata.integer, -7);
        assert_eq!(
            openiec61850_projected_values_get(values, 1, &raw mut metadata),
            0
        );
        assert_eq!(metadata.unsigned_value, u64::MAX);
        assert_eq!(
            openiec61850_projected_values_get(values, 2, &raw mut metadata),
            0
        );
        assert_eq!((metadata.bits, metadata.float_bits), (32, 0x7fc0_1234));
        assert_eq!(
            openiec61850_projected_values_get(values, 3, &raw mut metadata),
            0
        );
        assert_eq!(
            (metadata.bits, metadata.float_bits),
            (64, 0xfff8_1234_5678_9abc)
        );
        assert_eq!(
            openiec61850_projected_values_get(values, 4, &raw mut metadata),
            0
        );
        assert_eq!(metadata.bits, 5);
        assert_eq!(
            openiec61850_projected_values_get(values, 5, &raw mut metadata),
            0
        );
        assert_eq!((metadata.kind, metadata.children), (1, 1));
        openiec61850_projected_values_destroy(values);
    }
    let array = OwnedData::Array(vec![OwnedData::Boolean(false); 1024]);
    assert!(values::encode(vec![array.borrow_data(); 65]).is_err());
    let mut encoded = Vec::new();
    encode_data(&Data::Boolean(false), &mut encoded).unwrap();
    assert_eq!(encoded, [0x83, 1, 0]);
}

#[test]
fn c_array_projection_selects_exact_element_and_rejects_wrong_cardinality() {
    unsafe {
        let projection = projection_profile(true);
        let encoded = [0xa1, 6, 0x83, 1, 0, 0x83, 1, 0xff];
        let columns = [span(&encoded)];
        let mut values = std::ptr::null_mut();
        assert_eq!(
            openiec61850_scl_value_projection_columns(
                projection,
                columns.as_ptr(),
                1,
                &raw mut values
            ),
            0
        );
        inspect_result(values);
        let malformed = [span(&[0xa1, 3, 0x83, 1, 0])];
        let mut sentinel = values;
        assert_ne!(
            openiec61850_scl_value_projection_columns(
                projection,
                malformed.as_ptr(),
                1,
                &raw mut sentinel
            ),
            0
        );
        assert_eq!(sentinel, values);
        openiec61850_projected_values_destroy(values);
        openiec61850_scl_value_projection_destroy(projection);
    }
}

#[test]
fn projection_transfer_preserves_failed_arguments_and_consumes_valid_report_once() {
    unsafe {
        let mut projection = projection();
        let original = projection;
        let mut state = std::ptr::null_mut();
        assert_eq!(
            openiec61850_scl_report_state_take_projection(
                &raw mut projection,
                std::ptr::null_mut()
            ),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(projection, original);
        assert_eq!(
            openiec61850_scl_report_state_take_projection(
                &raw mut projection,
                std::ptr::addr_of_mut!(projection).cast()
            ),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(projection, original);
        let source = std::mem::replace(&mut (*projection).source, Source::Goose);
        assert_eq!(
            openiec61850_scl_report_state_take_projection(&raw mut projection, &raw mut state),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(projection, original);
        assert!(state.is_null());
        (*projection).source = source;
        assert_eq!(
            openiec61850_scl_report_state_take_projection(&raw mut projection, &raw mut state),
            0
        );
        assert!(projection.is_null());
        assert!(!state.is_null());
        let mut ready = 99;
        assert_eq!(
            openiec61850_scl_report_state_ready(state, &raw mut ready),
            0
        );
        assert_eq!(ready, 0);
        let mut sentinel = state;
        assert_eq!(
            openiec61850_scl_report_state_take_projection(&raw mut projection, &raw mut sentinel),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(sentinel, state);
        openiec61850_scl_report_state_destroy(state);
    }
}

unsafe fn inspect_result(values: *mut OpenIec61850ProjectedValues) {
    unsafe {
        let mut count = 0;
        assert_eq!(
            openiec61850_projected_values_count(values, &raw mut count),
            0
        );
        assert_eq!(count, 1);
        let mut metadata = OpenIec61850ProjectedValue::default();
        assert_eq!(
            openiec61850_projected_values_get(values, 0, &raw mut metadata),
            0
        );
        assert_eq!(
            (
                metadata.kind,
                metadata.unsigned_value,
                metadata.encoded_octets
            ),
            (3, 1, 3)
        );
        assert_ne!(
            openiec61850_projected_values_get(values, 1, &raw mut metadata),
            0
        );
        assert_eq!(metadata.kind, 3);
        assert_eq!(
            openiec61850_projected_values_get(values, 0, values.cast()),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        let mut buffer = [0x55; 8];
        let mut required = 99;
        assert_eq!(
            openiec61850_projected_values_copy(
                values,
                0,
                0,
                buffer.as_mut_ptr(),
                2,
                &raw mut required
            ),
            crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(required, 3);
        assert_eq!(buffer, [0x55; 8]);
        assert_eq!(
            openiec61850_projected_values_copy(
                values,
                0,
                0,
                buffer.as_mut_ptr(),
                8,
                &raw mut required
            ),
            0
        );
        assert_eq!(&buffer[..3], &[0x83, 1, 0xff]);
        assert_eq!(
            openiec61850_projected_values_copy(
                values,
                0,
                1,
                buffer.as_mut_ptr(),
                8,
                &raw mut required
            ),
            0
        );
        assert_eq!(required, 1);
        assert_eq!(buffer[0], 0xff);
        let before = buffer;
        assert_eq!(
            openiec61850_projected_values_copy(
                values,
                0,
                0,
                buffer.as_mut_ptr(),
                8,
                buffer.as_mut_ptr().cast()
            ),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(buffer, before);
    }
}
