//! Original typed delta/ownership fixtures; wire interoperability remains a separate gate.
use super::*;
use crate::application::{
    OpenIec61850ProjectedValue, OpenIec61850SclReportInput, openiec61850_projected_values_destroy,
    openiec61850_projected_values_get, openiec61850_report_monitor_consume,
    openiec61850_scl_report_inputs_create, openiec61850_scl_report_inputs_destroy,
};
use openiec61850_mms::{
    ied::{
        report_data::{IedReport, ReportClass},
        report_monitor::ReportUpdate,
    },
    runner::{OwnedData, ReadResult},
    variable_access::{
        information_report::{InformationReportLimits, OwnedInformationReport},
        type_description::{TypeDescription, TypeLimits, encode_type},
    },
};
fn span(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
unsafe fn state(class: ReportClass) -> *mut OpenIec61850SclReportState {
    let mut xml=include_str!("../../../../../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid").replace("<DataSet name=",r#"<Inputs><ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="MMS" srcCBName="report"/></Inputs><DataSet name="#);
    for name in ["other1", "other2", "other3"] {
        xml=xml.replace("</DataSet>",&format!(r#"<FCDA ldInst="LD0" lnClass="LLN0" doName="Mod" daName="{name}" fc="ST"/></DataSet>"#));
        xml = xml.replace(
            "</DOType>",
            &format!(r#"<DA name="{name}" bType="BOOLEAN" fc="ST"/></DOType>"#),
        );
    }
    if class == ReportClass::Buffered {
        xml = xml.replace(r#"buffered="false""#, r#"buffered="true""#);
    }
    let row = 0;
    let input = OpenIec61850SclReportInput {
        xml: span(xml.as_bytes()),
        kind: span(b"cid"),
        edition: 21,
        rows: &raw const row,
        row_count: 1,
        selections: std::ptr::null(),
        selection_count: 0,
        instance: 1,
    };
    let mut plan = std::ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_report_inputs_create(input, &raw mut plan) },
        0
    );
    let mut schema = Vec::new();
    encode_type(
        &TypeDescription::Boolean,
        TypeLimits::default(),
        &mut schema,
    )
    .unwrap();
    let schemas = [span(&schema); 4];
    let mut state = std::ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_report_state_create(
                plan,
                span(b"Events2"),
                schemas.as_ptr(),
                4,
                &raw mut state,
            )
        },
        0
    );
    let mut sentinel = state;
    assert_ne!(
        unsafe {
            openiec61850_scl_report_state_create(
                plan,
                span(b"Events2"),
                schemas.as_ptr(),
                0,
                &raw mut sentinel,
            )
        },
        0
    );
    assert_eq!(sentinel, state);
    unsafe {
        openiec61850_scl_report_inputs_destroy(plan);
    }
    state
}
fn update(class: ReportClass, sequence: u16, gi: bool) -> ReportUpdate {
    let wire=b"\xa3\x29\xa0\x27\xa1\x05\x80\x03RPT\xa0\x1e\x8a\x07Events2\x84\x03\x06\x00\x00\x84\x02\x04\xf0\x83\x01\x00\x83\x01\x00\x83\x01\x00\x83\x01\x00";
    let owned = OwnedInformationReport::decode(wire, InformationReportLimits::default()).unwrap();
    let mut report = IedReport::decode(&owned, class, 4).unwrap();
    report.sequence = Some(sequence);
    report.configuration_revision = Some(1);
    report.data_set = Some("TestIEDLD0/LLN0$events".into());
    for member in &mut report.members {
        member.reason = Some(if gi { 4 } else { 0x40 });
    }
    ReportUpdate {
        report,
        resynchronized: gi,
    }
}
fn monitor(update: ReportUpdate) -> *mut OpenIec61850ReportMonitor {
    Box::into_raw(Box::new(typed_reports::snapshot(update).unwrap()))
}
unsafe fn ready(state: *mut OpenIec61850SclReportState) -> u8 {
    let mut value = 99;
    assert_eq!(
        unsafe { openiec61850_scl_report_state_ready(state, &raw mut value) },
        0
    );
    value
}
unsafe fn value(state: *mut OpenIec61850SclReportState) -> u64 {
    let mut values = std::ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_report_state_values(state, &raw mut values) },
        0
    );
    let mut scalar = OpenIec61850ProjectedValue::default();
    assert_eq!(
        unsafe { openiec61850_projected_values_get(values, 0, &raw mut scalar) },
        0
    );
    unsafe {
        openiec61850_projected_values_destroy(values);
    }
    scalar.unsigned_value
}
#[test]
fn c_state_admits_gi_rollover_sparse_updates_and_invalidates_duplicate_slot() {
    for (class, last) in [
        (ReportClass::Unbuffered, 255),
        (ReportClass::Buffered, 65535),
    ] {
        unsafe {
            let state = state(class);
            assert_eq!(ready(state), 0);
            let gi = monitor(update(class, last, true));
            assert_eq!(openiec61850_scl_report_state_apply(state, gi), 0);
            assert_eq!(ready(state), 1);
            let mut detached = std::ptr::null_mut();
            assert_eq!(
                openiec61850_scl_report_state_values(state, &raw mut detached),
                0
            );
            assert_eq!(
                openiec61850_scl_report_state_values(state, state.cast()),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(openiec61850_report_monitor_consume(gi), 0);
            drop(Box::from_raw(gi));
            let mut delta = update(class, 0, false);
            delta.report.members.truncate(1);
            delta.report.members[0].value = ReadResult::Success(OwnedData::Boolean(true));
            let delta = monitor(delta);
            assert_eq!(openiec61850_scl_report_state_apply(state, delta), 0);
            assert_eq!(value(state), 1);
            assert_ne!(openiec61850_scl_report_state_apply(state, delta), 0);
            assert_eq!(ready(state), 0);
            drop(Box::from_raw(delta));
            let gi = monitor(update(class, 8, true));
            assert_eq!(openiec61850_scl_report_state_apply(state, gi), 0);
            assert_ne!(openiec61850_scl_report_state_apply(state, gi), 0);
            assert_eq!(ready(state), 0);
            drop(Box::from_raw(gi));
            let gi = monitor(update(class, 9, true));
            assert_eq!(openiec61850_scl_report_state_apply(state, gi), 0);
            assert_eq!(openiec61850_scl_report_state_reset(state), 0);
            assert_eq!(ready(state), 0);
            drop(Box::from_raw(gi));
            openiec61850_scl_report_state_destroy(state);
            let mut scalar = OpenIec61850ProjectedValue::default();
            assert_eq!(
                openiec61850_projected_values_get(detached, 0, &raw mut scalar),
                0
            );
            assert_eq!(scalar.unsigned_value, 0);
            openiec61850_projected_values_destroy(detached);
        }
    }
}
#[test]
fn c_state_rejects_gap_schema_revision_partial_gi_and_consumed_slot() {
    let class = ReportClass::Unbuffered;
    for variant in 0..5 {
        unsafe {
            let state = state(class);
            let gi = monitor(update(class, 0, true));
            assert_eq!(openiec61850_scl_report_state_apply(state, gi), 0);
            drop(Box::from_raw(gi));
            let mut bad = update(class, 1, false);
            match variant {
                0 => bad.report.sequence = Some(3),
                1 => bad.report.members[3].value = ReadResult::Success(OwnedData::Integer(1)),
                2 => bad.report.configuration_revision = Some(2),
                3 => {
                    bad.resynchronized = true;
                    bad.report.members.pop();
                }
                _ => {}
            }
            let bad = monitor(bad);
            if variant == 4 {
                assert_eq!(openiec61850_report_monitor_consume(bad), 0);
            }
            assert_ne!(openiec61850_scl_report_state_apply(state, bad), 0);
            assert_eq!(ready(state), 0);
            let mut values = std::ptr::null_mut();
            assert_ne!(
                openiec61850_scl_report_state_values(state, &raw mut values),
                0
            );
            assert!(values.is_null());
            drop(Box::from_raw(bad));
            let gi = monitor(update(class, 4, true));
            assert_eq!(openiec61850_scl_report_state_apply(state, gi), 0);
            assert_eq!(value(state), 0);
            drop(Box::from_raw(gi));
            openiec61850_scl_report_state_destroy(state);
        }
    }
}
