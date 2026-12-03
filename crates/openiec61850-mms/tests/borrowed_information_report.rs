//! Core InformationReport wire, quota, ownership and atomic-output regressions.
use openiec61850_mms::{
    data::BorrowedData,
    variable_access::{information_report::*, *},
};

// Existing independent URCB wire fixture; provenance remains in the codec peer test.
const REPORT: &[u8] = b"\xa3\x29\xa0\x27\xa1\x05\x80\x03RPT\xa0\x1e\x8a\x07Events2\x84\x03\x06\x00\x00\x84\x02\x04\xf0\x83\x01\x00\x83\x01\x00\x83\x01\x00\x83\x01\x00";

#[test]
fn peer_fixture_complete_validation_exact_iterator_and_atomic_output() {
    let limits = InformationReportLimits::default();
    let report = decode_information_report_borrowed(REPORT, limits).unwrap();
    assert_eq!(
        report.variables,
        BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT"))
    );
    let mut results = report.results.iter();
    assert_eq!(results.len(), 7);
    assert_eq!(
        results.next(),
        Some(BorrowedAccessResult::Success(BorrowedData::VisibleString(
            b"Events2"
        )))
    );
    assert_eq!(results.clone().count(), 6);
    assert_eq!(
        results.nth(5),
        Some(BorrowedAccessResult::Success(BorrowedData::Boolean(false)))
    );
    assert_eq!(results.next(), None);
    assert_eq!(results.next(), None);
    let mut output = [0xa5; 64];
    let length = encode_information_report_into(report, limits, &mut output).unwrap();
    assert_eq!(&output[..length], REPORT);
    assert_eq!(&output[length..], &[0xa5; 21]);
    let mut short = [0x5a; 42];
    assert!(matches!(
        encode_information_report_into(report, limits, &mut short),
        Err(VariableAccessError::BerSlice(
            openiec61850_ber::SliceEncodeError::BufferTooSmall { required: 43 }
        ))
    ));
    assert_eq!(short, [0x5a; 42]);
}

#[test]
fn explicit_variables_alternate_access_nested_data_and_failures_roundtrip() {
    let steps = [
        AlternateAccessStep::Component(b"mag"),
        AlternateAccessStep::Index(0),
    ];
    let variables = [
        BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"MMXU1$MX$A",
            },
            alternate_access: Some(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&steps),
            )),
        },
        BorrowedVariableSpecification {
            name: ObjectName::AssociationSpecific(b"x"),
            alternate_access: None,
        },
    ];
    let children = [BorrowedData::Integer(4), BorrowedData::Boolean(true)];
    let results = [
        BorrowedAccessResult::Success(BorrowedData::Structure(
            openiec61850_mms::data::BorrowedDataValues::from_slice(&children),
        )),
        BorrowedAccessResult::Failure(-1),
    ];
    let report = BorrowedInformationReport {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
            &variables,
        )),
        results: BorrowedAccessResults::from_slice(&results),
    };
    let limits = InformationReportLimits::default();
    let mut output = [0; 256];
    let length = encode_information_report_into(report, limits, &mut output).unwrap();
    assert_eq!(
        decode_information_report_borrowed(&output[..length], limits).unwrap(),
        report
    );
    let depth = InformationReportLimits {
        variables: VariableAccessLimits {
            data: openiec61850_mms::data::DataLimits {
                max_depth: 0,
                ..limits.variables.data
            },
            ..limits.variables
        },
        ..limits
    };
    assert!(decode_information_report_borrowed(&output[..length], depth).is_err());
}

#[test]
fn invalid_count_names_values_and_limits_preserve_output() {
    let names = [ObjectName::VmdSpecific(b"x")];
    let values = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
    let report = BorrowedInformationReport {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names)),
        results: BorrowedAccessResults::from_slice(&values),
    };
    let limits = InformationReportLimits::default();
    let bad_names = [ObjectName::VmdSpecific(b"\0")];
    let bad_values = [BorrowedAccessResult::Success(BorrowedData::UtcTime(
        &[0; 7],
    ))];
    for (candidate, quotas) in [
        (
            BorrowedInformationReport {
                results: BorrowedAccessResults::from_slice(&[]),
                ..report
            },
            limits,
        ),
        (
            BorrowedInformationReport {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &bad_names,
                )),
                ..report
            },
            limits,
        ),
        (
            BorrowedInformationReport {
                results: BorrowedAccessResults::from_slice(&bad_values),
                ..report
            },
            limits,
        ),
        (
            report,
            InformationReportLimits {
                max_pdu_size: 1,
                ..limits
            },
        ),
        (
            report,
            InformationReportLimits {
                variables: VariableAccessLimits {
                    max_items: 0,
                    ..limits.variables
                },
                ..limits
            },
        ),
    ] {
        let mut output = [0x5a; 256];
        assert!(encode_information_report_into(candidate, quotas, &mut output).is_err());
        assert_eq!(output, [0x5a; 256]);
    }
}

#[test]
fn malformed_envelopes_late_data_and_quotas_fail_before_exposing_views() {
    let limits = InformationReportLimits::default();
    for offset in [0, 2, 11, 40] {
        let mut malformed = REPORT.to_vec();
        malformed[offset] = 0;
        assert!(decode_information_report_borrowed(&malformed, limits).is_err());
    }
    for length in 0..REPORT.len() {
        assert!(decode_information_report_borrowed(&REPORT[..length], limits).is_err());
    }
    let mut trailing = REPORT.to_vec();
    trailing.push(0);
    assert!(decode_information_report_borrowed(&trailing, limits).is_err());
    for quotas in [
        InformationReportLimits {
            max_pdu_size: 42,
            ..limits
        },
        InformationReportLimits {
            variables: VariableAccessLimits {
                max_items: 6,
                ..limits.variables
            },
            ..limits
        },
    ] {
        assert!(decode_information_report_borrowed(REPORT, quotas).is_err());
    }
    // Explicit variable count one, empty results: decode must reject, even though both fields parse.
    assert_eq!(
        decode_information_report_borrowed(
            b"\xa3\x0d\xa0\x0b\xa0\x07\x30\x05\xa0\x03\x80\x01x\xa0\x00",
            limits
        ),
        Err(VariableAccessError::MissingField(
            "information-report result count"
        ))
    );
}

#[cfg(feature = "alloc")]
#[test]
fn owned_and_core_profiles_share_wire_and_validation() {
    let limits = InformationReportLimits::default();
    let owned = decode_information_report(REPORT, limits).unwrap();
    let core = decode_information_report_borrowed(REPORT, limits).unwrap();
    assert_eq!(
        core.results
            .iter()
            .map(BorrowedAccessResult::to_owned)
            .collect::<Vec<_>>(),
        owned.results
    );
    let mut output = vec![0x5a];
    encode_information_report(&owned, limits, &mut output).unwrap();
    assert_eq!(&output[1..], REPORT);
    let saved = output.clone();
    assert!(
        encode_information_report(
            &owned,
            InformationReportLimits {
                max_pdu_size: 42,
                ..limits
            },
            &mut output
        )
        .is_err()
    );
    assert_eq!(output, saved);
    let detached = OwnedInformationReport::decode(REPORT, limits).unwrap();
    assert_eq!(detached.as_borrowed(), owned);
    assert_eq!(detached.as_core(), core);
}
