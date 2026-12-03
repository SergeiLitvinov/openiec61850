//! Original producer fixtures: all OptFlds profiles, exact legacy fields and atomic refusal.
use openiec61850_mms::{
    BitString,
    caller_ied::report::*,
    data::{BorrowedData, BorrowedDataValues},
    variable_access::{
        BorrowedAccessResult as ResultValue, BorrowedAccessResults, BorrowedVariableAccess,
        ObjectName, information_report::*,
    },
};
fn header(class: ReportClass, options: [u8; 2]) -> CallerIedReportHeader<'static> {
    CallerIedReportHeader {
        report_id: "r",
        class,
        options,
        sequence: Some(if class == ReportClass::Buffered {
            65535
        } else {
            255
        }),
        timestamp: Some(&[0, 0, 0, 1, 0, 0]),
        data_set: Some("LD/LLN0.ds"),
        buffer_overflow: Some(true),
        entry_id: Some(&[0, 0, 0, 0, 0, 0, 0, 7]),
        configuration_revision: Some(3),
        subsequence: Some(2),
        more_segments: options[1] & 0x40 != 0,
        member_count: 10,
    }
}
fn members() -> [CallerReportMember<'static>; 2] {
    [
        CallerReportMember {
            index: 0,
            reference: Some("LD/X.a"),
            value: ResultValue::Success(BorrowedData::Boolean(true)),
            reason: Some(0x60),
        },
        CallerReportMember {
            index: 9,
            reference: Some("LD/X.b"),
            value: ResultValue::Failure(3),
            reason: Some(4),
        },
    ]
}
#[test]
fn every_option_profile_round_trips_both_classes_and_preserves_scratch_tail() {
    for class in [ReportClass::Buffered, ReportClass::Unbuffered] {
        for bits in 0..512u16 {
            let header = header(class, (bits << 6).to_be_bytes());
            let values = members();
            let mut inclusion = [0xa5; 4];
            let limits = CallerIedReportEncodeLimits::default();
            let size = ied_report_size(header, &values, &mut inclusion, limits).unwrap();
            let mut output = [0xa5; 1024];
            let used = encode_ied_report_into(header, &values, &mut inclusion, limits, &mut output)
                .unwrap();
            assert_eq!(size, used);
            assert!(output[used..].iter().all(|b| *b == 0xa5));
            assert_eq!(inclusion, [0x80, 0x40, 0xa5, 0xa5]);
            let envelope =
                decode_information_report_borrowed(&output[..used], limits.report).unwrap();
            let decoded = CallerIedReport::decode(envelope, class, 10).unwrap();
            assert_eq!(decoded.options(), header.options);
            assert_eq!(decoded.member_count, 10);
            assert_eq!(
                decoded.sequence,
                (bits & 256 != 0).then_some(header.sequence.unwrap())
            );
            assert_eq!(decoded.timestamp.is_some(), bits & 128 != 0);
            assert_eq!(decoded.data_set.is_some(), bits & 32 != 0);
            assert_eq!(decoded.subsequence, (bits & 1 != 0).then_some(2));
            assert_eq!(decoded.more_segments, bits & 1 != 0);
            for (actual, expected) in decoded.members().zip(values) {
                assert_eq!(actual.index, expected.index);
                assert_eq!(actual.value, expected.value);
                assert_eq!(
                    actual.reference,
                    expected.reference.filter(|_| bits & 16 != 0)
                );
                assert_eq!(actual.reason, expected.reason.filter(|_| bits & 64 != 0));
            }
        }
    }
}

#[test]
fn producer_text_profile_matches_semantic_parser_before_publication() {
    let boundary = "r".repeat(129);
    let overlong = "r".repeat(130);
    let valid = CallerIedReportHeader {
        report_id: &boundary,
        data_set: Some(&boundary),
        ..header(ReportClass::Unbuffered, [0x0c, 0])
    };
    let values = members().map(|member| CallerReportMember {
        reference: Some(&boundary),
        ..member
    });
    let limits = CallerIedReportEncodeLimits::default();
    let mut output = [0xa5; 1024];
    let count = encode_ied_report_into(valid, &values, &mut [0; 2], limits, &mut output).unwrap();
    let envelope = decode_information_report_borrowed(&output[..count], limits.report).unwrap();
    let report = CallerIedReport::decode(envelope, ReportClass::Unbuffered, 10).unwrap();
    assert_eq!(report.report_id, boundary);
    assert_eq!(report.data_set, Some(boundary.as_str()));
    assert!(
        report
            .members()
            .all(|m| m.reference == Some(boundary.as_str()))
    );
    for bad in [
        overlong.as_str(),
        "control\n",
        "delete\u{7f}",
        "non-ascii é",
    ] {
        for bad_header in [
            CallerIedReportHeader {
                report_id: bad,
                ..valid
            },
            CallerIedReportHeader {
                data_set: Some(bad),
                ..valid
            },
        ] {
            let mut output = [0xa5; 1024];
            assert!(ied_report_size(bad_header, &values, &mut [0; 2], limits).is_err());
            assert!(
                encode_ied_report_into(bad_header, &values, &mut [0; 2], limits, &mut output)
                    .is_err()
            );
            assert_eq!(output, [0xa5; 1024]);
        }
        let bad_values = [
            values[0],
            CallerReportMember {
                reference: Some(bad),
                ..values[1]
            },
        ];
        let mut output = [0xa5; 1024];
        assert!(
            encode_ied_report_into(valid, &bad_values, &mut [0; 2], limits, &mut output).is_err()
        );
        assert_eq!(output, [0xa5; 1024]);
    }
    // Disabled metadata/reference fields are neither emitted nor assigned extra restrictions.
    let unused = CallerIedReportHeader {
        report_id: "r",
        options: [0, 0],
        data_set: Some(&overlong),
        ..valid
    };
    let values = values.map(|m| CallerReportMember {
        reference: Some(&overlong),
        ..m
    });
    let count = encode_ied_report_into(unused, &values, &mut [0; 2], limits, &mut output).unwrap();
    let envelope = decode_information_report_borrowed(&output[..count], limits.report).unwrap();
    let report = CallerIedReport::decode(envelope, ReportClass::Unbuffered, 10).unwrap();
    assert!(report.data_set.is_none());
    assert!(report.members().all(|m| m.reference.is_none()));
}
#[test]
fn exact_mms_fields_match_explicit_original_fixture() {
    let header = header(ReportClass::Buffered, [0x7f, 0xc0]);
    let values = members();
    let bits = |bytes, unused_bits| {
        ResultValue::Success(BorrowedData::BitString(BitString { bytes, unused_bits }))
    };
    let expected = [
        ResultValue::Success(BorrowedData::VisibleString(b"r")),
        bits(&[0x7f, 0xc0], 6),
        ResultValue::Success(BorrowedData::Unsigned(65535)),
        ResultValue::Success(BorrowedData::BinaryTime(&[0, 0, 0, 1, 0, 0])),
        ResultValue::Success(BorrowedData::VisibleString(b"LD/LLN0.ds")),
        ResultValue::Success(BorrowedData::Boolean(true)),
        ResultValue::Success(BorrowedData::OctetString(&[0, 0, 0, 0, 0, 0, 0, 7])),
        ResultValue::Success(BorrowedData::Unsigned(3)),
        ResultValue::Success(BorrowedData::Unsigned(2)),
        ResultValue::Success(BorrowedData::Boolean(true)),
        bits(&[0x80, 0x40], 6),
        ResultValue::Success(BorrowedData::VisibleString(b"LD/X.a")),
        ResultValue::Success(BorrowedData::VisibleString(b"LD/X.b")),
        values[0].value,
        values[1].value,
        bits(&[0x60], 2),
        bits(&[4], 2),
    ];
    let limits = CallerIedReportEncodeLimits::default();
    let mut legacy = [0; 1024];
    let count = encode_information_report_into(
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: BorrowedAccessResults::from_slice(&expected),
        },
        limits.report,
        &mut legacy,
    )
    .unwrap();
    let mut output = [0; 1024];
    let used = encode_ied_report_into(header, &values, &mut [0; 2], limits, &mut output).unwrap();
    assert_eq!(&output[..used], &legacy[..count]);
}
#[test]
fn invalid_metadata_values_quotas_and_every_short_output_preserve_bytes() {
    let valid = header(ReportClass::Unbuffered, [0x7f, 0xc0]);
    let values = members();
    let limits = CallerIedReportEncodeLimits::default();
    let required = ied_report_size(valid, &values, &mut [0; 2], limits).unwrap();
    for capacity in 0..required {
        let mut output = [0xa5; 1024];
        assert!(
            encode_ied_report_into(valid, &values, &mut [0; 2], limits, &mut output[..capacity])
                .is_err()
        );
        assert_eq!(output, [0xa5; 1024]);
    }
    for invalid in [
        CallerIedReportHeader {
            sequence: Some(256),
            ..valid
        },
        CallerIedReportHeader {
            timestamp: None,
            ..valid
        },
        CallerIedReportHeader {
            options: [0x7f, 0xc1],
            ..valid
        },
        CallerIedReportHeader {
            options: [0xff, 0xc0],
            ..valid
        },
        CallerIedReportHeader {
            member_count: 9,
            ..valid
        },
    ] {
        let mut output = [0xa5; 1024];
        assert!(
            encode_ied_report_into(invalid, &values, &mut [0; 2], limits, &mut output).is_err()
        );
        assert_eq!(output, [0xa5; 1024]);
    }
    let nested = [BorrowedData::Boolean(true), BorrowedData::Boolean(false)];
    let malformed = [
        CallerReportMember {
            value: ResultValue::Success(BorrowedData::BitString(BitString {
                unused_bits: 8,
                bytes: &[0],
            })),
            ..values[0]
        },
        values[1],
    ];
    let complex = [
        CallerReportMember {
            value: ResultValue::Success(BorrowedData::Structure(BorrowedDataValues::from_slice(
                &nested,
            ))),
            ..values[0]
        },
        values[1],
    ];
    for mut values in [malformed, [values[1], values[0]], [values[0]; 2], complex] {
        let mut output = [0xa5; 1024];
        let mut limited = limits;
        limited.report.variables.data.max_values = 1;
        assert!(encode_ied_report_into(valid, &values, &mut [0; 2], limited, &mut output).is_err());
        assert_eq!(output, [0xa5; 1024]);
        values[0].reason = None;
        assert!(encode_ied_report_into(valid, &values, &mut [0; 2], limits, &mut output).is_err());
    }
}
#[test]
fn empty_data_set_and_refused_reference_or_reason_are_explicit() {
    let mut output = [0xa5; 256];
    let limits = CallerIedReportEncodeLimits::default();
    let empty = CallerIedReportHeader {
        member_count: 0,
        ..header(ReportClass::Unbuffered, [0, 0])
    };
    let used = encode_ied_report_into(empty, &[], &mut [], limits, &mut output).unwrap();
    let decoded = decode_information_report_borrowed(&output[..used], limits.report).unwrap();
    assert_eq!(
        CallerIedReport::decode(decoded, empty.class, 0)
            .unwrap()
            .members()
            .len(),
        0
    );
    let valid = header(ReportClass::Buffered, [0x7f, 0xc0]);
    let mut values = members();
    for changed in [
        CallerReportMember {
            reference: None,
            ..values[0]
        },
        CallerReportMember {
            reason: Some(0x80),
            ..values[0]
        },
    ] {
        values[0] = changed;
        let mut refused = [0xa5; 256];
        assert!(encode_ied_report_into(valid, &values, &mut [0; 2], limits, &mut refused).is_err());
        assert_eq!(refused, [0xa5; 256]);
    }
    assert!(encode_ied_report_into(valid, &members(), &mut [0; 1], limits, &mut output).is_err());
}
