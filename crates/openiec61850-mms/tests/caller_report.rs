//! Shared IEC report grammar: complete field order, sparse indices and malformed tails.
use openiec61850_mms::{
    BitString,
    caller_ied::report::*,
    data::BorrowedData,
    variable_access::{information_report::*, *},
};
const ENVELOPE: BorrowedVariableAccess<'static> =
    BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT"));
fn input<'a>(fields: &'a [BorrowedAccessResult<'a>]) -> BorrowedInformationReport<'a> {
    BorrowedInformationReport {
        variables: ENVELOPE,
        results: BorrowedAccessResults::from_slice(fields),
    }
}
fn success(value: BorrowedData<'_>) -> BorrowedAccessResult<'_> {
    BorrowedAccessResult::Success(value)
}
fn bits(bytes: &[u8], unused_bits: u8) -> BorrowedAccessResult<'_> {
    success(BorrowedData::BitString(BitString { unused_bits, bytes }))
}

#[cfg(feature = "alloc")]
#[test]
fn direct_owned_detachment_survives_wire_reuse_with_nested_values_and_all_leaf_kinds() {
    use openiec61850_mms::{data::*, runner::OwnedData};
    let leaves = [
        BorrowedData::Boolean(true),
        BorrowedData::Integer(-7),
        BorrowedData::Unsigned(128),
        BorrowedData::BitString(BitString {
            unused_bits: 7,
            bytes: &[0x80],
        }),
        BorrowedData::FloatingPoint(&[8, 0x3f, 0x80, 0, 0]),
        BorrowedData::OctetString(b"bytes"),
        BorrowedData::VisibleString(b"text"),
        BorrowedData::GeneralizedTime(b"20261008000000Z"),
        BorrowedData::BinaryTime(&[1; 6]),
        BorrowedData::Bcd(-12),
        BorrowedData::BooleanArray(BitString {
            unused_bits: 7,
            bytes: &[0x80],
        }),
        BorrowedData::ObjectIdentifier(
            openiec61850_ber::ObjectIdentifierRef::from_arcs(&[1, 3, 6, 1, 4, 1, 61850]).unwrap(),
        ),
        BorrowedData::MmsString(b"string"),
        BorrowedData::UtcTime(&[0; 8]),
    ];
    let containers = [
        BorrowedData::Structure(BorrowedDataValues::from_slice(&leaves)),
        BorrowedData::Array(BorrowedDataValues::from_slice(&leaves)),
    ];
    let root = BorrowedData::Array(BorrowedDataValues::from_slice(&containers));
    let mut wire = [0; 512];
    let size = encode_data_into(root, &mut wire).unwrap();
    let expected = wire[..size].to_vec();
    let decoded = decode_data_borrowed(&wire[..size]).unwrap();
    let detached = OwnedData::from_core(decoded);
    wire.fill(0xa5);
    let mut output = Vec::new();
    encode_data(&detached.as_borrowed(), &mut output).unwrap();
    assert_eq!(output, expected);
}

#[test]
fn every_option_combination_keeps_the_same_conditional_field_order() {
    for mask in 0u16..512 {
        let options = [((mask << 6) >> 8) as u8, ((mask << 6) & 0xff) as u8];
        let enabled = |bit: usize| options[bit / 8] & (0x80 >> (bit % 8)) != 0;
        let mut fields = [BorrowedAccessResult::Failure(0); 17];
        let mut length = 0;
        let mut append = |field| {
            fields[length] = field;
            length += 1;
        };
        append(success(BorrowedData::VisibleString(b"id")));
        append(bits(&options, 6));
        if enabled(1) {
            append(success(BorrowedData::Unsigned(255)));
        }
        if enabled(2) {
            append(success(BorrowedData::BinaryTime(&[1; 6])));
        }
        if enabled(4) {
            append(success(BorrowedData::VisibleString(b"LD0/LLN0.ds")));
        }
        if enabled(6) {
            append(success(BorrowedData::Boolean(false)));
        }
        if enabled(7) {
            append(success(BorrowedData::OctetString(&[2; 8])));
        }
        if enabled(8) {
            append(success(BorrowedData::Unsigned(42)));
        }
        if enabled(9) {
            append(success(BorrowedData::Unsigned(0)));
            append(success(BorrowedData::Boolean(false)));
        }
        append(bits(&[0x80], 7));
        if enabled(5) {
            append(success(BorrowedData::VisibleString(b"LD0/LN.DO")));
        }
        append(success(BorrowedData::Integer(7)));
        if enabled(3) {
            append(bits(&[0x04], 2));
        }
        let report =
            CallerIedReport::decode(input(&fields[..length]), ReportClass::Unbuffered, 1).unwrap();
        assert_eq!(report.sequence, enabled(1).then_some(255));
        assert_eq!(report.timestamp, enabled(2).then_some([1; 6]));
        assert_eq!(report.data_set, enabled(4).then_some("LD0/LLN0.ds"));
        assert_eq!(report.buffer_overflow, enabled(6).then_some(false));
        assert_eq!(report.entry_id, enabled(7).then_some([2; 8]));
        assert_eq!(report.configuration_revision, enabled(8).then_some(42));
        assert_eq!(report.subsequence, enabled(9).then_some(0));
        let member = report.members().next().unwrap();
        assert_eq!(member.reference, enabled(5).then_some("LD0/LN.DO"));
        assert_eq!(member.reason, enabled(3).then_some(0x04));
        assert_eq!(member.value, success(BorrowedData::Integer(7)));
        assert_eq!(report.contains_general_interrogation(), enabled(3));
    }
}
#[test]
fn full_sparse_segment_preserves_references_failures_reasons_and_iterator_state() {
    let fields = [
        success(BorrowedData::VisibleString(b"events")),
        bits(&[0x7f, 0xc0], 6),
        success(BorrowedData::Unsigned(65535)),
        success(BorrowedData::BinaryTime(&[1; 6])),
        success(BorrowedData::VisibleString(b"LD0/LLN0.events")),
        success(BorrowedData::Boolean(false)),
        success(BorrowedData::OctetString(&[2; 8])),
        success(BorrowedData::Unsigned(42)),
        success(BorrowedData::Unsigned(0)),
        success(BorrowedData::Boolean(true)),
        bits(&[0xa0], 3),
        success(BorrowedData::VisibleString(b"LD0/LLN0.Mod.stVal")),
        success(BorrowedData::VisibleString(b"LD0/MMXU1.A")),
        success(BorrowedData::Integer(7)),
        BorrowedAccessResult::Failure(3),
        bits(&[0x04], 2),
        bits(&[0x40], 2),
    ];
    let mut wire = [0xa5; 256];
    let size = encode_information_report_into(
        input(&fields),
        InformationReportLimits::default(),
        &mut wire,
    )
    .unwrap();
    let envelope =
        decode_information_report_borrowed(&wire[..size], InformationReportLimits::default())
            .unwrap();
    assert!(matches!(
        CallerIedReport::decode(envelope, ReportClass::Unbuffered, 5),
        Err(ReportError::Malformed)
    ));
    assert!(matches!(
        CallerIedReport::decode(envelope, ReportClass::Buffered, 4),
        Err(ReportError::Limit)
    ));
    let report = CallerIedReport::decode(envelope, ReportClass::Buffered, 5).unwrap();
    assert_eq!(report.report_id, "events");
    assert_eq!(report.sequence, Some(65535));
    assert_eq!(report.timestamp, Some([1; 6]));
    assert_eq!(report.data_set, Some("LD0/LLN0.events"));
    assert_eq!(report.entry_id, Some([2; 8]));
    assert_eq!(report.configuration_revision, Some(42));
    assert_eq!(report.subsequence, Some(0));
    assert!(report.more_segments);
    assert_eq!(report.buffer_overflow, Some(false));
    assert_eq!(report.member_count, 5);
    assert_eq!(report.options(), [0x7f, 0xc0]);
    assert!(report.contains_general_interrogation());
    let mut members = report.members();
    assert_eq!(members.len(), 2);
    let first = members.next().unwrap();
    assert_eq!(first.index, 0);
    assert_eq!(first.reference, Some("LD0/LLN0.Mod.stVal"));
    assert_eq!(first.value, success(BorrowedData::Integer(7)));
    assert_eq!(first.reason, Some(0x04));
    let clone = members.clone();
    assert_eq!(clone.len(), 1);
    let last = members.next().unwrap();
    assert_eq!(clone.clone().next(), Some(last));
    assert_eq!(last.index, 2);
    assert_eq!(last.value, BorrowedAccessResult::Failure(3));
    assert_eq!(last.reason, Some(0x40));
    assert_eq!(members.next(), None);
    assert_eq!(members.next(), None);
    assert_eq!(report.members().len(), 2);
    #[cfg(feature = "alloc")]
    {
        use openiec61850_mms::ied::report_data::IedReport;
        let owned =
            OwnedInformationReport::decode(&wire[..size], InformationReportLimits::default())
                .unwrap();
        let detached = IedReport::decode(&owned, ReportClass::Buffered, 5).unwrap();
        assert_eq!(detached.sequence, report.sequence);
        assert_eq!(detached.data_set.as_deref(), report.data_set);
        assert_eq!(detached.members.len(), 2);
        assert_eq!(detached.members[1].index, 2);
        assert_eq!(
            detached.members[1].value,
            openiec61850_mms::runner::ReadResult::Failure(3)
        );
        assert!(detached.contains_general_interrogation());
    }
}
#[test]
fn truncated_extra_references_wrong_options_and_reason_padding_never_publish_partial_views() {
    let valid = [
        success(BorrowedData::VisibleString(b"id")),
        bits(&[0x0c, 0], 6),
        bits(&[0x80], 7),
        success(BorrowedData::VisibleString(b"LD0/LN.DO")),
        success(BorrowedData::Boolean(true)),
        bits(&[0x04], 2),
    ];
    for len in 0..valid.len() {
        assert!(matches!(
            CallerIedReport::decode(input(&valid[..len]), ReportClass::Unbuffered, 1),
            Err(ReportError::Malformed)
        ));
    }
    for (index, replacement) in [
        (0, success(BorrowedData::VisibleString(b"bad\x7f"))),
        (1, bits(&[0x8c, 0], 6)),
        (1, bits(&[0x0c, 1], 6)),
        (1, bits(&[0x0c, 0], 5)),
        (2, bits(&[0x81], 7)),
        (2, bits(&[0x80], 8)),
        (2, bits(&[], 1)),
        (3, success(BorrowedData::Integer(1))),
        (3, BorrowedAccessResult::Failure(3)),
        (5, bits(&[0x84], 2)),
        (5, bits(&[0x05], 2)),
        (5, bits(&[0x04], 1)),
    ] {
        let mut fields = valid;
        fields[index] = replacement;
        assert!(
            matches!(
                CallerIedReport::decode(input(&fields), ReportClass::Unbuffered, 1),
                Err(ReportError::Malformed)
            ),
            "{index} {replacement:?}"
        );
    }
    let extra = [
        valid[0],
        valid[1],
        valid[2],
        valid[3],
        valid[4],
        valid[5],
        success(BorrowedData::Boolean(false)),
    ];
    assert!(matches!(
        CallerIedReport::decode(input(&extra), ReportClass::Unbuffered, 1),
        Err(ReportError::Malformed)
    ));
    let empty = [valid[0], bits(&[0, 0], 6), bits(&[], 0)];
    let report = CallerIedReport::decode(input(&empty), ReportClass::Unbuffered, 0).unwrap();
    assert_eq!(report.member_count, 0);
    assert_eq!(report.members().len(), 0);
    assert!(!report.contains_general_interrogation());
    let mut wrong = input(&valid);
    wrong.variables =
        BorrowedVariableAccess::VariableListName(ObjectName::AssociationSpecific(b"RPT"));
    assert!(matches!(
        CallerIedReport::decode(wrong, ReportClass::Unbuffered, 1),
        Err(ReportError::Malformed)
    ));
}
