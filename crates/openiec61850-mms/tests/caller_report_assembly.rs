//! Detached caller-buffer assembly, global quotas, overlap and whole publication.
use openiec61850_mms::{
    BitString,
    caller_ied::report::*,
    data::BorrowedData,
    variable_access::{information_report::*, *},
};
fn limits() -> CallerReportAssemblyLimits {
    CallerReportAssemblyLimits {
        envelope: InformationReportLimits {
            max_pdu_size: 128,
            ..InformationReportLimits::default()
        },
        max_segments: 2,
        max_segment_bytes: 128,
        max_total_bytes: 256,
        max_members: 3,
    }
}
fn segment(output: &mut [u8], index: u8, subsequence: u16, more: bool, changed: usize) -> usize {
    let ok = BorrowedAccessResult::Success;
    let inclusion = [0x80 >> index];
    let fields = [
        ok(BorrowedData::VisibleString(if changed == 1 {
            b"other"
        } else {
            b"events"
        })),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: if changed == 9 {
                &[0x6f, 0xc0]
            } else {
                &[0x7f, 0xc0]
            },
        })),
        ok(BorrowedData::Unsigned(if changed == 2 { 254 } else { 255 })),
        ok(BorrowedData::BinaryTime(if changed == 3 {
            &[2; 6]
        } else {
            &[1; 6]
        })),
        ok(BorrowedData::VisibleString(if changed == 10 {
            b"LD0/LLN0.eventsxxxxxxxx"
        } else if changed == 4 {
            b"LD0/LLN0.other"
        } else {
            b"LD0/LLN0.events"
        })),
        ok(BorrowedData::Boolean(changed == 5)),
        ok(BorrowedData::OctetString(if changed == 6 {
            &[3; 8]
        } else {
            &[2; 8]
        })),
        ok(BorrowedData::Unsigned(if changed == 7 { 43 } else { 42 })),
        ok(BorrowedData::Unsigned(u64::from(subsequence))),
        ok(BorrowedData::Boolean(more)),
        ok(BorrowedData::BitString(BitString {
            unused_bits: if changed == 8 { 4 } else { 5 },
            bytes: &inclusion,
        })),
        ok(BorrowedData::VisibleString(b"LD0/LN.DO")),
        ok(BorrowedData::Integer(i64::from(index))),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 2,
            bytes: &[0x04],
        })),
    ];
    encode_information_report_into(
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: BorrowedAccessResults::from_slice(
                &fields[..if changed == 9 { 13 } else { 14 }],
            ),
        },
        InformationReportLimits::default(),
        output,
    )
    .unwrap()
}
#[test]
fn complete_report_is_sorted_independent_of_input_and_kept_until_explicit_reset() {
    let mut storage = [[0xa5; 128]; 2];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerReportSegmentSlot::new(bytes));
    let mut indices = [CallerReportMemberSlot::EMPTY; 3];
    let mut assembler =
        CallerReportAssembler::new(&mut slots, &mut indices, ReportClass::Unbuffered, limits())
            .unwrap();
    let mut wire = [0; 128];
    let first = segment(&mut wire, 2, 0, true, 0);
    assert_eq!(
        assembler.push(&wire[..first]),
        Ok(CallerReportAssemblyState::Partial)
    );
    assert!(assembler.complete().is_none());
    let last = segment(&mut wire, 0, 1, false, 0);
    assert_eq!(
        assembler.push(&wire[..last]),
        Ok(CallerReportAssemblyState::Complete)
    );
    #[cfg(feature = "alloc")]
    {
        use openiec61850_mms::ied::report_data::{IedReport, ReportAssembler};
        let mut owned = ReportAssembler::new(2, 256, 3);
        for (index, bytes) in [
            assembler.complete().unwrap().segment_bytes(0).unwrap(),
            &wire[..last],
        ]
        .into_iter()
        .enumerate()
        {
            let envelope = OwnedInformationReport::decode(bytes, limits().envelope).unwrap();
            let segment = IedReport::decode(&envelope, ReportClass::Unbuffered, 3).unwrap();
            let result = owned.push(segment).unwrap();
            assert_eq!(result.is_some(), index == 1);
            if let Some(result) = result {
                assert_eq!(result.members.len(), 2);
                assert_eq!(result.members[0].index, 0);
                assert_eq!(result.members[1].index, 2);
                assert_eq!(result.sequence, Some(255));
                assert!(result.contains_general_interrogation());
            }
        }
    }
    wire.fill(0x55);
    let complete = assembler.complete().unwrap();
    assert_eq!(
        complete.usage(),
        CallerReportAssemblyUsage {
            segments: 2,
            bytes: first + last,
            members: 2
        }
    );
    assert_eq!(complete.member_count(), 3);
    assert_eq!(complete.segment(0).unwrap().report_id, "events");
    assert_eq!(complete.segment(0).unwrap().subsequence, Some(0));
    assert_eq!(complete.segment(1).unwrap().subsequence, Some(1));
    assert_eq!(complete.segment_bytes(0).unwrap().len(), first);
    assert!(complete.segment(2).is_none());
    assert!(complete.member(1).is_none());
    assert!(complete.member(3).is_none());
    let mut members = complete.members();
    assert_eq!(members.len(), 2);
    assert_eq!(members.next().unwrap().index, 0);
    assert_eq!(members.len(), 1);
    let last = members.next().unwrap();
    assert_eq!(last.index, 2);
    assert_eq!(
        last.value,
        BorrowedAccessResult::Success(BorrowedData::Integer(2))
    );
    assert_eq!(last.reference, Some("LD0/LN.DO"));
    assert_eq!(members.next(), None);
    assert_eq!(members.next(), None);
    assert!(complete.contains_general_interrogation());
    assert_eq!(assembler.push(&wire[..1]), Err(ReportError::Discontinuity));
    assert!(assembler.complete().is_some());
    assembler.reset();
    assert_eq!(assembler.state(), CallerReportAssemblyState::Empty);
    assert_eq!(assembler.usage(), CallerReportAssemblyUsage::default());
    assert!(assembler.complete().is_none());
    let length = segment(&mut wire, 1, 0, false, 0);
    assert_eq!(
        assembler.push(&wire[..length]),
        Ok(CallerReportAssemblyState::Complete)
    );
    assert_eq!(
        assembler
            .complete()
            .unwrap()
            .members()
            .next()
            .unwrap()
            .index,
        1
    );
}
#[test]
fn gaps_overlap_every_metadata_change_and_byte_quotas_discard_partial_without_buffer_writes() {
    for case in 0..15 {
        let mut storage = [[0xa5; 128]; 2];
        let mut slots = storage
            .each_mut()
            .map(|bytes| CallerReportSegmentSlot::new(bytes));
        let mut indices = [CallerReportMemberSlot::EMPTY; 4];
        let mut configured = limits();
        if case == 8 {
            configured.max_members = 4;
        }
        if case == 10 {
            configured.max_segments = 1;
        }
        if case == 11 {
            configured.max_total_bytes = 128;
        }
        if case == 14 {
            configured.envelope.variables.data.max_value_octets = 15;
        }
        if case == 12 {
            configured.envelope.variables.data.max_value_octets = 18;
        }
        let (first, first_wire) = {
            let mut assembler = CallerReportAssembler::new(
                &mut slots,
                &mut indices,
                ReportClass::Unbuffered,
                configured,
            )
            .unwrap();
            let mut first_wire = [0; 128];
            let first = segment(&mut first_wire, 2, 0, true, 0);
            assembler.push(&first_wire[..first]).unwrap();
            let mut wire = [0; 128];
            let length = if case == 12 {
                let mut length = segment(&mut wire, 0, 1, false, 0);
                // A valid header followed by an extra value fails complete segment shape.
                wire[length] = 0;
                length += 1;
                length
            } else {
                segment(
                    &mut wire,
                    if case == 9 { 2 } else { 0 },
                    if case == 0 { 2 } else { 1 },
                    false,
                    if case == 13 {
                        9
                    } else if case == 14 {
                        10
                    } else if (1..=8).contains(&case) {
                        case
                    } else {
                        0
                    },
                )
            };
            let error = assembler.push(&wire[..length]).unwrap_err();
            assert_eq!(
                error,
                if matches!(case, 10 | 11 | 14) {
                    ReportError::Limit
                } else if case == 12 {
                    ReportError::Malformed
                } else {
                    ReportError::Discontinuity
                },
                "case {case}"
            );
            assert_eq!(assembler.state(), CallerReportAssemblyState::Empty);
            assert_eq!(assembler.usage(), CallerReportAssemblyUsage::default());
            assert!(assembler.complete().is_none());
            (first, first_wire)
        };
        for slot in slots {
            assert_eq!(slot.into_storage().1, 0);
        }
        assert_eq!(&storage[0][..first], &first_wire[..first]);
        assert!(storage[0][first..].iter().all(|b| *b == 0xa5));
        assert_eq!(storage[1], [0xa5; 128]);
    }
}
#[test]
fn constructor_never_silently_reduces_declared_storage_or_modifies_bytes() {
    for case in 0..7 {
        let mut storage = [[0xa5; 128]; 2];
        let mut slots = storage
            .each_mut()
            .map(|bytes| CallerReportSegmentSlot::new(bytes));
        let mut indices = [CallerReportMemberSlot::EMPTY; 3];
        let mut configured = limits();
        match case {
            0 => configured.max_segments = 0,
            1 => configured.max_total_bytes = 0,
            2 => configured.max_segment_bytes = 127,
            3 => configured.max_segments = 3,
            4 => configured.max_members = 4,
            5 => configured.envelope.max_pdu_size = 129,
            _ => configured.max_segment_bytes = 129,
        }
        assert!(matches!(
            CallerReportAssembler::new(&mut slots, &mut indices, ReportClass::Buffered, configured),
            Err(ReportError::Limit)
        ));
        assert_eq!(indices, [CallerReportMemberSlot::EMPTY; 3]);
        assert_eq!(storage, [[0xa5; 128]; 2]);
    }
}
