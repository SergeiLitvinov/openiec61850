//! Caller RCB metadata/type admission; vectors queued for combined verification.
use openiec61850_mms::{
    BitString,
    caller_ied::{rcb::*, report::ReportClass},
    data::BorrowedData,
    variable_access::ObjectName,
};
#[test]
fn complete_rp_br_mapping_checks_class_and_capacity_before_any_workspace_write() {
    let rp = CallerRcbReference::new("LD0", "LLN0", "events", ReportClass::Unbuffered).unwrap();
    let br = CallerRcbReference::new("LD0", "LLN0", "events", ReportClass::Buffered).unwrap();
    let mut item = [0xa5; 64];
    assert_eq!(
        rp.attribute_into(
            CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportEnabled),
            64,
            &mut item
        )
        .unwrap(),
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$RP$events$RptEna"
        }
    );
    item.fill(0xa5);
    assert_eq!(
        rp.attribute_into(
            CallerRcbAttribute::Buffered(BrcbAttribute::EntryId),
            64,
            &mut item
        ),
        Err(CallerRcbError::WrongClass)
    );
    assert_eq!(item, [0xa5; 64]);
    assert!(
        br.attribute_into(
            CallerRcbAttribute::Buffered(BrcbAttribute::EntryId),
            64,
            &mut item[..8]
        )
        .is_err()
    );
    assert_eq!(item, [0xa5; 64]);
    assert_eq!(
        br.attribute_into(
            CallerRcbAttribute::Buffered(BrcbAttribute::EntryId),
            64,
            &mut item
        )
        .unwrap(),
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$BR$events$EntryID"
        }
    );
    assert!(CallerRcbReference::new("LD/0", "LLN0", "events", ReportClass::Unbuffered).is_err());
    assert!(
        br.attribute_into(
            CallerRcbAttribute::Buffered(BrcbAttribute::Common(UrcbAttribute::Reserved)),
            64,
            &mut item
        )
        .is_err()
    );
}
#[test]
fn common_unsigned32_width_and_access_match_both_report_classes() {
    for common in [
        UrcbAttribute::BufferTime,
        UrcbAttribute::IntegrityPeriod,
        UrcbAttribute::ConfigurationRevision,
    ] {
        for attribute in [
            CallerRcbAttribute::Unbuffered(common),
            CallerRcbAttribute::Buffered(BrcbAttribute::Common(common)),
        ] {
            for n in [0, u64::from(u32::MAX)] {
                let data = BorrowedData::Unsigned(n);
                assert!(CallerRcbValue::read(attribute, data).is_ok());
                if common == UrcbAttribute::ConfigurationRevision {
                    assert_eq!(
                        CallerRcbValue::write(attribute, data),
                        Err(CallerRcbError::ReadOnly)
                    );
                } else {
                    assert!(CallerRcbValue::write(attribute, data).is_ok());
                }
            }
            assert_eq!(
                CallerRcbValue::read(attribute, BorrowedData::Unsigned(1u64 << 32)),
                Err(CallerRcbError::InvalidValue)
            );
            assert_eq!(
                CallerRcbValue::read(attribute, BorrowedData::Integer(1)),
                Err(CallerRcbError::TypeMismatch)
            );
        }
    }
}

#[test]
fn scalar_reads_and_writes_enforce_readonly_width_text_and_reserved_bits() {
    let sequence = CallerRcbAttribute::Unbuffered(UrcbAttribute::SequenceNumber);
    assert!(CallerRcbValue::read(sequence, BorrowedData::Unsigned(255)).is_ok());
    assert_eq!(
        CallerRcbValue::read(sequence, BorrowedData::Unsigned(256)),
        Err(CallerRcbError::InvalidValue)
    );
    assert_eq!(
        CallerRcbValue::write(sequence, BorrowedData::Unsigned(1)),
        Err(CallerRcbError::ReadOnly)
    );
    let buffered = CallerRcbAttribute::Buffered(BrcbAttribute::SequenceNumber);
    assert!(CallerRcbValue::read(buffered, BorrowedData::Unsigned(65535)).is_ok());
    assert!(CallerRcbValue::read(buffered, BorrowedData::Unsigned(65536)).is_err());
    let options = CallerRcbAttribute::Unbuffered(UrcbAttribute::OptionalFields);
    for (unused_bits, bytes) in [
        (6, &b"\x80\x00"[..]),
        (5, &b"\x58\x80"[..]),
        (6, &b"\x58\x81"[..]),
    ] {
        assert!(
            CallerRcbValue::write(
                options,
                BorrowedData::BitString(BitString { unused_bits, bytes })
            )
            .is_err()
        );
    }
    assert!(
        CallerRcbValue::write(
            options,
            BorrowedData::BitString(BitString {
                unused_bits: 6,
                bytes: &[0x58, 0x80]
            })
        )
        .is_ok()
    );
    let text = CallerRcbAttribute::Unbuffered(UrcbAttribute::DataSet);
    assert!(CallerRcbValue::write(text, BorrowedData::VisibleString(&[b'A'; 130])).is_err());
    assert!(CallerRcbValue::write(text, BorrowedData::VisibleString(&[0xff])).is_err());
    assert!(CallerRcbValue::write(text, BorrowedData::VisibleString(b"")).is_ok());
    let reserve = CallerRcbAttribute::Buffered(BrcbAttribute::ReservationTime);
    assert!(CallerRcbValue::write(reserve, BorrowedData::Integer(-1)).is_ok());
    assert!(CallerRcbValue::write(reserve, BorrowedData::Integer(-2)).is_err());
    assert!(
        CallerRcbValue::write(
            CallerRcbAttribute::Buffered(BrcbAttribute::Owner),
            BorrowedData::OctetString(&[0; 8])
        )
        .is_err()
    );
    assert!(
        CallerRcbValue::read(
            CallerRcbAttribute::Buffered(BrcbAttribute::Owner),
            BorrowedData::OctetString(&[0; 65])
        )
        .is_err()
    );
    assert!(
        CallerRcbValue::write(
            CallerRcbAttribute::Buffered(BrcbAttribute::EntryId),
            BorrowedData::OctetString(&[0; 8])
        )
        .is_ok()
    );
    assert!(
        CallerRcbValue::write(
            CallerRcbAttribute::Buffered(BrcbAttribute::EntryId),
            BorrowedData::OctetString(&[0; 7])
        )
        .is_err()
    );
}
