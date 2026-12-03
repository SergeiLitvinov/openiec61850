//! Caller-storage journal contracts; wire vectors are profile regressions, not peer certification.
use openiec61850_mms::{
    data::{BorrowedData, DataLimits},
    journal::*,
    variable_access::{ObjectName, VariableAccessError},
};

fn query<'a>(filters: &'a [&'a [u8]]) -> BorrowedJournalQuery<'a> {
    BorrowedJournalQuery {
        name: ObjectName::VmdSpecific(b"log"),
        start: None,
        stop: None,
        variables: BorrowedJournalFilters::from_slice(filters),
        after: None,
    }
}
const ORDINARY: &[u8] = b"\xa1\x25\x02\x01\x01\xbf\x41\x1f\xa0\x1d\x30\x1b\x80\x01\x01\xa1\x02\x30\x00\xa2\x12\x80\x04\x00\x00\x00\x01\xa2\x0a\xa1\x08\x30\x06\x1a\x01x\x83\x01\xff";
const TAGGED: &[u8] = b"\xa1\x27\x02\x01\x01\xbf\x41\x21\xa0\x1f\x30\x1d\x80\x01\x01\xa1\x02\x30\x00\xa2\x14\x80\x04\x00\x00\x00\x01\xa2\x0c\xa1\x0a\x30\x08\x80\x01x\xa1\x03\x83\x01\xff";

#[test]
fn measured_response_matches_encoder_across_ber_length_boundaries() {
    let mut out = [0; 1024];
    let label = [b'x'; 129];
    for encoding in [
        JournalVariableEncoding::Untagged,
        JournalVariableEncoding::ContextTagged,
    ] {
        let limits = JournalLimits {
            encoding,
            ..JournalLimits::default()
        };
        for label_len in [1, 90, 127, 128, 129] {
            let variables = [(&label[..label_len], &b"\x83\x01\xff"[..])];
            let entry = BorrowedJournalDataEntry {
                entry_id: b"opaque",
                time: &[0, 0, 0, 1],
                variables: BorrowedJournalEncodedVariables::from_slice(&variables),
            };
            let entries = [entry; 2];
            let entry_bytes = measure_read_journal_entry(entry, limits).unwrap();
            for id in [127, 128, u32::MAX] {
                for (count, more) in [(0, false), (1, false), (1, true), (2, false), (2, true)] {
                    let actual = encode_read_journal_response_into(
                        id,
                        &entries[..count],
                        more,
                        limits,
                        &mut out,
                    )
                    .unwrap();
                    assert_eq!(
                        measure_read_journal_pdu(id, entry_bytes * count, more).unwrap(),
                        actual
                    );
                }
            }
        }
    }
}

#[test]
fn request_fixed_vector_ranges_filters_and_borrowed_cursor() {
    let limits = JournalLimits::default();
    let mut out = [0; 256];
    let count = encode_read_journal_into(1, query(&[]), limits, &mut out).unwrap();
    assert_eq!(
        &out[..count],
        b"\xa0\x0d\x02\x01\x01\xbf\x41\x07\xa0\x05\x80\x03log"
    );
    let tags = [&b"x"[..], &b""[..]];
    for start in [
        JournalStart::Time(&[0, 0, 0, 1]),
        JournalStart::Entry(b"opaque"),
    ] {
        for stop in [
            JournalStop::Time(&[0, 0, 0, 2, 3, 4]),
            JournalStop::Entries(-7),
            JournalStop::Entries(i32::MAX),
        ] {
            let request = BorrowedJournalQuery {
                start: Some(start),
                stop: Some(stop),
                after: Some(BorrowedJournalCursor {
                    time: &[0, 0, 0, 2],
                    entry_id: b"resume",
                }),
                ..query(&tags)
            };
            let count = encode_read_journal_into(u32::MAX, request, limits, &mut out).unwrap();
            let (id, decoded) =
                decode_read_journal_request_borrowed(&out[..count], limits).unwrap();
            assert_eq!(id, u32::MAX);
            assert_eq!(decoded, request);
            let mut filters = decoded.variables.iter();
            assert_eq!(filters.len(), 2);
            assert_eq!(filters.next(), Some(&b"x"[..]));
            assert_eq!(filters.next(), Some(&b""[..]));
            assert_eq!(filters.next(), None);
            assert_eq!(filters.next(), None);
            assert!(decoded.after.unwrap().entry_id.as_ptr() >= out.as_ptr());
        }
    }
}
#[test]
fn request_atomic_failure_and_strict_optional_order() {
    let limits = JournalLimits::default();
    let mut out = [0x55; 128];
    let before = out;
    for request in [
        BorrowedJournalQuery {
            stop: Some(JournalStop::Entries(0)),
            ..query(&[])
        },
        BorrowedJournalQuery {
            start: Some(JournalStart::Time(&[5, 38, 92, 0])),
            ..query(&[])
        },
        query(&[b"bad\n"]),
    ] {
        assert!(encode_read_journal_into(1, request, limits, &mut out).is_err());
        assert_eq!(out, before);
    }
    assert!(
        encode_read_journal_into(
            1,
            query(&[b"x"]),
            JournalLimits {
                max_variables: 0,
                ..limits
            },
            &mut out
        )
        .is_err()
    );
    assert_eq!(out, before);
    assert!(
        encode_read_journal_into(
            1,
            query(&[]),
            JournalLimits {
                max_pdu_size: 4,
                ..limits
            },
            &mut out
        )
        .is_err()
    );
    assert_eq!(out, before);
    assert!(matches!(
        encode_read_journal_into(1, query(&[]), limits, &mut out[..1]),
        Err(VariableAccessError::BerSlice(_))
    ));
    assert_eq!(out, before);
    // Duplicate/out-of-order [4] filter, unsupported [3], zero count, bad cursor time.
    for fields in [
        b"\xa4\x00\xa4\x00".as_slice(),
        b"\xa4\x00\xa1\x02\x81\x00",
        b"\xa3\x00",
        b"\xa2\x03\x81\x01\x00",
        b"\xa5\x07\x80\x03\x00\x00\x00\x81\x00",
    ] {
        let mut body = vec![0xa0, 5, 0x80, 3, b'l', b'o', b'g'];
        body.extend_from_slice(fields);
        let wire = request_wire(&body);
        assert!(decode_read_journal_request_borrowed(&wire, limits).is_err());
    }
}
fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut result = vec![tag, u8::try_from(bytes.len()).unwrap()];
    assert!(bytes.len() < 128);
    result.extend_from_slice(bytes);
    result
}
fn request_wire(body: &[u8]) -> Vec<u8> {
    let mut service = vec![0xbf, 0x41, u8::try_from(body.len()).unwrap()];
    service.extend_from_slice(body);
    let mut pdu = vec![2, 1, 1];
    pdu.extend(service);
    tlv(0xa0, &pdu)
}
fn response_wire(entries: &[Vec<u8>], more: Option<u8>) -> Vec<u8> {
    let entries: Vec<_> = entries.iter().flatten().copied().collect();
    let mut body = tlv(0xa0, &entries);
    if let Some(more) = more {
        body.extend([0x81, 1, more]);
    }
    let mut service = vec![0xbf, 0x41, u8::try_from(body.len()).unwrap()];
    service.extend(body);
    let mut pdu = vec![2, 1, 1];
    pdu.extend(service);
    tlv(0xa1, &pdu)
}
fn entry(form: &[u8]) -> Vec<u8> {
    let mut content = vec![0x80, 4, 0, 0, 0, 1];
    content.extend_from_slice(form);
    let mut fields = vec![0x80, 1, 7, 0xa1, 2, 0x30, 0];
    fields.extend(tlv(0xa2, &content));
    tlv(0x30, &fields)
}
#[test]
fn complete_page_profiles_fused_iterators_and_noncanonical_boolean() {
    let limits = JournalLimits::default();
    let (id, page) = decode_read_journal_borrowed(ORDINARY, limits).unwrap();
    assert_eq!(id, 1);
    let mut entries = page.entries.iter();
    assert_eq!(entries.len(), 1);
    let first = entries.next().unwrap();
    assert_eq!(entries.next(), None);
    assert_eq!(entries.next(), None);
    assert_eq!(first.cursor.entry_id, &[1]);
    assert_eq!(first.originating_application, &[0x30, 0]);
    let mut vars = first.variables.iter();
    assert_eq!(vars.len(), 1);
    let value = vars.next().unwrap();
    assert_eq!(value.tag, b"x");
    assert_eq!(value.value, BorrowedData::Boolean(true));
    assert_eq!(vars.next(), None);
    assert_eq!(vars.next(), None);
    assert!(decode_read_journal_borrowed(TAGGED, limits).is_err());
    let tagged_limits = JournalLimits {
        encoding: JournalVariableEncoding::ContextTagged,
        ..limits
    };
    assert!(decode_read_journal_borrowed(ORDINARY, tagged_limits).is_err());
    let tagged = decode_read_journal_borrowed(TAGGED, tagged_limits)
        .unwrap()
        .1;
    assert_eq!(tagged.entries, page.entries);
    let form = tlv(0xa2, &[]);
    let wire = response_wire(&[entry(&form)], Some(1));
    assert!(
        decode_read_journal_borrowed(&wire, limits)
            .unwrap()
            .1
            .more_follows
    );
    assert!(decode_read_journal_borrowed(&response_wire(&[], Some(1)), limits).is_err());
}
#[test]
fn annotation_event_and_late_invalid_entry_are_checked_before_exposure() {
    let limits = JournalLimits::default();
    let annotation = entry(&tlv(0xa3, &tlv(0x1a, b"note")));
    let condition = tlv(0xa0, &tlv(0x80, b"alarm"));
    let mut content = condition;
    content.extend([0x81, 1, 2]);
    let event_form = tlv(0xa2, &tlv(0xa0, &content));
    let event = entry(&event_form);
    let wire = response_wire(&[annotation.clone(), event.clone()], None);
    let page = decode_read_journal_borrowed(&wire, limits).unwrap().1;
    let mut entries = page.entries.iter();
    assert_eq!(entries.next().unwrap().annotation, Some(b"note".as_slice()));
    assert_eq!(
        entries.next().unwrap().event,
        Some((ObjectName::VmdSpecific(b"alarm"), 2))
    );
    assert!(
        decode_read_journal_borrowed(
            &wire,
            JournalLimits {
                max_entries: 1,
                ..limits
            }
        )
        .is_err()
    );
    let mut bad = event.clone();
    *bad.last_mut().unwrap() = 3;
    assert!(
        decode_read_journal_borrowed(&response_wire(&[annotation.clone(), bad], None), limits)
            .is_err()
    );
    let bad = entry(&tlv(0xa3, &tlv(0x1a, b"bad\n")));
    assert!(
        decode_read_journal_borrowed(&response_wire(&[annotation, bad], None), limits).is_err()
    );
    assert!(
        decode_read_journal_borrowed(
            ORDINARY,
            JournalLimits {
                max_variables: 0,
                ..limits
            }
        )
        .is_err()
    );
    assert!(
        decode_read_journal_borrowed(
            ORDINARY,
            JournalLimits {
                data: DataLimits {
                    max_values: 0,
                    ..limits.data
                },
                ..limits
            }
        )
        .is_err()
    );
    let mut bad = ORDINARY.to_vec();
    *bad.last_mut().unwrap() = 2; // Data BOOLEAN permits nonzero; malformed length instead.
    let last = bad.len() - 2;
    bad[last] = 2;
    assert!(decode_read_journal_borrowed(&bad, limits).is_err());
}
#[test]
fn response_atomic_quotas_and_preservation_of_encoded_data() {
    let limits = JournalLimits::default();
    let pairs = [(&b"x"[..], &b"\x83\x01\xff"[..])];
    let entries = [BorrowedJournalDataEntry {
        entry_id: &[1],
        time: &[0, 0, 0, 1],
        variables: BorrowedJournalEncodedVariables::from_slice(&pairs),
    }];
    let mut out = [0x55; 256];
    let count = encode_read_journal_response_into(1, &entries, false, limits, &mut out).unwrap();
    assert_eq!(&out[..count], ORDINARY);
    let count = encode_read_journal_response_into(
        1,
        &entries,
        false,
        JournalLimits {
            encoding: JournalVariableEncoding::ContextTagged,
            ..limits
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(&out[..count], TAGGED);
    // Accepted nonzero BOOLEAN value bytes remain byte-for-byte intact.
    let pairs = [(&b"x"[..], &b"\x83\x01\x01"[..])];
    let entries = [BorrowedJournalDataEntry {
        variables: BorrowedJournalEncodedVariables::from_slice(&pairs),
        ..entries[0]
    }];
    let count = encode_read_journal_response_into(1, &entries, false, limits, &mut out).unwrap();
    assert!(out[..count].ends_with(pairs[0].1));
    assert_eq!(
        decode_read_journal_borrowed(&out[..count], limits)
            .unwrap()
            .1
            .entries
            .iter()
            .next()
            .unwrap()
            .variables
            .iter()
            .next()
            .unwrap()
            .value,
        BorrowedData::Boolean(true)
    );
    let before = out;
    for limits in [
        JournalLimits {
            max_entries: 0,
            ..limits
        },
        JournalLimits {
            max_variables: 0,
            ..limits
        },
        JournalLimits {
            max_pdu_size: 1,
            ..limits
        },
    ] {
        assert!(encode_read_journal_response_into(1, &entries, false, limits, &mut out).is_err());
        assert_eq!(out, before);
    }
    assert!(encode_read_journal_response_into(1, &entries, false, limits, &mut out[..1]).is_err());
    assert_eq!(out, before);
    assert!(matches!(
        encode_read_journal_response_into(1, &[], true, limits, &mut out),
        Err(VariableAccessError::MissingField(
            "nonempty continued journal page"
        ))
    ));
    assert_eq!(out, before);
    let bad_pairs = [(&b"x"[..], &b"\x83\x02\xff"[..])];
    let bad_entry = BorrowedJournalDataEntry {
        variables: BorrowedJournalEncodedVariables::from_slice(&bad_pairs),
        ..entries[0]
    };
    assert!(
        encode_read_journal_response_into(1, &[entries[0], bad_entry], false, limits, &mut out)
            .is_err()
    );
    assert_eq!(out, before);
}
#[cfg(feature = "alloc")]
#[test]
fn owned_wrappers_share_core_wire_and_validation() {
    let cursor = JournalCursor {
        time: vec![0, 0, 0, 1],
        entry_id: vec![7],
    };
    let filters = [b"x".as_slice()];
    let limits = JournalLimits::default();
    let mut owned = vec![9];
    encode_read_journal(
        1,
        JournalQuery {
            name: ObjectName::VmdSpecific(b"log"),
            start: Some(JournalStart::Entry(b"start")),
            stop: Some(JournalStop::Entries(-3)),
            variables: &filters,
            after: Some(&cursor),
        },
        limits,
        &mut owned,
    )
    .unwrap();
    let decoded = decode_read_journal_request_borrowed(&owned[1..], limits)
        .unwrap()
        .1;
    let detached = decode_read_journal_request(&owned[1..], limits).unwrap().1;
    assert_eq!(detached.variables, filters);
    assert_eq!(detached.after, Some(cursor));
    let mut out = [0; 256];
    let count = encode_read_journal_into(1, decoded, limits, &mut out).unwrap();
    assert_eq!(&out[..count], &owned[1..]);
    let entry = JournalDataEntry {
        entry_id: vec![1],
        time: vec![0, 0, 0, 1],
        variables: vec![(b"x".to_vec(), b"\x83\x01\xff".to_vec())],
    };
    for encoding in [
        JournalVariableEncoding::Untagged,
        JournalVariableEncoding::ContextTagged,
    ] {
        let limits = JournalLimits { encoding, ..limits };
        let mut owned = Vec::new();
        encode_read_journal_response(1, std::slice::from_ref(&entry), false, limits, &mut owned)
            .unwrap();
        assert_eq!(
            owned,
            if encoding == JournalVariableEncoding::Untagged {
                ORDINARY
            } else {
                TAGGED
            }
        );
        let page = decode_read_journal(&owned, limits).unwrap().1;
        assert_eq!(
            page.entries[0].variables[0].value,
            openiec61850_mms::runner::OwnedData::Boolean(true)
        );
    }
}
