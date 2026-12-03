//! Caller-owned BRCB record/replay/overflow and segmented-delivery regressions.
#![allow(
    clippy::default_trait_access,
    clippy::too_many_lines,
    clippy::wildcard_imports,
    reason = "Shared fixture conventions; keep original resource transactions and assertions together"
)]
use openiec61850_mms::{
    caller_ied::report::*,
    data::BorrowedData,
    server::*,
    variable_access::{
        BorrowedAccessResult, information_report::decode_information_report_borrowed,
    },
};
#[cfg(feature = "std")]
#[path = "caller_brcb_history/peer.rs"]
mod peer;
#[path = "caller_brcb_history/provenance.rs"]
mod provenance;
#[path = "caller_brcb_history/service.rs"]
mod service;
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 1,
    generation: 1,
};
const EMPTY: CallerReportMember<'static> = CallerReportMember {
    index: 0,
    reference: None,
    value: BorrowedAccessResult::Failure(0),
    reason: None,
};
fn header(count: usize) -> CallerIedReportHeader<'static> {
    CallerIedReportHeader {
        report_id: "buffered",
        class: ReportClass::Buffered,
        options: [0x7b, 0x80],
        sequence: Some(0),
        timestamp: None,
        data_set: Some("LD/LLN0$set"),
        buffer_overflow: Some(false),
        entry_id: None,
        configuration_revision: Some(1),
        subsequence: None,
        more_segments: false,
        member_count: count,
    }
}
fn member(index: usize, value: BorrowedData<'_>) -> CallerReportMember<'_> {
    CallerReportMember {
        index,
        reference: None,
        value: BorrowedAccessResult::Success(value),
        reason: Some(0x40),
    }
}
#[test]
fn original_values_resume_generation_and_exactly_once_local_admission() {
    let mut bytes = [[0; 1024]; 3];
    let mut slots = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut history = CallerBrcbHistory::new(&mut slots, 1, Default::default()).unwrap();
    let first = history
        .append(
            header(1),
            &[0, 0, 0, 1, 0, 0],
            &[member(0, BorrowedData::Boolean(true))],
            &mut [0],
        )
        .unwrap();
    let mut cursor = history.cursor(OWNER, None).unwrap();
    history
        .append(
            header(1),
            &[0, 0, 0, 2, 0, 0],
            &[member(0, BorrowedData::Boolean(false))],
            &mut [0],
        )
        .unwrap();
    let mut out = [0; 1024];
    let receipt = {
        let mut members = [EMPTY; 1];
        history
            .prepare_delivery(
                &cursor,
                header(1).options,
                &mut members,
                &mut [0],
                Default::default(),
                &mut out,
            )
            .unwrap()
            .unwrap()
    };
    let report = CallerIedReport::decode(
        decode_information_report_borrowed(&out[..receipt.length], Default::default()).unwrap(),
        ReportClass::Buffered,
        1,
    )
    .unwrap();
    assert_eq!(
        report.members().next().unwrap().value,
        BorrowedAccessResult::Success(BorrowedData::Boolean(true))
    );
    assert_eq!(receipt.entry_id, first);
    let mut reconnect = history
        .cursor(
            CallerMmsReportAssociation {
                generation: 2,
                ..OWNER
            },
            Some(first),
        )
        .unwrap();
    assert_eq!(
        history.commit_delivery(&mut reconnect, receipt),
        Err(CallerBrcbHistoryError::Stale)
    );
    history.commit_delivery(&mut cursor, receipt).unwrap();
    assert_eq!(
        history.commit_delivery(&mut cursor, receipt),
        Err(CallerBrcbHistoryError::Stale)
    );
    let resumed = {
        let mut members = [EMPTY; 1];
        history
            .prepare_delivery(
                &reconnect,
                header(1).options,
                &mut members,
                &mut [0],
                Default::default(),
                &mut out,
            )
            .unwrap()
            .unwrap()
    };
    assert_ne!(resumed.entry_id, first);
    let report = CallerIedReport::decode(
        decode_information_report_borrowed(&out[..resumed.length], Default::default()).unwrap(),
        ReportClass::Buffered,
        1,
    )
    .unwrap();
    assert_eq!(report.sequence, Some(0));
    assert_eq!(
        report.members().next().unwrap().value,
        BorrowedAccessResult::Success(BorrowedData::Boolean(false))
    );
}
#[test]
fn whole_record_eviction_overflow_short_reply_and_purge_do_not_reuse_identity() {
    let mut bytes = [[0; 512]; 2];
    let mut slots = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut history = CallerBrcbHistory::new(&mut slots, 11, Default::default()).unwrap();
    let first = history
        .append(
            header(1),
            &[0; 6],
            &[member(0, BorrowedData::Boolean(true))],
            &mut [0],
        )
        .unwrap();
    let mut cursor = history.cursor(OWNER, None).unwrap();
    for n in 1..=2 {
        history
            .append(
                header(1),
                &[0, 0, 0, n, 0, 0],
                &[member(0, BorrowedData::Boolean(false))],
                &mut [0],
            )
            .unwrap();
    }
    assert_eq!(history.lost(), 1);
    assert_eq!(
        history.cursor(OWNER, Some(first)),
        Err(CallerBrcbHistoryError::EntryId)
    );
    let before = cursor;
    let mut tiny = [0xa5; 8];
    assert!(
        history
            .prepare_delivery(
                &cursor,
                header(1).options,
                &mut [EMPTY],
                &mut [0],
                Default::default(),
                &mut tiny
            )
            .is_err()
    );
    assert_eq!(tiny, [0xa5; 8]);
    assert_eq!(cursor, before);
    let mut out = [0; 512];
    let receipt = {
        let mut members = [EMPTY];
        history
            .prepare_delivery(
                &cursor,
                header(1).options,
                &mut members,
                &mut [0],
                Default::default(),
                &mut out,
            )
            .unwrap()
            .unwrap()
    };
    let report = CallerIedReport::decode(
        decode_information_report_borrowed(&out[..receipt.length], Default::default()).unwrap(),
        ReportClass::Buffered,
        1,
    )
    .unwrap();
    assert_eq!(report.buffer_overflow, Some(true));
    history.purge();
    assert_eq!(
        history.commit_delivery(&mut cursor, receipt),
        Err(CallerBrcbHistoryError::Stale)
    );
    assert!(history.is_empty());
    assert_eq!(history.next_entry_id(), 14u64.to_be_bytes());
}
#[test]
fn segmented_replay_keeps_values_entry_time_sequence_and_refused_tail() {
    let mut bytes = [[0; 2048]; 2];
    let mut slots = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut history = CallerBrcbHistory::new(&mut slots, 1, Default::default()).unwrap();
    let values = [[1; 50], [2; 50], [3; 50]];
    let members =
        core::array::from_fn::<_, 3, _>(|i| member(i, BorrowedData::OctetString(&values[i])));
    let id = history
        .append(header(3), &[0, 0, 0, 7, 0, 0], &members, &mut [0])
        .unwrap();
    let mut cursor = history.cursor(OWNER, None).unwrap();
    let mut limits = CallerIedReportEncodeLimits::default();
    limits.report.max_pdu_size = 170;
    let mut out = [0; 170];
    let mut seen = 0;
    loop {
        let receipt = {
            let mut scratch = [EMPTY; 3];
            history
                .prepare_delivery(
                    &cursor,
                    header(3).options,
                    &mut scratch,
                    &mut [0],
                    limits,
                    &mut out,
                )
                .unwrap()
                .unwrap()
        };
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(&out[..receipt.length], Default::default()).unwrap(),
            ReportClass::Buffered,
            3,
        )
        .unwrap();
        assert_eq!(report.entry_id, Some(id));
        assert_eq!(report.timestamp, Some([0, 0, 0, 7, 0, 0]));
        assert_eq!(report.sequence, Some(0));
        assert_eq!(report.subsequence, Some(seen));
        for m in report.members() {
            assert_eq!(m.index, usize::from(seen));
            assert_eq!(m.value, members[m.index].value);
        }
        let mut retry = [0; 170];
        {
            let mut scratch = [EMPTY; 3];
            history
                .prepare_delivery(
                    &cursor,
                    header(3).options,
                    &mut scratch,
                    &mut [0],
                    limits,
                    &mut retry,
                )
                .unwrap();
        }
        assert_eq!(out, retry);
        history.commit_delivery(&mut cursor, receipt).unwrap();
        seen += 1;
        if !receipt.more_segments {
            break;
        }
    }
    assert_eq!(seen, 3);
    assert!(
        history
            .prepare_delivery(
                &cursor,
                header(3).options,
                &mut [EMPTY; 3],
                &mut [0],
                limits,
                &mut out
            )
            .unwrap()
            .is_none()
    );
}

#[test]
fn eviction_of_already_delivered_records_is_not_unsent_overflow_and_failed_append_preserves_history()
 {
    let mut bytes = [[0; 512]; 2];
    let mut slots = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut history =
        CallerBrcbHistory::new(&mut slots, 1, CallerIedReportEncodeLimits::default()).unwrap();
    history
        .append(
            header(1),
            &[0; 6],
            &[member(0, BorrowedData::Boolean(true))],
            &mut [0],
        )
        .unwrap();
    let mut cursor = history.cursor(OWNER, None).unwrap();
    let mut out = [0; 512];
    let receipt = {
        let mut members = [EMPTY];
        history
            .prepare_delivery(
                &cursor,
                header(1).options,
                &mut members,
                &mut [0],
                CallerIedReportEncodeLimits::default(),
                &mut out,
            )
            .unwrap()
            .unwrap()
    };
    history.commit_delivery(&mut cursor, receipt).unwrap();
    for _ in 0..2 {
        history
            .append(
                header(1),
                &[0; 6],
                &[member(0, BorrowedData::Boolean(false))],
                &mut [0],
            )
            .unwrap();
    }
    let before = history.next_entry_id();
    assert!(
        history
            .append(
                header(1),
                &[0; 6],
                &[member(0, BorrowedData::OctetString(&[1; 1024]))],
                &mut [0]
            )
            .is_err()
    );
    assert_eq!(history.next_entry_id(), before);
    assert_eq!(history.len(), 2);
    let mut members = [EMPTY];
    let receipt = history
        .prepare_delivery(
            &cursor,
            header(1).options,
            &mut members,
            &mut [0],
            CallerIedReportEncodeLimits::default(),
            &mut out,
        )
        .unwrap()
        .unwrap();
    let report = CallerIedReport::decode(
        decode_information_report_borrowed(&out[..receipt.length], Default::default()).unwrap(),
        ReportClass::Buffered,
        1,
    )
    .unwrap();
    assert_eq!(report.buffer_overflow, Some(false));
    let fresh = history.cursor(OWNER, None).unwrap();
    let receipt = history
        .prepare_delivery(
            &fresh,
            header(1).options,
            &mut members,
            &mut [0],
            CallerIedReportEncodeLimits::default(),
            &mut out,
        )
        .unwrap()
        .unwrap();
    let report = CallerIedReport::decode(
        decode_information_report_borrowed(&out[..receipt.length], Default::default()).unwrap(),
        ReportClass::Buffered,
        1,
    )
    .unwrap();
    assert_eq!(report.buffer_overflow, Some(true));
}
