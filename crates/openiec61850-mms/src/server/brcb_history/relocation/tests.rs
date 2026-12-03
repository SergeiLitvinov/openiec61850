//! Original records, heterogeneous storage, live receipts and rejection atomicity.
#![allow(
    clippy::default_trait_access,
    clippy::too_many_lines,
    clippy::wildcard_imports,
    reason = "Keep complete original-history ownership and retry fixtures together"
)]
use super::*;
use crate::{
    caller_ied::report::*,
    data::BorrowedData,
    server::{CallerBrcbHistoryCursor, CallerBrcbHistoryDelivery, CallerMmsReportAssociation},
    variable_access::{
        BorrowedAccessResult, information_report::decode_information_report_borrowed,
    },
};
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 2,
};
#[test]
fn repeated_captures_accept_each_optional_dataset_and_revision_profile() {
    for data_set in [false, true] {
        for revision in [false, true] {
            let mut bytes = [[0; 512]; 2];
            let mut slots = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
            let mut history = CallerBrcbHistory::new(&mut slots, 11, Default::default()).unwrap();
            let mut h = header();
            h.options[0] = (h.options[0] & !8) | if data_set { 8 } else { 0 };
            h.options[1] = if revision { 0x80 } else { 0 };
            for value in [1, 2] {
                let members = [CallerReportMember {
                    index: 0,
                    reference: None,
                    reason: Some(0x40),
                    value: BorrowedAccessResult::Success(BorrowedData::Unsigned(value)),
                }];
                history.append(h, &[0; 6], &members, &mut [0]).unwrap();
            }
            assert_eq!(history.len(), 2);
            let debug = std::format!("{history:#?}");
            assert!(debug.contains("count: 2"));
            assert!(!debug.contains("slots:"));
            let mut changed = h;
            changed.report_id = "changed";
            assert!(
                history
                    .append(changed, &[0; 6], &[EMPTY], &mut [0])
                    .is_err()
            );
            assert_eq!(history.next_entry_id(), 13u64.to_be_bytes());
        }
    }
}
#[test]
fn record_proof_survives_atomic_append_relocation_and_is_cleared_on_eviction() {
    use crate::server::{
        CallerMmsModelVersion, CallerMmsReportProvenance, CallerNamedListIdentity,
    };
    let proof = CallerMmsReportProvenance::new(
        CallerMmsModelVersion {
            namespace: 7,
            generation: 3,
        },
        CallerNamedListIdentity {
            namespace: 8,
            slot: 0,
            generation: 2,
        },
        1,
    );
    let mut old_bytes = [0; 512];
    let mut old = [CallerBrcbHistorySlot::new(&mut old_bytes)];
    let mut new_bytes = [0; 600];
    let mut new = [CallerBrcbHistorySlot::new(&mut new_bytes)];
    let mut replacement = new.as_mut_slice();
    let mut history = CallerBrcbHistory::new(&mut old, 11, Default::default()).unwrap();
    let mut ingress = None;
    let mut packet = [0; 512];
    let members = [CallerReportMember {
        index: 0,
        reference: None,
        reason: Some(0x40),
        value: BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
    }];
    let staged = super::super::append::PreparedAppend::prepare(
        &mut history,
        &mut ingress,
        Some(proof),
        header(),
        [0, 0, 0, 1, 0, 0],
        &super::super::SliceMembers(&members),
        &mut [0],
        &mut packet,
    )
    .unwrap();
    assert_eq!(staged.commit(), 11u64.to_be_bytes());
    assert_eq!(ingress, Some(proof));
    let before = history.retained_record_info(0).unwrap();
    assert_eq!(before.provenance, Some(proof));
    assert_eq!(before.entry_id, 11u64.to_be_bytes());
    history.relocate(&mut replacement).unwrap();
    assert_eq!(history.retained_record_info(0), Some(before));
    assert!(replacement.iter().all(|slot| slot.provenance.is_none()));
    append(&mut history, 2); // Explicit low-level legacy append replaces the one old slot.
    let after = history.retained_record_info(0).unwrap();
    assert_eq!(after.entry_id, 12u64.to_be_bytes());
    assert_eq!(after.provenance, None);
    assert_eq!(history.lost(), 1);
    assert_eq!(history.retained_record_info(1), None);
    history.purge();
    assert_eq!(history.retained_record_info(0), None);
    assert_eq!(history.next_entry_id(), 13u64.to_be_bytes());
}
#[test]
fn explicit_epoch_preserves_old_records_and_replays_each_original_profile_after_relocation() {
    use crate::{
        caller_ied::rcb::{CallerRcbReference, ReportOptions},
        server::{
            CallerBrcbReportRuntime, CallerMmsModelVersion, CallerMmsRcbBinding,
            CallerMmsReportProvenance, CallerNamedListIdentity,
        },
    };
    let model = CallerMmsModelVersion {
        namespace: 7,
        generation: 1,
    };
    let id = CallerNamedListIdentity {
        namespace: 8,
        slot: 0,
        generation: 1,
    };
    let old = CallerMmsReportProvenance::new(model, id, 1);
    let next = CallerMmsReportProvenance::new(
        CallerMmsModelVersion {
            generation: 2,
            ..model
        },
        CallerNamedListIdentity {
            generation: 2,
            ..id
        },
        42,
    );
    let binding = CallerMmsRcbBinding {
        reference: CallerRcbReference::new("LD", "LLN0", "b", ReportClass::Buffered).unwrap(),
        report_id: header().report_id,
        data_set: header().data_set.unwrap(),
        options: ReportOptions::from_wire(header().options).unwrap(),
        configuration_revision: 1,
    };
    let mut bytes = [[0; 512]; 3];
    let mut slots = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut runtime = CallerBrcbReportRuntime::new(
        CallerBrcbHistory::new(&mut slots, 11, Default::default()).unwrap(),
    );
    let members = [CallerReportMember {
        index: 0,
        reference: None,
        reason: Some(0x40),
        value: BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
    }];
    let members = super::super::SliceMembers(&members);
    runtime
        .append_generated_provenanced(header(), [1; 6], &members, &mut [0], Some(old))
        .unwrap();
    let first = runtime.history().retained_record_info(0).unwrap();
    let mut cursor = runtime.history().cursor(OWNER, None).unwrap();
    assert!(runtime.prepare_epoch(next, binding, 1, 1).is_err());
    assert!(runtime.prepare_epoch(old, binding, 1, usize::MAX).is_err());
    assert_eq!(runtime.ingress_provenance(), Some(old));
    runtime.prepare_epoch(old, binding, 1, 1).unwrap();
    // Preparation alone changes neither capture admission nor retained record metadata.
    assert_eq!(runtime.ingress_provenance(), Some(old));
    runtime.commit_epoch(next);
    assert_eq!(runtime.ingress_provenance(), Some(next));
    assert_eq!(runtime.provenance(), Some(old));
    assert_eq!(runtime.history().retained_record_info(0), Some(first));
    let mut new_header = header();
    new_header.report_id = "new report";
    new_header.data_set = Some("LD/LLN0$new");
    new_header.configuration_revision = Some(42);
    assert!(
        runtime
            .append_generated_provenanced(new_header, [2; 6], &members, &mut [0], Some(old))
            .is_err()
    );
    assert!(
        runtime
            .append(new_header, &[2; 6], &[EMPTY], &mut [0])
            .is_err()
    );
    let mut replacement_bytes = [[0; 600]; 4];
    let mut replacement_slots = replacement_bytes
        .each_mut()
        .map(|b| CallerBrcbHistorySlot::new(b));
    let mut replacement = replacement_slots.as_mut_slice();
    runtime.relocate_history(&mut replacement).unwrap();
    runtime
        .append_generated_provenanced(new_header, [2; 6], &members, &mut [0], Some(next))
        .unwrap();
    assert_eq!(runtime.provenance(), None);
    assert_eq!(runtime.ingress_provenance(), Some(next));
    assert_eq!(runtime.history().retained_record_info(0), Some(first));
    assert_eq!(
        runtime
            .history()
            .retained_record_info(1)
            .unwrap()
            .provenance,
        Some(next)
    );
    for (index, h) in [header(), new_header].into_iter().enumerate() {
        let (receipt, output) = delivery(runtime.history(), &cursor);
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(&output[..receipt.length], Default::default())
                .unwrap(),
            ReportClass::Buffered,
            1,
        )
        .unwrap();
        assert_eq!(
            (
                report.report_id,
                report.data_set,
                report.configuration_revision
            ),
            (h.report_id, h.data_set, h.configuration_revision)
        );
        assert_eq!(
            report.entry_id,
            Some((11 + u64::try_from(index).unwrap()).to_be_bytes())
        );
        assert_eq!(
            report.timestamp,
            Some([u8::try_from(index + 1).unwrap(); 6])
        );
        assert_eq!(
            report.members().next().unwrap().value,
            BorrowedAccessResult::Success(BorrowedData::Boolean(true))
        );
        runtime
            .history()
            .commit_delivery(&mut cursor, receipt)
            .unwrap();
    }
    assert_eq!(
        (
            runtime.history().len(),
            runtime.history().lost(),
            runtime.enabled()
        ),
        (2, 0, false)
    );
}
const EMPTY: CallerReportMember<'static> = CallerReportMember {
    index: 0,
    reference: None,
    reason: None,
    value: BorrowedAccessResult::Failure(0),
};
fn header() -> CallerIedReportHeader<'static> {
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
        member_count: 1,
    }
}
fn append(history: &mut CallerBrcbHistory<'_, '_>, value: u8) -> [u8; 8] {
    history
        .append(
            header(),
            &[0, 0, 0, value, 0, 0],
            &[CallerReportMember {
                index: 0,
                reference: None,
                reason: Some(0x40),
                value: BorrowedAccessResult::Success(BorrowedData::Unsigned(u64::from(value))),
            }],
            &mut [0],
        )
        .unwrap()
}
fn delivery(
    history: &CallerBrcbHistory<'_, '_>,
    cursor: &CallerBrcbHistoryCursor,
) -> (CallerBrcbHistoryDelivery, [u8; 512]) {
    let mut output = [0; 512];
    let receipt = history
        .prepare_delivery(
            cursor,
            header().options,
            &mut [EMPTY],
            &mut [0],
            Default::default(),
            &mut output,
        )
        .unwrap()
        .unwrap();
    (receipt, output)
}
#[test]
fn wrapped_history_grows_and_shrinks_preserving_bytes_receipts_loss_and_identity() {
    let mut old = [[0; 512]; 2];
    let mut old_slots = old.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut grown = [[0xa5; 600]; 4];
    let mut grown_slots = grown.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut replacement = grown_slots.as_mut_slice();
    let mut history = CallerBrcbHistory::new(&mut old_slots, 11, Default::default()).unwrap();
    append(&mut history, 1);
    let second = append(&mut history, 2);
    let third = append(&mut history, 3);
    let mut cursor = history.cursor(OWNER, None).unwrap();
    let (pending, before) = delivery(&history, &cursor);
    assert_eq!(pending.entry_id, second);
    assert_eq!(history.lost(), 1);
    assert_eq!(history.retained_record_size(2), None);
    history.relocate(&mut replacement).unwrap();
    assert_eq!(history.capacity(), 4);
    assert_eq!(history.len(), 2);
    assert_eq!(replacement.len(), 2);
    assert!(replacement.iter().all(|s| s.length == 0));
    assert_eq!(history.lost(), 1);
    assert_eq!(history.next_entry_id(), 14u64.to_be_bytes());
    let (retried, after) = delivery(&history, &cursor);
    assert_eq!(retried.entry_id, second);
    assert_eq!(before, after);
    history.commit_delivery(&mut cursor, pending).unwrap();
    let (pending, _) = delivery(&history, &cursor);
    assert_eq!(pending.entry_id, third);
    // The exact original two buffers can be returned without an intermediate history owner.
    history.relocate(&mut replacement).unwrap();
    assert_eq!(history.capacity(), 2);
    assert_eq!(replacement.len(), 4);
    history.commit_delivery(&mut cursor, pending).unwrap();
    assert_eq!(history.cursor(OWNER, Some(second)).unwrap().next, 13);
    assert_eq!(append(&mut history, 4), 14u64.to_be_bytes());
    assert_eq!(history.lost(), 2);
    assert!(history.cursor(OWNER, Some(second)).is_err());
}
#[test]
fn every_rejection_preserves_both_storages_and_pending_receipt_then_retry_succeeds() {
    let mut old = [[0; 512]; 2];
    let mut old_slots = old.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut good = [0x5a; 600];
    let mut short = [0xa5; 1];
    let mut slots = [
        CallerBrcbHistorySlot::new(&mut good),
        CallerBrcbHistorySlot::new(&mut short),
    ];
    let mut replacement = slots.as_mut_slice();
    let mut zero_slots = [];
    let mut zero = zero_slots.as_mut_slice();
    let mut single_bytes = [0; 512];
    let mut single_slot = [CallerBrcbHistorySlot::new(&mut single_bytes)];
    let mut single = single_slot.as_mut_slice();
    let mut valid_bytes = [[0; 600]; 3];
    let mut valid_slots = valid_bytes
        .each_mut()
        .map(|b| CallerBrcbHistorySlot::new(b));
    let mut valid = valid_slots.as_mut_slice();
    let mut history = CallerBrcbHistory::new(&mut old_slots, 1, Default::default()).unwrap();
    append(&mut history, 1);
    append(&mut history, 2);
    let mut cursor = history.cursor(OWNER, None).unwrap();
    let (pending, before) = delivery(&history, &cursor);
    assert_eq!(
        history.relocate(&mut zero),
        Err(CallerBrcbHistoryRelocationError::Storage)
    );
    assert_eq!(
        history.relocate(&mut single),
        Err(CallerBrcbHistoryRelocationError::Slots {
            required: 2,
            provided: 1
        })
    );
    assert_eq!(
        history.relocate(&mut replacement),
        Err(CallerBrcbHistoryRelocationError::Bytes {
            index: 1,
            required: history.at(1).length,
            provided: 1,
        })
    );
    assert_eq!(replacement[0].bytes, &[0x5a; 600]);
    assert_eq!(replacement[1].bytes, &[0xa5; 1]);
    assert!(replacement.iter().all(|s| s.length == 0));
    // Dirty slots are refused even when there is enough capacity and no short destination.
    valid[2].length = 1;
    assert_eq!(
        history.relocate(&mut valid),
        Err(CallerBrcbHistoryRelocationError::Storage)
    );
    assert_eq!(valid[0].bytes, &[0; 600]);
    valid[2].length = 0;
    assert_eq!(history.next_entry_id(), 3u64.to_be_bytes());
    assert_eq!(history.capacity(), 2);
    assert_eq!(before, delivery(&history, &cursor).1);
    history.relocate(&mut valid).unwrap();
    history.commit_delivery(&mut cursor, pending).unwrap();
    assert_eq!(delivery(&history, &cursor).0.entry_id, 2u64.to_be_bytes());
}
#[test]
fn empty_and_purged_histories_preserve_loss_baseline_without_resurrecting_records() {
    let mut old = [[0; 512]; 1];
    let mut old_slots = old.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut new = [[0; 600]; 2];
    let mut new_slots = new.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
    let mut replacement = new_slots.as_mut_slice();
    let mut history = CallerBrcbHistory::new(&mut old_slots, 1, Default::default()).unwrap();
    history.relocate(&mut replacement).unwrap();
    assert_eq!(history.capacity(), 2);
    let first = append(&mut history, 1);
    append(&mut history, 2);
    append(&mut history, 3);
    assert_eq!(history.lost(), 1);
    let cursor = history.cursor(OWNER, None).unwrap();
    let (pending, _) = delivery(&history, &cursor);
    history.purge();
    history.relocate(&mut replacement).unwrap();
    assert_eq!(history.capacity(), 1);
    assert!(history.is_empty());
    assert_eq!(history.lost(), 1);
    assert_eq!(history.next_entry_id(), 4u64.to_be_bytes());
    let mut cursor = cursor;
    assert!(history.commit_delivery(&mut cursor, pending).is_err());
    assert!(history.cursor(OWNER, Some(first)).is_err());
    let cursor = history.cursor(OWNER, None).unwrap();
    append(&mut history, 4);
    let (receipt, bytes) = delivery(&history, &cursor);
    let report = CallerIedReport::decode(
        decode_information_report_borrowed(&bytes[..receipt.length], Default::default()).unwrap(),
        ReportClass::Buffered,
        1,
    )
    .unwrap();
    assert_eq!(report.buffer_overflow, Some(false));
    assert_eq!(receipt.entry_id, 4u64.to_be_bytes());
}
