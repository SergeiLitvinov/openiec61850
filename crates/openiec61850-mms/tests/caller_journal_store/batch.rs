//! Aggregate history limits, pending identity/order and abort without published metadata.
use super::*;
fn entry(id: &[u8]) -> BorrowedJournalDataEntry<'_> {
    BorrowedJournalDataEntry {
        entry_id: id,
        time: &[0, 0, 0, 1],
        variables: BorrowedJournalEncodedVariables::from_slice(&VALUES),
    }
}
#[test]
fn batch_reserves_distinct_original_slots_copies_input_and_commits_the_whole_prefix() {
    let mut bytes = [[0xa5; 128]; 3];
    let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
    let mut store =
        CallerJournalStore::attach(NAME, &mut slots, CallerJournalStoreLimits::default()).unwrap();
    store.append(entry(b"retained"), 1).unwrap();
    let original_bytes = store.retained_bytes();
    let mut pending = [None; 3];
    {
        let mut batch = store.prepare_batch(&mut pending[..2]).unwrap();
        let mut id = *b"first";
        batch.push(entry(&id), 2).unwrap();
        let copied = batch.encoded(0).unwrap().to_vec();
        id.fill(b'?');
        assert_eq!(id, [b'?'; 5]);
        assert_eq!(batch.encoded(0).unwrap(), copied);
        assert_eq!(batch.retained_count(), 1);
        assert_eq!(batch.len(), 1);
        assert!(batch.push(entry(b"first"), 2).is_err());
        assert!(batch.push(entry(b"early"), 1).is_err());
        assert!(batch.push(entry(b"retained"), 2).is_err());
        assert_eq!(batch.len(), 1);
        batch.push(entry(b"second"), 2).unwrap();
        assert!(batch.push(entry(b"extra"), 3).is_err());
        assert_eq!(batch.commit(), 2);
    }
    assert!(pending.iter().all(Option::is_none));
    assert_eq!(store.len(), 3);
    assert!(store.retained_bytes() > original_bytes);
    assert_eq!(store.entry_at(0).unwrap().cursor.entry_id, b"retained");
    assert_eq!(store.entry_at(1).unwrap().cursor.entry_id, b"first");
    assert_eq!(store.entry_at(2).unwrap().cursor.entry_id, b"second");
}
#[test]
fn batch_late_slot_and_total_byte_refusals_abort_every_unpublished_record() {
    for case in 0..3 {
        let mut bytes = [[0xa5; 128]; 2];
        let [first, second] = &mut bytes;
        let mut slots = [
            CallerJournalRecordSlot::new(first),
            CallerJournalRecordSlot::new(if case == 0 { &mut second[..1] } else { second }),
        ];
        let mut limits = CallerJournalStoreLimits::default();
        if case == 1 {
            limits.max_records = 1;
        }
        if case == 2 {
            limits.max_total_bytes = 60;
        }
        let mut store = CallerJournalStore::attach(NAME, &mut slots, limits).unwrap();
        let mut pending = [None; 2];
        {
            let mut batch = store.prepare_batch(&mut pending).unwrap();
            batch.push(entry(b"first"), 1).unwrap();
            assert!(batch.push(entry(b"second"), 2).is_err());
            assert_eq!(batch.len(), 1);
            assert_eq!(batch.retained_count(), 0);
        }
        assert_eq!(store.len(), 0);
        assert_eq!(store.retained_bytes(), 0);
        assert!(pending.iter().all(Option::is_none));
        assert!(
            store
                .into_slots()
                .iter()
                .all(|slot| slot.encoded().is_empty())
        );
    }
}
#[test]
fn batch_exact_annotation_response_and_data_share_the_original_validation() {
    let mut bytes = [[0; 256]; 2];
    let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
    let mut store =
        CallerJournalStore::attach(NAME, &mut slots, CallerJournalStoreLimits::default()).unwrap();
    let mut pending = [None; 2];
    let mut annotation =
        super::response(b"note", 1, &super::tlv(0xa3, &super::tlv(0x1a, b"copied")));
    {
        let mut batch = store.prepare_batch(&mut pending).unwrap();
        batch.push_response(&annotation, 1).unwrap();
        annotation.fill(0);
        assert!(batch.push_response(&[0], 2).is_err());
        batch.push(entry(b"data"), 2).unwrap();
        assert_eq!(batch.commit(), 2);
    }
    assert_eq!(
        store.entry_at(0).unwrap().annotation,
        Some(b"copied".as_slice())
    );
    assert_eq!(store.entry_at(1).unwrap().cursor.entry_id, b"data");
    assert!(pending.iter().all(Option::is_none));
}
