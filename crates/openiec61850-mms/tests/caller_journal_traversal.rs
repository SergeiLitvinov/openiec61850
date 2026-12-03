//! Whole-query budgets, stable cursor ownership and page admission atomicity.
use openiec61850_mms::{
    journal::*,
    variable_access::{ObjectName, VariableAccessError},
};
fn query(stop: Option<JournalStop<'_>>) -> BorrowedJournalQuery<'_> {
    BorrowedJournalQuery {
        name: ObjectName::VmdSpecific(b"log"),
        start: None,
        stop,
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: None,
    }
}
fn page(id: u32, entries: &[&[u8]], more: bool, bytes: &mut [u8]) -> usize {
    let entries: Vec<_> = entries
        .iter()
        .map(|id| BorrowedJournalDataEntry {
            entry_id: id,
            time: &[0, 0, 0, 1],
            variables: BorrowedJournalEncodedVariables::from_slice(&[]),
        })
        .collect();
    encode_read_journal_response_into(id, &entries, more, JournalLimits::default(), bytes).unwrap()
}

#[test]
#[ignore = "Opt-in host performance profile"]
fn caller_journal_admission_profile() {
    use std::{hint::black_box, time::Instant};

    fn median_ns(mut turn: impl FnMut()) -> u128 {
        const TURNS: usize = 32;
        turn();
        let mut samples = [0; 7];
        for sample in &mut samples {
            let start = Instant::now();
            for _ in 0..TURNS {
                turn();
            }
            *sample = start.elapsed().as_nanos() / TURNS as u128;
        }
        samples.sort_unstable();
        samples[samples.len() / 2]
    }

    for count in [32u16, 128, 256] {
        let mut value = vec![0xa1, 96];
        value.extend((0..32).flat_map(|_| [0x83, 1, 0xff]));
        let variables = [(b"values".as_slice(), value.as_slice())];
        let ids: Vec<_> = (0..count).map(u16::to_be_bytes).collect();
        let entries: Vec<_> = ids
            .iter()
            .map(|id| BorrowedJournalDataEntry {
                entry_id: id,
                time: &[0, 0, 0, 1, 0, 1],
                variables: BorrowedJournalEncodedVariables::from_slice(&variables),
            })
            .collect();
        let limits = CallerJournalTraversalLimits::default();
        let mut wire = vec![0; limits.page.max_pdu_size];
        let used =
            encode_read_journal_response_into(1, &entries, false, limits.page, &mut wire).unwrap();
        let wire = &wire[..used];
        let mut memory = vec![[0; 16]; usize::from(count)];
        let mut slots: Vec<_> = memory
            .iter_mut()
            .map(|bytes| CallerJournalCursorSlot::new(bytes))
            .collect();
        let traversal = CallerJournalTraversal::new(query(None), limits, 50, &mut slots).unwrap();
        let decode_ns = median_ns(|| {
            black_box(decode_read_journal_borrowed(black_box(wire), limits.page).unwrap());
        });
        let admission_ns = median_ns(|| {
            black_box(traversal.validate_response(1, 1, black_box(wire)).unwrap());
        });
        let comparisons = u32::from(count) * (u32::from(count) - 1) / 2;
        println!(
            "JOURNAL_ADMISSION entries={count} bytes={used} comparisons={comparisons} decode_ns={decode_ns} admission_ns={admission_ns}"
        );
        assert_eq!(traversal.usage(), CallerJournalTraversalUsage::default());
    }
}

#[test]
fn duplicate_across_cursor_blocks_preserves_page_and_storage() {
    let mut memory = [[0x55; 16]; 10];
    let mut slots = memory
        .each_mut()
        .map(|bytes| CallerJournalCursorSlot::new(bytes));
    let mut traversal = CallerJournalTraversal::new(
        query(None),
        CallerJournalTraversalLimits::default(),
        50,
        &mut slots,
    )
    .unwrap();
    let mut wire = [0; 1024];
    let mut ids: [&[u8]; 10] = [b"a", b"b", b"c", b"d", b"e", b"f", b"g", b"h", b"i", b"a"];
    let used = page(1, &ids, false, &mut wire);
    assert!(matches!(
        traversal.accept_response(1, 1, &wire[..used]),
        Err(VariableAccessError::MissingField(
            "duplicate journal cursor"
        ))
    ));
    assert_eq!(traversal.usage(), CallerJournalTraversalUsage::default());
    assert_eq!(traversal.history_len(), 0);
    let slots = traversal.into_slots();
    assert!(slots.iter().all(|slot| slot.cursor().is_none()));
    assert_eq!(memory, [[0x55; 16]; 10]);

    let mut slots = memory
        .each_mut()
        .map(|bytes| CallerJournalCursorSlot::new(bytes));
    let mut traversal = CallerJournalTraversal::new(
        query(None),
        CallerJournalTraversalLimits::default(),
        50,
        &mut slots,
    )
    .unwrap();
    ids[9] = b"j";
    let used = page(1, &ids, false, &mut wire);
    traversal.accept_response(1, 1, &wire[..used]).unwrap();
    assert_eq!(traversal.usage().cursor_comparisons, 45);
}

#[test]
fn initial_cursor_and_comparison_budget_are_included_in_atomic_admission() {
    let mut storage = [[0x55; 16]; 3];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerJournalCursorSlot::new(bytes));
    let input = BorrowedJournalQuery {
        after: Some(BorrowedJournalCursor {
            time: &[0, 0, 0, 1],
            entry_id: b"initial",
        }),
        ..query(None)
    };
    let limits = CallerJournalTraversalLimits {
        max_cursor_comparisons: 1,
        ..Default::default()
    };
    let mut traversal = CallerJournalTraversal::new(input, limits, 50, &mut slots).unwrap();
    let mut bytes = [0; 256];
    let length = page(1, &[b"initial"], true, &mut bytes);
    assert!(traversal.accept_response(1, 1, &bytes[..length]).is_err());
    let length = page(1, &[b"next"], true, &mut bytes);
    traversal.validate_response(1, 1, &bytes[..length]).unwrap();
    assert_eq!(traversal.usage(), CallerJournalTraversalUsage::default());
    traversal.accept_response(1, 1, &bytes[..length]).unwrap();
    assert_eq!(traversal.usage().cursor_comparisons, 1);
    let usage = traversal.usage();
    let length = page(2, &[b"last"], false, &mut bytes);
    assert!(traversal.accept_response(2, 2, &bytes[..length]).is_err());
    assert_eq!(traversal.usage(), usage);
    let _ = traversal.into_slots();
    assert_eq!(storage[2], [0x55; 16]);
    let mut tiny = [0x55; 1];
    let mut slots = [CallerJournalCursorSlot::new(&mut tiny)];
    assert!(CallerJournalTraversal::new(input, limits, 50, &mut slots).is_err());
    assert!(slots[0].cursor().is_none());
    assert_eq!(tiny, [0x55; 1]);
}
#[test]
fn comparison_budget_preflights_entire_page_and_preserves_retry() {
    let mut storage = [[0x55; 16]; 4];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerJournalCursorSlot::new(bytes));
    let limits = CallerJournalTraversalLimits {
        max_cursor_comparisons: 3,
        ..Default::default()
    };
    let mut traversal = CallerJournalTraversal::new(query(None), limits, 50, &mut slots).unwrap();
    let mut bytes = [0; 256];
    let length = page(1, &[b"one", b"two"], true, &mut bytes);
    traversal.accept_response(1, 1, &bytes[..length]).unwrap();
    let before = traversal.usage();
    assert_eq!(before.cursor_comparisons, 1);

    let length = page(2, &[b"one", b"four"], false, &mut bytes);
    assert!(matches!(
        traversal.accept_response(2, 2, &bytes[..length]),
        Err(VariableAccessError::ResourceLimitExceeded {
            resource: "journal cursor comparisons",
            limit: 3
        })
    ));
    assert_eq!(traversal.usage(), before);
    assert_eq!(traversal.accepted_cursor().unwrap().entry_id, b"two");

    let length = page(2, &[b"three"], false, &mut bytes);
    traversal.accept_response(2, 2, &bytes[..length]).unwrap();
    assert_eq!(traversal.state(), CallerJournalTraversalState::Complete);
    assert_eq!(traversal.usage().cursor_comparisons, 3);
}
#[test]
fn signed_counts_fixed_ranges_and_cursor_storage_survive_response_reuse() {
    for count in [3, -3, i32::MIN] {
        let mut storage = [[0x55; 16]; 4];
        let mut slots = storage
            .each_mut()
            .map(|bytes| CallerJournalCursorSlot::new(bytes));
        let tags = [&b"sample"[..]];
        let input = BorrowedJournalQuery {
            start: Some(JournalStart::Entry(b"first")),
            variables: BorrowedJournalFilters::from_slice(&tags),
            ..query(Some(JournalStop::Entries(count)))
        };
        let mut traversal = CallerJournalTraversal::new(
            input,
            CallerJournalTraversalLimits::default(),
            50,
            &mut slots,
        )
        .unwrap();
        let mut bytes = [0; 256];
        let length = page(7, &[b"one", b"two"], true, &mut bytes);
        assert_eq!(
            traversal
                .accept_response(7, 1, &bytes[..length])
                .unwrap()
                .entries
                .len(),
            2
        );
        bytes.fill(0x88);
        let current = traversal.query(2).unwrap();
        assert_eq!(current.after.unwrap().entry_id, b"two");
        assert_eq!(current.start, input.start);
        assert_eq!(current.variables, input.variables);
        assert_eq!(
            current.stop,
            Some(JournalStop::Entries(if count == i32::MIN {
                i32::MIN + 2
            } else {
                count.signum()
            }))
        );
        let length = traversal.encode_request(8, 2, &mut bytes).unwrap();
        let (_, decoded) =
            decode_read_journal_request_borrowed(&bytes[..length], JournalLimits::default())
                .unwrap();
        assert_eq!(decoded, traversal.query(2).unwrap());
        let length = page(8, &[b"three"], count != i32::MIN, &mut bytes);
        traversal.accept_response(8, 3, &bytes[..length]).unwrap();
        assert_eq!(traversal.state(), CallerJournalTraversalState::Complete);
        assert_eq!(traversal.usage().pages, 2);
        assert_eq!(traversal.usage().entries, 3);
        assert!(traversal.query(4).is_err());
        let slots = traversal.into_slots();
        assert_eq!(slots[2].cursor().unwrap().entry_id, b"three");
        assert!(slots[3].cursor().is_none());
        assert!(storage.iter().all(|bytes| bytes[9..] == [0x55; 7]));
    }
}
#[test]
fn duplicate_late_member_wrong_id_deadline_and_cancel_preserve_usage_and_history() {
    let mut storage = [[0x55; 16]; 4];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerJournalCursorSlot::new(bytes));
    let mut traversal = CallerJournalTraversal::new(
        query(None),
        CallerJournalTraversalLimits::default(),
        10,
        &mut slots,
    )
    .unwrap();
    let mut bytes = [0; 256];
    let length = page(1, &[b"one"], true, &mut bytes);
    traversal.accept_response(1, 1, &bytes[..length]).unwrap();
    let before = traversal.usage();
    for entries in [
        &[&b"new"[..], &b"one"[..]][..],
        &[&b"new"[..], &b"new"[..]][..],
    ] {
        let length = page(2, entries, true, &mut bytes);
        assert!(traversal.accept_response(2, 2, &bytes[..length]).is_err());
        assert_eq!(traversal.usage(), before);
        assert_eq!(traversal.query(2).unwrap().after.unwrap().entry_id, b"one");
    }
    let length = page(3, &[b"new"], false, &mut bytes);
    assert!(traversal.accept_response(2, 2, &bytes[..length]).is_err());
    assert!(traversal.accept_response(3, 10, &bytes[..length]).is_err());
    assert_eq!(traversal.usage(), before);
    traversal.cancel();
    assert_eq!(traversal.state(), CallerJournalTraversalState::Cancelled);
    assert!(traversal.accept_response(3, 2, &bytes[..length]).is_err());
    let slots = traversal.into_slots();
    assert!(slots[1..].iter().all(|slot| slot.cursor().is_none()));
    assert_eq!(storage[1..], [[0x55; 16]; 3]);
}
#[test]
fn aggregate_limits_and_late_short_storage_reject_whole_pages_atomically() {
    let mut bytes = [0; 256];
    let length = page(1, &[b"one", b"two"], true, &mut bytes);
    let defaults = CallerJournalTraversalLimits::default();
    for limits in [
        CallerJournalTraversalLimits {
            max_pages: 1,
            ..defaults
        },
        CallerJournalTraversalLimits {
            max_entries: 1,
            ..defaults
        },
        CallerJournalTraversalLimits {
            max_bytes: length - 1,
            ..defaults
        },
        CallerJournalTraversalLimits {
            max_entries: 2,
            ..defaults
        },
        CallerJournalTraversalLimits {
            max_bytes: length,
            ..defaults
        },
    ] {
        let mut storage = [[0x55; 16]; 3];
        let mut slots = storage
            .each_mut()
            .map(|bytes| CallerJournalCursorSlot::new(bytes));
        let mut traversal =
            CallerJournalTraversal::new(query(None), limits, 10, &mut slots).unwrap();
        assert!(traversal.accept_response(1, 1, &bytes[..length]).is_err());
        assert_eq!(traversal.usage(), CallerJournalTraversalUsage::default());
        assert!(
            traversal
                .into_slots()
                .iter()
                .all(|slot| slot.cursor().is_none())
        );
        assert_eq!(storage, [[0x55; 16]; 3]);
    }
    let (mut first, mut second) = ([0x55; 16], [0x66; 1]);
    let mut slots = [
        CallerJournalCursorSlot::new(&mut first),
        CallerJournalCursorSlot::new(&mut second),
    ];
    let mut traversal = CallerJournalTraversal::new(query(None), defaults, 10, &mut slots).unwrap();
    assert!(traversal.accept_response(1, 1, &bytes[..length]).is_err());
    assert_eq!(traversal.usage(), CallerJournalTraversalUsage::default());
    let _ = traversal.into_slots();
    assert_eq!(first, [0x55; 16]);
    assert_eq!(second, [0x66; 1]);
}
