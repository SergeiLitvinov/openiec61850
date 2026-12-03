//! Caller-owned records, local range/filter policy and atomic bounded page publication.
use openiec61850_mms::{
    data::BorrowedData,
    journal::*,
    variable_access::{ObjectName, VariableAccessError},
};
#[path = "caller_journal_store/batch.rs"]
mod batch;
const NAME: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD0",
    item_id: b"log",
};
const IDS: [&[u8]; 4] = [b"z", b"b", b"r", b"a"];
const VALUES: [(&[u8], &[u8]); 2] = [(b"x", &[0x83, 1, 0x7f]), (b"y", &[0x85, 1, 7])];
fn query<'a>() -> BorrowedJournalQuery<'a> {
    BorrowedJournalQuery {
        name: NAME,
        start: None,
        stop: None,
        variables: BorrowedJournalFilters::from_slice(&[]),
        after: None,
    }
}

#[test]
fn damaged_checkpoint_preserves_record_buffer_for_corrected_restore() {
    let limits = CallerJournalStoreLimits::default();
    let mut original = [0; 128];
    let mut slots = [CallerJournalRecordSlot::new(&mut original)];
    let mut store = CallerJournalStore::attach(NAME, &mut slots, limits).unwrap();
    let entry = BorrowedJournalDataEntry {
        entry_id: b"record",
        time: &[0, 0, 0, 1],
        variables: BorrowedJournalEncodedVariables::from_slice(&VALUES),
    };
    store.append(entry, 17).unwrap();
    let (records, start, end) = store.checkpoint();
    let valid = records[0].encoded();
    let mut loaded = [0x5a; 128];
    loaded[..valid.len()].copy_from_slice(valid);
    loaded[0] = 0;
    let damaged = loaded;
    let mut slots = [CallerJournalRecordSlot::from_retained(&mut loaded, valid.len(), 17).unwrap()];
    let tight_limits = CallerJournalStoreLimits {
        max_total_bytes: valid.len() - 1,
        ..limits
    };
    assert!(matches!(
        CallerJournalStore::restore(NAME, &mut slots, tight_limits, start, end),
        Err(VariableAccessError::ResourceLimitExceeded {
            resource: "journal retained bytes",
            ..
        })
    ));
    assert!(matches!(
        CallerJournalStore::restore(NAME, &mut slots, limits, start, end + 1),
        Err(VariableAccessError::MissingField(
            "journal checkpoint position interval"
        ))
    ));
    assert!(CallerJournalStore::restore(NAME, &mut slots, limits, start, end).is_err());
    let [slot] = slots;
    assert_eq!(slot.time_key(), Some(17));
    let (loaded, length) = slot.into_storage();
    assert_eq!(loaded, &damaged);
    loaded[..length].copy_from_slice(valid);
    let mut slots = [CallerJournalRecordSlot::from_retained(loaded, length, 17).unwrap()];
    let restored = CallerJournalStore::restore(NAME, &mut slots, limits, start, end).unwrap();
    assert_eq!(restored.checkpoint().0[0].encoded(), valid);
}

#[test]
fn empty_checkpoint_resumes_at_last_available_position_without_wrapping() {
    let mut bytes = [0; 128];
    let mut slots = [CallerJournalRecordSlot::new(&mut bytes)];
    let limits = CallerJournalStoreLimits::default();
    let last = u64::MAX - 1;
    let mut store = CallerJournalStore::restore(NAME, &mut slots, limits, last, last).unwrap();
    let entry = BorrowedJournalDataEntry {
        entry_id: b"last",
        time: &[0, 0, 0, 1],
        variables: BorrowedJournalEncodedVariables::from_slice(&VALUES),
    };
    store.append(entry, 1).unwrap();
    let cursor = BorrowedJournalCursor {
        time: entry.time,
        entry_id: entry.entry_id,
    };
    assert_eq!(
        store.history_coordinates(cursor).unwrap(),
        (Some(last), last, u64::MAX)
    );
    assert_eq!(store.remove_oldest(1), 1);
    let (slots, start, end) = store.into_checkpoint();
    assert_eq!((start, end), (u64::MAX, u64::MAX));
    let mut store = CallerJournalStore::restore(NAME, slots, limits, start, end).unwrap();
    assert!(store.append(entry, 1).is_err());
    assert_eq!(
        store.history_coordinates(cursor).unwrap(),
        (None, start, end)
    );
    assert_eq!(store.retained_bytes(), 0);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep append counts and cursor reuse in the same journal lifecycle"
)]
fn history_snapshot_counts_committed_appends_and_detects_reused_opaque_cursor() {
    const TIME: &[u8] = b"\0\0\0\x01";
    let cursor = |entry_id| BorrowedJournalCursor {
        time: TIME,
        entry_id,
    };
    let entry = |entry_id| BorrowedJournalDataEntry {
        entry_id,
        time: TIME,
        variables: BorrowedJournalEncodedVariables::from_slice(&VALUES),
    };
    let mut memory = [[0; 128]; 3];
    let mut slots = memory
        .each_mut()
        .map(|bytes| CallerJournalRecordSlot::new(bytes));
    let mut store =
        CallerJournalStore::attach(NAME, &mut slots, CallerJournalStoreLimits::default()).unwrap();
    let observe = |store: &CallerJournalStore<'static, '_, '_>, key: &'static [u8], now| {
        store
            .history_snapshot(
                cursor(key),
                b"source",
                b"history",
                LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
                now,
            )
            .unwrap()
    };
    let empty = observe(&store, b"z", 1);
    assert_eq!(
        (
            empty.retained_from,
            empty.next_position,
            empty.anchor_position
        ),
        (0, 0, None)
    );

    drop(store.prepare_append(entry(b"z"), 1).unwrap());
    {
        let mut scratch = [None; 2];
        let mut batch = store.prepare_batch(&mut scratch).unwrap();
        batch.push(entry(b"z"), 1).unwrap();
        batch.push(entry(b"b"), 1).unwrap();
    }
    assert_eq!(observe(&store, b"z", 1).next_position, 0);
    {
        let mut scratch = [None; 2];
        let mut batch = store.prepare_batch(&mut scratch).unwrap();
        batch.push(entry(b"z"), 1).unwrap();
        batch.push(entry(b"b"), 1).unwrap();
        assert_eq!(batch.commit(), 2);
    }
    let before = observe(&store, b"z", 2);
    assert_eq!(
        (
            before.retained_from,
            before.next_position,
            before.anchor_position
        ),
        (0, 2, Some(0))
    );
    assert_eq!(
        store
            .history_snapshot(
                BorrowedJournalCursor {
                    time: b"\0\0\0\x02",
                    entry_id: b"z"
                },
                b"source",
                b"history",
                LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
                2,
            )
            .unwrap()
            .anchor_position,
        None,
    );
    assert_eq!(store.remove_oldest(1), 1);
    let second = observe(&store, b"b", 3);
    assert_eq!(
        (
            second.retained_from,
            second.next_position,
            second.anchor_position
        ),
        (1, 2, Some(1))
    );
    assert_eq!(before.validate_advance(second, 1, 3, 0), Ok(()));
    assert_eq!(observe(&store, b"z", 3).anchor_position, None);

    let limits = CallerJournalStoreLimits::default();
    let (slots, start, end) = store.checkpoint();
    assert_eq!((start, end), (1, 2));
    assert_eq!(slots.len(), 1);
    let mut restored_bytes = [0; 128];
    let retained = slots[0].encoded();
    restored_bytes[..retained.len()].copy_from_slice(retained);
    let mut spare = [0; 128];
    let mut restored_slots = [
        CallerJournalRecordSlot::from_retained(
            &mut restored_bytes,
            retained.len(),
            slots[0].time_key().unwrap(),
        )
        .unwrap(),
        CallerJournalRecordSlot::new(&mut spare),
    ];
    assert_eq!(observe(&store, b"b", 3).anchor_position, Some(1));
    let (slots, detached_start, detached_end) = store.into_checkpoint();
    assert_eq!((detached_start, detached_end), (start, end));
    assert!(CallerJournalStore::restore(NAME, slots, limits, start, end + 1).is_err());
    assert!(CallerJournalStore::restore(NAME, slots, limits, u64::MAX, u64::MAX).is_err());
    let mut store =
        CallerJournalStore::restore(NAME, &mut restored_slots, limits, start, end).unwrap();
    assert_eq!(
        store.history_coordinates(cursor(b"b")).unwrap(),
        (Some(1), 1, 2)
    );
    assert_eq!(
        before.validate_advance(observe(&store, b"b", 3), 1, 3, 0),
        Ok(())
    );

    store.append(entry(b"z"), 1).unwrap();
    let continuation = BorrowedJournalQuery {
        after: Some(cursor(b"b")),
        variables: BorrowedJournalFilters::from_slice(&[b"y"]),
        ..query()
    };
    let mut response = [0; 128];
    let wire_limits = JournalLimits::default();
    let used = store
        .encode_read_response_into(7, continuation, |_| None, wire_limits, &mut response)
        .unwrap();
    let (invoke, page) = decode_read_journal_borrowed(&response[..used], wire_limits).unwrap();
    assert_eq!(invoke, 7);
    assert!(!page.more_follows);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries.iter().next().unwrap().cursor, cursor(b"z"));
    let reused = observe(&store, b"z", 4);
    assert_eq!(reused.anchor_position, Some(2));
    assert_eq!(
        before.assess_resume(Some(reused), 4, 0).reason,
        LogHistoryReason::AnchorReused
    );
    assert_eq!(store.remove_oldest(usize::MAX), 2);
    let empty_again = observe(&store, b"z", 5);
    assert_eq!(
        (empty_again.retained_from, empty_again.next_position),
        (3, 3)
    );
    // Position 1 was consumed. Position 2 was appended and then evicted
    // without being consumed. An empty window still carries that boundary.
    let consumed_anchor = observe(&store, b"b", 5);
    let loss = before
        .validate_advance(consumed_anchor, 1, 5, 0)
        .unwrap_err();
    assert_eq!(loss.status, LogHistoryStatus::LossDetected);
    assert_eq!(loss.reason, LogHistoryReason::UnreadRecordsEvicted);

    let invalid_time = BorrowedJournalCursor {
        time: &[0xff; 4],
        entry_id: b"b",
    };
    assert!(
        store
            .history_snapshot(
                invalid_time,
                b"source",
                b"history",
                LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
                5
            )
            .is_err()
    );
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the complete service lifecycle"
)]
fn history_access_refuses_the_whole_window_when_any_record_is_denied() {
    struct Policy {
        aggregate: bool,
        denied: Option<usize>,
        checked: usize,
    }
    impl CallerJournalAccessPolicy for Policy {
        fn authorize_history_source(
            &mut self,
            request: CallerJournalHistoryAccess<'_>,
            source: &[u8],
            history: &[u8],
        ) -> bool {
            source == b"source" && history == b"epoch" && self.authorize_history(request)
        }

        fn authorize_history(&mut self, request: CallerJournalHistoryAccess<'_>) -> bool {
            assert_eq!(request.journal, NAME);
            assert_eq!(request.retained_entries, IDS.len());
            assert_eq!(self.checked, 0);
            self.aggregate
        }

        fn authorize_entry(&mut self, request: CallerJournalEntryAccess<'_>) -> bool {
            assert_eq!(request.query, query());
            assert_eq!(
                (request.index, request.retained_index),
                (self.checked, self.checked)
            );
            assert_eq!(request.entry.cursor.entry_id, IDS[self.checked]);
            self.checked += 1;
            self.denied != Some(request.index)
        }
    }

    fixture(|store| {
        let anchor = store.entry_at(0).unwrap().cursor;
        let denied = CallerJournalAccessError::AccessDenied { index: None };
        let mut policy = Policy {
            aggregate: true,
            denied: None,
            checked: 0,
        };
        for (source, history) in [
            (b"other".as_slice(), b"epoch".as_slice()),
            (b"source", b"old"),
        ] {
            let result = store.history_snapshot_authorized(
                anchor,
                source,
                history,
                LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
                1,
                &mut policy,
            );
            assert!(matches!(result, Err(error) if error == denied));
            assert_eq!(policy.checked, 0);
        }
        for (aggregate, denied_entry, expected_checks) in
            [(false, None, 0), (true, Some(3), 4), (true, None, 4)]
        {
            let mut policy = Policy {
                aggregate,
                denied: denied_entry,
                checked: 0,
            };
            let result = store.history_snapshot_authorized(
                anchor,
                b"source",
                b"epoch",
                LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
                1,
                &mut policy,
            );
            if aggregate && denied_entry.is_none() {
                let snapshot = result.unwrap();
                assert_eq!(
                    (
                        snapshot.retained_from,
                        snapshot.next_position,
                        snapshot.anchor_position
                    ),
                    (0, 4, Some(0))
                );
            } else {
                assert!(matches!(result, Err(error) if error == denied));
            }
            assert_eq!(policy.checked, expected_checks);
        }
        let missing = BorrowedJournalCursor {
            entry_id: b"missing",
            ..anchor
        };
        let mut policy = Policy {
            aggregate: true,
            denied: Some(3),
            checked: 0,
        };
        let result = store.history_snapshot_authorized(
            missing,
            b"source",
            b"epoch",
            LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
            1,
            &mut policy,
        );
        assert!(matches!(result, Err(error) if error == denied));
        assert_eq!(store.len(), IDS.len());
    });
}

#[derive(Default)]
struct ReadPolicy {
    aggregate: usize,
    entries: usize,
    permit: bool,
    deny: Option<usize>,
    reverse: bool,
}
impl CallerJournalAccessPolicy for ReadPolicy {
    fn authorize_read(&mut self, request: CallerJournalReadAccess<'_>) -> bool {
        assert_eq!(self.aggregate, 0);
        assert_eq!(self.entries, 0);
        assert_eq!(request.query.name, NAME);
        assert!(request.encoded_size > 0);
        self.aggregate += 1;
        self.permit
    }
    fn authorize_entry(&mut self, request: CallerJournalEntryAccess<'_>) -> bool {
        assert_eq!(self.aggregate, 1);
        assert_eq!(request.index, self.entries);
        assert_eq!(
            request.retained_index,
            if self.reverse {
                3 - request.index
            } else {
                request.index
            }
        );
        assert_eq!(request.entry.cursor.entry_id, IDS[request.retained_index]);
        assert_eq!(
            request.time_key,
            u64::try_from(request.retained_index + 1).unwrap()
        );
        self.entries += 1;
        self.deny != Some(request.index)
    }
}
#[test]
fn protected_page_preflights_before_permission_and_preserves_output_on_denial() {
    fixture(|store| {
        let mut output = [0x66; 512];
        let mut policy = ReadPolicy {
            permit: true,
            deny: Some(1),
            ..Default::default()
        };
        assert!(matches!(
            store.encode_read_response_authorized_into(
                1,
                query(),
                |_| None,
                JournalLimits::default(),
                &mut policy,
                &mut output[..1],
            ),
            Err(CallerJournalAccessError::Validation(_))
        ));
        assert_eq!((policy.aggregate, policy.entries), (0, 0));
        let wrong = BorrowedJournalQuery {
            name: ObjectName::VmdSpecific(b"wrong"),
            ..query()
        };
        assert!(
            store
                .encode_read_response_authorized_into(
                    1,
                    wrong,
                    |_| None,
                    JournalLimits::default(),
                    &mut policy,
                    &mut output,
                )
                .is_err()
        );
        assert_eq!((policy.aggregate, policy.entries), (0, 0));
        assert_eq!(
            store.encode_read_response_authorized_into(
                1,
                query(),
                |_| None,
                JournalLimits::default(),
                &mut CallerJournalDenyAll,
                &mut output,
            ),
            Err(CallerJournalAccessError::AccessDenied { index: None })
        );
        let mut conversions = 0;
        let timed = BorrowedJournalQuery {
            start: Some(JournalStart::Time(&[0, 0, 0, 1])),
            ..query()
        };
        assert_eq!(
            store.encode_read_response_authorized_into(
                1,
                timed,
                |_| {
                    conversions += 1;
                    Some(1)
                },
                JournalLimits::default(),
                &mut policy,
                &mut output,
            ),
            Err(CallerJournalAccessError::AccessDenied { index: Some(1) })
        );
        assert_eq!(conversions, 1);
        assert_eq!((policy.aggregate, policy.entries), (1, 2));
        assert_eq!(output, [0x66; 512]);
        assert_eq!(store.len(), 4);
        for (index, id) in IDS.into_iter().enumerate() {
            assert_eq!(store.entry_at(index).unwrap().cursor.entry_id, id);
        }
    });
}
#[test]
fn protected_filtered_reverse_page_matches_unrestricted_codec_without_reconverting_time() {
    fixture(|store| {
        let filters = [&b"y"[..]];
        let selected = BorrowedJournalQuery {
            start: Some(JournalStart::Time(&[0, 0, 0, 4])),
            stop: Some(JournalStop::Entries(-3)),
            variables: BorrowedJournalFilters::from_slice(&filters),
            ..query()
        };
        let limits = JournalLimits {
            max_entries: 2,
            ..Default::default()
        };
        let mut expected = [0x66; 512];
        let length = store
            .encode_read_response_into(77, selected, |_| Some(4), limits, &mut expected)
            .unwrap();
        let mut output = [0x66; 512];
        let mut policy = ReadPolicy {
            permit: true,
            reverse: true,
            ..Default::default()
        };
        let mut conversions = 0;
        assert_eq!(
            store
                .encode_read_response_authorized_into(
                    77,
                    selected,
                    |_| {
                        conversions += 1;
                        Some(4)
                    },
                    limits,
                    &mut policy,
                    &mut output,
                )
                .unwrap(),
            length
        );
        assert_eq!(conversions, 1);
        assert_eq!((policy.aggregate, policy.entries), (1, 2));
        assert_eq!(output, expected);
        let (_, page) = decode_read_journal_borrowed(&output[..length], limits).unwrap();
        assert!(page.more_follows);
        assert_eq!(page.entries.len(), 2);
        for entry in page.entries.iter() {
            assert_eq!(entry.variables.len(), 1);
            assert_eq!(entry.variables.iter().next().unwrap().tag, b"y");
        }
    });
}
#[test]
fn protected_empty_page_still_requires_query_permission() {
    fixture(|store| {
        let filters = [&b"missing"[..]];
        let empty = BorrowedJournalQuery {
            variables: BorrowedJournalFilters::from_slice(&filters),
            ..query()
        };
        let mut output = [0x66; 128];
        let mut policy = ReadPolicy::default();
        assert_eq!(
            store.encode_read_response_authorized_into(
                1,
                empty,
                |_| None,
                JournalLimits::default(),
                &mut policy,
                &mut output,
            ),
            Err(CallerJournalAccessError::AccessDenied { index: None })
        );
        assert_eq!((policy.aggregate, policy.entries), (1, 0));
        assert_eq!(output, [0x66; 128]);
        policy.aggregate = 0;
        policy.permit = true;
        let length = store
            .encode_read_response_authorized_into(
                1,
                empty,
                |_| None,
                JournalLimits::default(),
                &mut policy,
                &mut output,
            )
            .unwrap();
        assert_eq!((policy.aggregate, policy.entries), (1, 0));
        assert!(
            decode_read_journal_borrowed(&output[..length], JournalLimits::default())
                .unwrap()
                .1
                .entries
                .is_empty()
        );
    });
}
#[test]
fn variable_encoding_is_explicit_for_both_retention_and_filtered_output() {
    for encoding in [
        JournalVariableEncoding::Untagged,
        JournalVariableEncoding::ContextTagged,
    ] {
        let limits = JournalLimits {
            encoding,
            ..Default::default()
        };
        let mut bytes = [0x55; 128];
        let mut slots = [CallerJournalRecordSlot::new(&mut bytes)];
        let mut store = CallerJournalStore::attach(
            NAME,
            &mut slots,
            CallerJournalStoreLimits {
                entries: limits,
                ..Default::default()
            },
        )
        .unwrap();
        store
            .append(
                BorrowedJournalDataEntry {
                    entry_id: b"one",
                    time: &[0, 0, 0, 1],
                    variables: BorrowedJournalEncodedVariables::from_slice(&VALUES),
                },
                1,
            )
            .unwrap();
        let tags = [&b"x"[..]];
        let input = BorrowedJournalQuery {
            variables: BorrowedJournalFilters::from_slice(&tags),
            ..query()
        };
        let mut output = [0x66; 256];
        let length = store
            .encode_read_response_into(1, input, |_| None, limits, &mut output)
            .unwrap();
        let entry = decode_read_journal_borrowed(&output[..length], limits)
            .unwrap()
            .1
            .entries
            .iter()
            .next()
            .unwrap();
        assert_eq!(entry.variables.len(), 1);
        assert_eq!(
            entry.variables.iter().next().unwrap().value,
            BorrowedData::Boolean(true)
        );
        let before = output;
        let wrong = JournalLimits {
            encoding: if encoding == JournalVariableEncoding::Untagged {
                JournalVariableEncoding::ContextTagged
            } else {
                JournalVariableEncoding::Untagged
            },
            ..limits
        };
        assert!(
            store
                .encode_read_response_into(1, input, |_| None, wrong, &mut output)
                .is_err()
        );
        assert_eq!(output, before);
        let missing = [&b"missing"[..]];
        let length = store
            .encode_read_response_into(
                1,
                BorrowedJournalQuery {
                    variables: BorrowedJournalFilters::from_slice(&missing),
                    ..query()
                },
                |_| None,
                limits,
                &mut output,
            )
            .unwrap();
        let page = decode_read_journal_borrowed(&output[..length], limits)
            .unwrap()
            .1;
        assert!(page.entries.is_empty());
        assert!(!page.more_follows);
    }
}
fn fixture(test: impl FnOnce(&mut CallerJournalStore<'_, '_, '_>)) {
    let mut storage = [[0x55; 128]; 4];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerJournalRecordSlot::new(bytes));
    let mut store =
        CallerJournalStore::attach(NAME, &mut slots, CallerJournalStoreLimits::default()).unwrap();
    for (index, id) in IDS.into_iter().enumerate() {
        let time = [0, 0, 0, u8::try_from(index + 1).unwrap()];
        store
            .append(
                BorrowedJournalDataEntry {
                    entry_id: id,
                    time: &time,
                    variables: BorrowedJournalEncodedVariables::from_slice(&VALUES),
                },
                u64::try_from(index + 1).unwrap(),
            )
            .unwrap();
    }
    test(&mut store);
}
fn ids(bytes: &[u8]) -> Vec<Vec<u8>> {
    decode_read_journal_borrowed(bytes, JournalLimits::default())
        .unwrap()
        .1
        .entries
        .iter()
        .map(|entry| entry.cursor.entry_id.to_vec())
        .collect()
}
#[test]
fn short_slot_and_malformed_value_preserve_every_record_byte() {
    let (mut first, mut second) = ([0x55; 64], [0x66; 2]);
    let mut slots = [
        CallerJournalRecordSlot::new(&mut first),
        CallerJournalRecordSlot::new(&mut second),
    ];
    let mut store =
        CallerJournalStore::attach(NAME, &mut slots, CallerJournalStoreLimits::default()).unwrap();
    let entry = |id, variables| BorrowedJournalDataEntry {
        entry_id: id,
        time: &[0, 0, 0, 1],
        variables,
    };
    let variables = BorrowedJournalEncodedVariables::from_slice(&VALUES);
    store.append(entry(b"first", variables), 1).unwrap();
    let before = store.entry_at(0).unwrap();
    assert_eq!(before.cursor.entry_id, b"first");
    let length = store.retained_bytes();
    assert!(store.append(entry(b"second", variables), 2).is_err());
    let malformed = [(b"x".as_slice(), &[0x83, 2, 0xff][..])];
    assert!(
        store
            .append(
                entry(
                    b"second",
                    BorrowedJournalEncodedVariables::from_slice(&malformed)
                ),
                2
            )
            .is_err()
    );
    assert_eq!(store.len(), 1);
    assert_eq!(store.retained_bytes(), length);
    let retained = store.into_slots()[0].encoded().to_vec();
    assert_eq!(&first[..length], retained);
    assert_eq!(first[length..], [0x55; 64][length..]);
    assert_eq!(second, [0x66; 2]);
}
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag, u8::try_from(content.len()).unwrap()];
    bytes.extend_from_slice(content);
    bytes
}
fn response(id: &[u8], time: u8, form: &[u8]) -> Vec<u8> {
    let mut entry = tlv(0x80, id);
    entry.extend(tlv(0xa1, &[0x30, 0]));
    let mut content = tlv(0x80, &[0, 0, 0, time]);
    content.extend(form);
    entry.extend(tlv(0xa2, &content));
    let service = tlv(0xa0, &tlv(0x30, &entry));
    let mut body = vec![2, 1, 1, 0xbf, 0x41, u8::try_from(service.len()).unwrap()];
    body.extend(service);
    tlv(0xa1, &body)
}
#[test]
fn retained_annotation_and_filtered_event_survive_receive_buffer_reuse() {
    let mut storage = [[0x55; 128]; 2];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerJournalRecordSlot::new(bytes));
    let mut store =
        CallerJournalStore::attach(NAME, &mut slots, CallerJournalStoreLimits::default()).unwrap();
    let mut annotation = response(b"annotation", 1, &tlv(0xa3, &tlv(0x1a, b"note")));
    store.append_response(&annotation, 1).unwrap();
    annotation.fill(0x88);
    let mut condition = tlv(0xa0, &tlv(0x80, b"alarm"));
    condition.extend([0x81, 1, 2]);
    let mut data = tlv(0xa0, &condition);
    let mut variable = tlv(0x1a, b"x");
    variable.extend([0x83, 1, 0x7f]);
    data.extend(tlv(0xa1, &tlv(0x30, &variable)));
    let mut event = response(b"event", 2, &tlv(0xa2, &data));
    store.append_response(&event, 2).unwrap();
    event.fill(0x88);
    let mut output = [0x55; 512];
    let limits = JournalLimits::default();
    let length = store
        .encode_read_response_into(3, query(), |_| None, limits, &mut output)
        .unwrap();
    let page = decode_read_journal_borrowed(&output[..length], limits)
        .unwrap()
        .1;
    assert_eq!(
        page.entries.iter().next().unwrap().annotation,
        Some(b"note".as_slice())
    );
    assert_eq!(
        page.entries.iter().nth(1).unwrap().event,
        Some((ObjectName::VmdSpecific(b"alarm"), 2))
    );
    let tags = [&b"x"[..]];
    let length = store
        .encode_read_response_into(
            4,
            BorrowedJournalQuery {
                variables: BorrowedJournalFilters::from_slice(&tags),
                ..query()
            },
            |_| None,
            limits,
            &mut output,
        )
        .unwrap();
    let page = decode_read_journal_borrowed(&output[..length], limits)
        .unwrap()
        .1;
    assert_eq!(page.entries.len(), 1);
    let entry = page.entries.iter().next().unwrap();
    assert_eq!(entry.event, Some((ObjectName::VmdSpecific(b"alarm"), 2)));
    assert_eq!(
        entry.variables.iter().next().unwrap().value,
        BorrowedData::Boolean(true)
    );
}
#[test]
fn forward_reverse_inclusive_time_and_exclusive_cursor_follow_append_order() {
    fixture(|store| {
        let mut output = [0x55; 512];
        let initial = store.entry_at(1).unwrap().cursor;
        for (input, expected) in [
            (query(), vec![b"z", b"b", b"r", b"a"]),
            (
                BorrowedJournalQuery {
                    start: Some(JournalStart::Entry(b"b")),
                    ..query()
                },
                vec![b"b", b"r", b"a"],
            ),
            (
                BorrowedJournalQuery {
                    stop: Some(JournalStop::Entries(-2)),
                    ..query()
                },
                vec![b"a", b"r"],
            ),
            (
                BorrowedJournalQuery {
                    after: Some(initial),
                    ..query()
                },
                vec![b"r", b"a"],
            ),
            (
                BorrowedJournalQuery {
                    stop: Some(JournalStop::Entries(-3)),
                    after: Some(initial),
                    ..query()
                },
                vec![b"z"],
            ),
        ] {
            let length = store
                .encode_read_response_into(
                    1,
                    input,
                    |_| None,
                    JournalLimits::default(),
                    &mut output,
                )
                .unwrap();
            assert_eq!(ids(&output[..length]), expected);
        }
        let calls = core::cell::Cell::new(0);
        let input = BorrowedJournalQuery {
            start: Some(JournalStart::Time(&[0, 0, 0, 2])),
            stop: Some(JournalStop::Time(&[0, 0, 0, 3])),
            ..query()
        };
        let length = store
            .encode_read_response_into(
                2,
                input,
                |time| {
                    calls.set(calls.get() + 1);
                    Some(u64::from(time[3]))
                },
                JournalLimits::default(),
                &mut output,
            )
            .unwrap();
        assert_eq!(calls.get(), 2);
        assert_eq!(ids(&output[..length]), [b"b", b"r"]);
        let before = output;
        assert!(
            store
                .encode_read_response_into(
                    2,
                    input,
                    |_| None,
                    JournalLimits::default(),
                    &mut output
                )
                .is_err()
        );
        assert_eq!(output, before);
    });
}
#[test]
fn filtered_fields_page_byte_budget_and_short_outputs_are_atomic() {
    fixture(|store| {
        let tags = [&b"y"[..]];
        let input = BorrowedJournalQuery {
            variables: BorrowedJournalFilters::from_slice(&tags),
            ..query()
        };
        let mut output = [0x55; 512];
        let length = store
            .encode_read_response_into(1, input, |_| None, JournalLimits::default(), &mut output)
            .unwrap();
        let page = decode_read_journal_borrowed(&output[..length], JournalLimits::default())
            .unwrap()
            .1;
        for entry in page.entries.iter() {
            assert_eq!(entry.variables.len(), 1);
            let variable = entry.variables.iter().next().unwrap();
            assert_eq!(variable.tag, b"y");
            assert_eq!(variable.value, BorrowedData::Integer(7));
        }
        for capacity in 0..length {
            let mut short = [0x66; 512];
            assert!(
                store
                    .encode_read_response_into(
                        1,
                        input,
                        |_| None,
                        JournalLimits::default(),
                        &mut short[..capacity]
                    )
                    .is_err()
            );
            assert_eq!(short, [0x66; 512]);
        }
        assert_eq!(output[length..], [0x55; 512][length..]);
        let limits = JournalLimits {
            max_entries: 1,
            ..Default::default()
        };
        let length = store
            .encode_read_response_into(1, query(), |_| None, limits, &mut output)
            .unwrap();
        let limits = JournalLimits {
            max_pdu_size: length,
            ..Default::default()
        };
        let fitted = store
            .encode_read_response_into(1, query(), |_| None, limits, &mut output)
            .unwrap();
        assert_eq!(fitted, length);
        let page = decode_read_journal_borrowed(&output[..fitted], limits)
            .unwrap()
            .1;
        assert_eq!(page.entries.len(), 1);
        assert!(page.more_follows);
        assert!(
            output[..fitted]
                .windows(3)
                .any(|bytes| bytes == [0x83, 1, 0x7f])
        );
        let before = output;
        assert!(
            store
                .encode_read_response_into(
                    1,
                    query(),
                    |_| None,
                    JournalLimits {
                        max_pdu_size: 1,
                        ..limits
                    },
                    &mut output
                )
                .is_err()
        );
        assert_eq!(output, before);
    });
}
#[test]
fn byte_budget_selects_largest_encoded_prefix_in_both_directions() {
    fixture(|store| {
        let tags = [b"y".as_slice()];
        for input in [
            query(),
            BorrowedJournalQuery {
                stop: Some(JournalStop::Entries(-4)),
                variables: BorrowedJournalFilters::from_slice(&tags),
                ..query()
            },
        ] {
            let mut lengths = [0; IDS.len()];
            let mut output = [0; 512];
            for (index, length) in lengths.iter_mut().enumerate() {
                *length = store
                    .encode_read_response_into(
                        1,
                        input,
                        |_| None,
                        JournalLimits {
                            max_entries: index + 1,
                            ..JournalLimits::default()
                        },
                        &mut output,
                    )
                    .unwrap();
            }
            for budget in lengths[0] - 1..=lengths[IDS.len() - 1] {
                let limits = JournalLimits {
                    max_pdu_size: budget,
                    ..JournalLimits::default()
                };
                output.fill(0x55);
                let result =
                    store.encode_read_response_into(1, input, |_| None, limits, &mut output);
                let Some(index) = lengths.iter().rposition(|&length| length <= budget) else {
                    assert!(result.is_err());
                    assert_eq!(output, [0x55; 512]);
                    continue;
                };
                let length = result.unwrap();
                assert_eq!(length, lengths[index]);
                let page = decode_read_journal_borrowed(&output[..length], limits)
                    .unwrap()
                    .1;
                assert_eq!(page.entries.len(), index + 1);
                assert_eq!(page.more_follows, index + 1 < IDS.len());
            }
        }
    });
}

#[test]
fn byte_limited_page_defers_validation_of_entries_beyond_the_prefix() {
    let mut buffers = [[0; 128]; 3];
    let mut slots = buffers
        .each_mut()
        .map(|bytes| CallerJournalRecordSlot::new(bytes));
    let mut store =
        CallerJournalStore::attach(NAME, &mut slots, CallerJournalStoreLimits::default()).unwrap();
    let long_tag = [(b"long".as_slice(), VALUES[0].1)];
    for (index, id) in IDS[..3].iter().enumerate() {
        let values = if index == 2 { &long_tag[..] } else { &VALUES };
        store
            .append(
                BorrowedJournalDataEntry {
                    entry_id: id,
                    time: &[0, 0, 0, 1],
                    variables: BorrowedJournalEncodedVariables::from_slice(values),
                },
                1,
            )
            .unwrap();
    }

    let mut output = [0xa5; 256];
    let length = store
        .encode_read_response_into(
            1,
            query(),
            |_| None,
            JournalLimits {
                max_entries: 1,
                ..JournalLimits::default()
            },
            &mut output,
        )
        .unwrap();
    let limits = JournalLimits {
        max_pdu_size: length,
        max_text: 3,
        ..JournalLimits::default()
    };
    assert_eq!(
        store
            .encode_read_response_into(1, query(), |_| None, limits, &mut output)
            .unwrap(),
        length
    );
    let (_, page) = decode_read_journal_borrowed(&output[..length], limits).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert!(page.more_follows);
    assert_eq!(page.entries.iter().next().unwrap().cursor.entry_id, IDS[0]);

    let before = output;
    let continuation = BorrowedJournalQuery {
        after: Some(store.entry_at(1).unwrap().cursor),
        ..query()
    };
    assert!(
        store
            .encode_read_response_into(2, continuation, |_| None, limits, &mut output)
            .is_err()
    );
    assert_eq!(output, before);
}

#[test]
fn filtered_reverse_traversal_preserves_range_filter_and_signed_count_across_pages() {
    fixture(|store| {
        let tags = [b"y".as_slice()];
        let time = [0, 0, 0, 4];
        let original = BorrowedJournalQuery {
            start: Some(JournalStart::Time(&time)),
            stop: Some(JournalStop::Entries(-3)),
            variables: BorrowedJournalFilters::from_slice(&tags),
            ..query()
        };
        let limits = JournalLimits {
            max_entries: 1,
            ..JournalLimits::default()
        };
        let mut cursor_bytes = [[0; 8]; 3];
        let mut slots = cursor_bytes
            .each_mut()
            .map(|bytes| CallerJournalCursorSlot::new(bytes));
        let mut traversal = CallerJournalTraversal::new(
            original,
            CallerJournalTraversalLimits {
                page: limits,
                ..CallerJournalTraversalLimits::default()
            },
            100,
            &mut slots,
        )
        .unwrap();
        let mut request = [0; 128];
        let mut response = [0; 128];
        let mut previous = None;
        for (index, entry_id) in IDS.into_iter().rev().take(3).enumerate() {
            let id = u32::try_from(index + 10).unwrap();
            let remaining = 3 - i32::try_from(index).unwrap();
            let used = traversal.encode_request(id, 1, &mut request).unwrap();
            let (wire_id, query) =
                decode_read_journal_request_borrowed(&request[..used], limits).unwrap();
            assert_eq!(wire_id, id);
            assert_eq!(query.name, NAME);
            assert_eq!(query.start, original.start);
            assert_eq!(query.stop, Some(JournalStop::Entries(-remaining)));
            assert!(query.variables.iter().eq(tags));
            assert_eq!(query.after.map(|cursor| cursor.entry_id), previous);
            let used = store
                .encode_read_response_into(
                    id,
                    query,
                    |time| Some(u64::from(time[3])),
                    limits,
                    &mut response,
                )
                .unwrap();
            let page = traversal.accept_response(id, 1, &response[..used]).unwrap();
            assert_eq!(page.more_follows, remaining > 1);
            let entry = page.entries.iter().next().unwrap();
            assert_eq!(entry.cursor.entry_id, entry_id);
            assert_eq!(entry.variables.len(), 1);
            assert_eq!(entry.variables.iter().next().unwrap().tag, b"y");
            previous = Some(entry_id);
        }
        assert_eq!(traversal.state(), CallerJournalTraversalState::Complete);
        assert_eq!(traversal.usage().entries, 3);
        assert!(traversal.query(1).is_err());
    });
}

#[test]
fn failed_append_reattachment_and_explicit_eviction_preserve_record_buffers() {
    let mut storage = [[0x55; 64]; 3];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerJournalRecordSlot::new(bytes));
    let limits = CallerJournalStoreLimits::default();
    let mut store = CallerJournalStore::attach(NAME, &mut slots, limits).unwrap();
    let entry = |id| BorrowedJournalDataEntry {
        entry_id: id,
        time: &[0, 0, 0, 1],
        variables: BorrowedJournalEncodedVariables::from_slice(&VALUES),
    };
    store.append(entry(b"first"), 10).unwrap();
    let before = store.entry_at(0).unwrap();
    assert_eq!(before.cursor.entry_id, b"first");
    let bytes = store.retained_bytes();
    for (id, key) in [(b"first".as_slice(), 10), (b"early".as_slice(), 9)] {
        assert!(store.append(entry(id), key).is_err());
        assert_eq!(store.len(), 1);
        assert_eq!(store.retained_bytes(), bytes);
    }
    let slots = store.into_slots();
    assert!(slots[1..].iter().all(|slot| slot.encoded().is_empty()));
    assert!(
        CallerJournalStore::attach(
            NAME,
            slots,
            CallerJournalStoreLimits {
                max_records: 0,
                ..limits
            }
        )
        .is_err()
    );
    let mut store = CallerJournalStore::attach(NAME, slots, limits).unwrap();
    store.append(entry(b"second"), 11).unwrap();
    assert_eq!(store.remove_oldest(1), 1);
    assert_eq!(store.entry_at(0).unwrap().cursor.entry_id, b"second");
    store.append(entry(b"third"), 12).unwrap();
    assert_eq!(store.len(), 2);
    let mut output = [0x66; 256];
    let before = output;
    let query = BorrowedJournalQuery {
        after: Some(BorrowedJournalCursor {
            entry_id: b"first",
            time: &[0, 0, 0, 1],
        }),
        ..query()
    };
    assert!(
        store
            .encode_read_response_into(1, query, |_| None, JournalLimits::default(), &mut output)
            .is_err()
    );
    assert_eq!(output, before);
    assert_eq!(store.remove_oldest(usize::MAX), 2);
    assert!(store.is_empty());
    assert_eq!(store.retained_bytes(), 0);
}
