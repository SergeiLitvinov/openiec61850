//! Counted native logged model/journal composition; no peer implementation is copied.
use super::*;
use core::slice;
use openiec61850_mms::journal::*;
#[path = "publication.rs"]
mod publication;
fn config(encoding: u32) -> OpenIec61850ArenaJournalStoreConfig {
    OpenIec61850ArenaJournalStoreConfig {
        maximum_records: 2,
        maximum_record_bytes: 512,
        maximum_total_bytes: 1024,
        maximum_pdu: 1024,
        page: OpenIec61850ArenaJournalConfig {
            encoding,
            maximum_entries: 1,
            maximum_variables: 4,
            maximum_entry_id: 16,
            maximum_text: 64,
        },
        maximum_value_bytes: 128,
        maximum_depth: 8,
        maximum_nodes: 64,
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies checkpoint restore and atomic refusal"
)]
fn native_journal_restores_checkpoint_in_caller_memory() {
    let (mut memory, length) = domain_journal();
    let arena = memory.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_deinit(arena, length) },
        0
    );
    let name = OpenIec61850ArenaListName {
        scope: 2,
        domain: b"LD".as_ptr(),
        domain_length: 2,
        item: b"log".as_ptr(),
        item_length: 3,
    };
    let journal_name = openiec61850_mms::variable_access::ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"log",
    };
    let mut bytes = [0; 128];
    let mut slots = [CallerJournalRecordSlot::new(&mut bytes)];
    let mut source = CallerJournalStore::attach(
        journal_name,
        &mut slots,
        CallerJournalStoreLimits::default(),
    )
    .unwrap();
    let time = [0, 0, 0, 1];
    source
        .append(
            BorrowedJournalDataEntry {
                entry_id: b"one",
                time: &time,
                variables: BorrowedJournalEncodedVariables::from_slice(&[(b"x", &[0x83, 1, 0xff])]),
            },
            17,
        )
        .unwrap();
    let (slots, _, _) = source.checkpoint();
    let record = OpenIec61850ArenaJournalCheckpointRecord {
        encoded: span(slots[0].encoded()),
        time_key: 17,
    };
    let restore = |record: &OpenIec61850ArenaJournalCheckpointRecord, end| {
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_restore(
                arena,
                length,
                config(0),
                name,
                record,
                1,
                9,
                end,
            )
        })
    };
    assert_eq!(restore(&record, 11), OPENIEC61850_STATUS_INVALID_ARGUMENT);
    let malformed = OpenIec61850ArenaJournalCheckpointRecord {
        encoded: span(&[0]),
        ..record
    };
    assert_eq!(restore(&malformed, 10), OPENIEC61850_STATUS_MALFORMED_INPUT);
    assert_eq!(restore(&record, 10), 0);
    let mut copied = [0x5a; 128];
    let mut descriptor = malformed;
    let copy = |position, buffer: &mut [u8], out| {
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_copy_record(
                arena,
                length,
                position,
                buffer.as_mut_ptr(),
                buffer.len(),
                out,
            )
        })
    };
    assert_eq!(
        copy(9, &mut copied[..1], &raw mut descriptor),
        OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(
        copy(8, &mut copied, &raw mut descriptor),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(copied, [0x5a; 128]);
    assert_eq!(descriptor.encoded.data, malformed.encoded.data);
    assert_eq!(copy(9, &mut copied, &raw mut descriptor), 0);
    assert_eq!(descriptor.encoded.data, copied.as_ptr());
    assert_eq!(descriptor.encoded.length, record.encoded.length);
    assert_eq!(&copied[..descriptor.encoded.length], slots[0].encoded());
    assert_eq!(descriptor.time_key, 17);
    let mut bounds = OpenIec61850ArenaJournalCheckpointBounds::default();
    let read_bounds = |out| {
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_checkpoint_bounds(arena, length, out)
        })
    };
    assert_eq!(read_bounds(&raw mut bounds), 0);
    assert_eq!((bounds.retained_from, bounds.next_position), (9, 10));
    let mut removed = 0;
    assert_eq!(
        unsafe {
            openiec61850_arena_journal_store_remove_oldest(arena, length, 1, &raw mut removed)
        },
        0
    );
    assert_eq!(removed, 1);
    let mut empty = OpenIec61850ArenaJournalCheckpointBounds::default();
    assert_eq!(read_bounds(&raw mut empty), 0);
    assert_eq!((empty.retained_from, empty.next_position), (10, 10));
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_deinit(arena, length) },
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_restore(
                arena,
                length,
                config(0),
                name,
                &raw const descriptor,
                1,
                bounds.retained_from,
                bounds.next_position,
            )
        }),
        0
    );
    let mut out = OpenIec61850ArenaJournalCoordinates::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_coordinates(
                arena,
                length,
                span(&time),
                span(b"one"),
                &raw mut out,
            )
        }),
        0
    );
    assert_eq!(
        (
            out.has_anchor,
            out.anchor_position,
            out.retained_from,
            out.next_position
        ),
        (1, 9, 9, 10)
    );
    assert_eq!(
        unsafe { openiec61850_arena_journal_store_deinit(arena, length) },
        0
    );
}
pub(in super::super) fn journal(encoding: u32) -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaJournalStoreLayout::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_layout(config(encoding), &raw mut layout)
        }),
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    let mut name = *b"log";
    let name_view = OpenIec61850ArenaListName {
        scope: 3,
        domain: ptr::null(),
        domain_length: 0,
        item: name.as_ptr(),
        item_length: name.len(),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_init(
                memory.as_mut_ptr().cast(),
                layout.bytes,
                config(encoding),
                name_view,
                11,
            )
        }),
        0
    );
    name.fill(0);
    (memory, layout.bytes)
}
fn absent() -> OpenIec61850ArenaJournalRecordInput {
    OpenIec61850ArenaJournalRecordInput {
        present: 0,
        time_key: 0,
        entry_id: span(&[]),
        time: span(&[]),
        tags: ptr::null(),
        count: 0,
    }
}
pub(in super::super) fn domain_journal() -> (Vec<u128>, usize) {
    named_domain_journal(b"log")
}
pub(in super::super) fn named_domain_journal(item: &[u8]) -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaJournalStoreLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_journal_store_layout(config(0), &raw mut layout) }),
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    let name = OpenIec61850ArenaListName {
        scope: 2,
        domain: b"LD".as_ptr(),
        domain_length: 2,
        item: item.as_ptr(),
        item_length: item.len(),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_init(
                memory.as_mut_ptr().cast(),
                layout.bytes,
                config(0),
                name,
                0,
            )
        }),
        0
    );
    (memory, layout.bytes)
}
pub(in super::super) fn binding(
    journal: *mut c_void,
    length: usize,
) -> OpenIec61850ArenaJournalBinding {
    let mut record = absent();
    record.entry_id.data = ptr::null();
    record.time.data = ptr::null();
    OpenIec61850ArenaJournalBinding {
        arena: journal,
        length,
        record,
        read: OpenIec61850ArenaJournalReadPolicy {
            allow_read: 1,
            time_key: None,
            context: ptr::null_mut(),
        },
    }
}
pub(in super::super) fn usage(journal: *mut c_void, length: usize) -> usize {
    let (mut records, mut bytes) = (99, 99);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_journal_store_usage(
                journal,
                length,
                &raw mut records,
                &raw mut bytes,
            )
        }),
        0
    );
    assert_eq!(bytes == 0, records == 0);
    records
}
#[allow(
    clippy::too_many_arguments,
    reason = "Original request and three independent owners remain explicit in the native fixture"
)]
pub(in super::super) fn exchange(
    server: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    request: &[u8],
    binding: OpenIec61850ArenaJournalBinding,
) -> Vec<u8> {
    peer.queue_data::<Infallible>(request).unwrap();
    driver.backend.rx = drain(peer, 1);
    until(server, length, driver, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_logged_model(
                server,
                length,
                1,
                model,
                model_length,
                policy(127, 11),
                binding,
            )
        }),
        0
    );
    let mut wire = drain_server(server, length, driver);
    let BorrowedMmsEvent::Data(data) = super::super::super::event(peer, &mut wire) else {
        panic!()
    };
    data.to_vec()
}
struct Clock {
    calls: usize,
}
unsafe extern "C" fn clock(
    context: *mut c_void,
    time: *const u8,
    length: usize,
    key: *mut u64,
) -> i32 {
    let state = unsafe { &mut *context.cast::<Clock>() };
    state.calls += 1;
    if length != 4 {
        return 1;
    }
    let bytes: [u8; 4] = unsafe { slice::from_raw_parts(time, length) }
        .try_into()
        .unwrap();
    unsafe {
        key.write(u64::from(u32::from_be_bytes(bytes)));
    }
    0
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One wire lifecycle accepts atomic journal/model publication, duplicate/full refusal, paging, clock conversion and explicit retention in both tagging profiles"
)]
fn atomic_logged_writes_and_protected_pages_share_three_caller_regions() {
    for encoding in [0, 1] {
        let (mut connection, length) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut memory, model_length) = model();
        let model = memory.as_mut_ptr().cast();
        let (mut log, log_length) = journal(encoding);
        let log = log.as_mut_ptr().cast();
        let (mut storage, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut storage, &mut upper, true);
        let mut driver = driver();
        connect_server(server, length, &mut driver, &mut peer, true);
        let calls = driver.backend.calls;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_logged_model(
                    server,
                    length,
                    1,
                    model,
                    model_length,
                    policy(127, 12),
                    binding(log, log_length),
                )
            }),
            6
        );
        let mut aliased = binding(log, log_length);
        aliased.arena = model;
        aliased.length = model_length;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_logged_model(
                    server,
                    length,
                    1,
                    model,
                    model_length,
                    policy(127, 11),
                    aliased,
                )
            }),
            1
        );
        assert_eq!(driver.backend.calls, calls);
        let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
        let tags = [span(b"a"), span(b"b")];
        let mut encoded = [0; 1024];
        assert_eq!(usage(log, log_length), 0);
        for (id, value, success, retained) in [
            (1u8, false, true, 1),
            (1, true, false, 1),
            (2, true, true, 2),
            (3, false, false, 2),
        ] {
            let values = [BorrowedData::Boolean(value); 2];
            let used = encode_write_request_into(
                u32::from(id) + 7,
                BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&names),
                    ),
                    values: BorrowedDataValues::from_slice(&values),
                },
                &mut encoded,
            )
            .unwrap();
            let time = [0, 0, 0, id];
            let entry_id = [id];
            let mut binding = binding(log, log_length);
            binding.record = OpenIec61850ArenaJournalRecordInput {
                present: 1,
                time_key: u64::from(id),
                entry_id: span(&entry_id),
                time: span(&time),
                tags: tags.as_ptr(),
                count: tags.len(),
            };
            let reply = exchange(
                server,
                length,
                model,
                model_length,
                &mut driver,
                &mut peer,
                &encoded[..used],
                binding,
            );
            if success {
                assert_eq!(decode_write_response_borrowed(&reply).unwrap().1.len(), 2);
            } else {
                assert_eq!(
                    decode_confirmed_error(&reply).unwrap().invoke_id,
                    u32::from(id) + 7
                );
            }
            assert_eq!(usage(log, log_length), retained);
            let expected = if id == 1 { 0 } else { 0xff };
            assert_eq!(copied(model, model_length, 0), [0x83, 1, expected]);
            assert_eq!(copied(model, model_length, 1), [0x83, 1, expected]);
        }
        let limits = JournalLimits {
            encoding: if encoding == 0 {
                JournalVariableEncoding::Untagged
            } else {
                JournalVariableEncoding::ContextTagged
            },
            ..Default::default()
        };
        let query = BorrowedJournalQuery {
            name: ObjectName::AssociationSpecific(b"log"),
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: None,
        };
        let used = encode_read_journal_into(20, query, limits, &mut encoded).unwrap();
        let mut denied = binding(log, log_length);
        denied.read.allow_read = 0;
        let reply = exchange(
            server,
            length,
            model,
            model_length,
            &mut driver,
            &mut peer,
            &encoded[..used],
            denied,
        );
        assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 20);
        let first = exchange(
            server,
            length,
            model,
            model_length,
            &mut driver,
            &mut peer,
            &encoded[..used],
            binding(log, log_length),
        );
        let (_, page) = decode_read_journal_borrowed(&first, limits).unwrap();
        assert!(page.more_follows);
        let entry = page.entries.iter().next().unwrap();
        assert_eq!(entry.cursor.entry_id, &[1]);
        assert_eq!(
            entry
                .variables
                .iter()
                .map(|v| (v.tag, v.value))
                .collect::<Vec<_>>(),
            vec![
                (&b"a"[..], BorrowedData::Boolean(false)),
                (&b"b"[..], BorrowedData::Boolean(false))
            ]
        );
        let used = encode_read_journal_into(
            21,
            BorrowedJournalQuery {
                after: Some(entry.cursor),
                ..query
            },
            limits,
            &mut encoded,
        )
        .unwrap();
        let second = exchange(
            server,
            length,
            model,
            model_length,
            &mut driver,
            &mut peer,
            &encoded[..used],
            binding(log, log_length),
        );
        let (_, page) = decode_read_journal_borrowed(&second, limits).unwrap();
        assert!(!page.more_follows);
        assert_eq!(page.entries.iter().next().unwrap().cursor.entry_id, &[2]);
        assert!(
            page.entries
                .iter()
                .next()
                .unwrap()
                .variables
                .iter()
                .all(|v| v.value == BorrowedData::Boolean(true))
        );
        let time = [0, 0, 0, 2];
        let used = encode_read_journal_into(
            22,
            BorrowedJournalQuery {
                start: Some(JournalStart::Time(&time)),
                ..query
            },
            limits,
            &mut encoded,
        )
        .unwrap();
        let mut clock_state = Clock { calls: 0 };
        let mut timed = binding(log, log_length);
        timed.read.time_key = Some(clock);
        timed.read.context = ptr::from_mut(&mut clock_state).cast();
        let reply = exchange(
            server,
            length,
            model,
            model_length,
            &mut driver,
            &mut peer,
            &encoded[..used],
            timed,
        );
        assert_eq!(clock_state.calls, 1);
        assert_eq!(
            decode_read_journal_borrowed(&reply, limits)
                .unwrap()
                .1
                .entries
                .iter()
                .next()
                .unwrap()
                .cursor
                .entry_id,
            &[2]
        );
        let mut removed = 99;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_journal_store_remove_oldest(log, log_length, 1, &raw mut removed)
            }),
            0
        );
        assert_eq!(removed, 1);
        assert_eq!(usage(log, log_length), 1);
        assert_eq!(
            unsafe { openiec61850_arena_journal_store_deinit(log, log_length) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_arena_model_deinit(model, model_length) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_arena_server_deinit(server, length) },
            0
        );
    }
}
