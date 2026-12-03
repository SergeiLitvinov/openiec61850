//! One protected DATA handler admits model/history/copied events and independently reads history.
use super::super::super::model_api::journal_api;
use super::*;
use openiec61850_mms::journal::*;
#[test]
fn native_logged_buffered_write_and_read_journal_share_original_regions_without_partial_commit() {
    for encoding in [0, 1] {
        let (mut connection, sl) = arena();
        let server = connection.as_mut_ptr().cast();
        let (mut memory, ml) = model_api::model();
        let model = memory.as_mut_ptr().cast();
        let mut c = rcb_config();
        c.buffer_time_ms = 5;
        let (mut rmem, rl) = rcb(c);
        let r = rmem.as_mut_ptr().cast();
        let (mut scratch, el) = workspace();
        let bindings = bindings();
        let (mut history, jl) = journal_api::journal(encoding);
        let journal = history.as_mut_ptr().cast();
        let mut e = Endpoints {
            lcb_catalogs: None,
            lcb_catalog: None,
            lcb_group: None,
            lcb: None,
            association: 11,
            journal: Some(journal_api::binding(journal, jl)),
            group: None,
            log: None,
            server,
            server_length: sl,
            model,
            model_length: ml,
            rcb: r,
            rcb_length: rl,
            events: OpenIec61850ArenaEventStaging {
                arena: scratch.as_mut_ptr().cast(),
                length: el,
                bindings: bindings.as_ptr(),
                count: 1,
            },
        };
        let (mut lower, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut lower, &mut upper, true);
        let mut driver = driver();
        connect_server(server, sl, &mut driver, &mut peer, true);
        let missing = exchange(&e, &mut driver, &mut peer, &write(1, false), 2, true);
        assert_eq!(decode_confirmed_error(&missing).unwrap().invoke_id, 1);
        assert!(current(&e));
        assert_eq!(journal_api::usage(journal, jl), 0);
        let commands = [OpenIec61850ArenaServerRcbCommand { kind: 9, value: 0 }];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(r, rl, OWNER, 1, commands.as_ptr(), 1)
            }),
            0
        );
        let tags = [span(b"a")];
        let record = OpenIec61850ArenaJournalRecordInput {
            present: 1,
            time_key: 1,
            entry_id: span(b"one"),
            time: span(&[0, 0, 0, 1]),
            tags: tags.as_ptr(),
            count: 1,
        };
        let mut binding = journal_api::binding(journal, jl);
        binding.record = record;
        e.journal = Some(binding);
        let reply = exchange(&e, &mut driver, &mut peer, &write(2, false), 2, true);
        assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 2);
        assert!(!current(&e));
        assert_eq!(journal_api::usage(journal, jl), 1);
        assert_eq!(info(r, rl).pending_members, 1);
        let duplicate = exchange(&e, &mut driver, &mut peer, &write(3, true), 2, true);
        assert_eq!(decode_confirmed_error(&duplicate).unwrap().invoke_id, 3);
        assert!(!current(&e));
        assert_eq!(journal_api::usage(journal, jl), 1);
        assert_eq!(info(r, rl).sequence, 255);
        binding.record = OpenIec61850ArenaJournalRecordInput {
            entry_id: span(b"two"),
            time: span(&[0, 0, 0, 2]),
            time_key: 2,
            ..record
        };
        e.journal = Some(binding);
        let mut bad = bindings;
        bad[1].member.source = 99;
        e.events.bindings = bad.as_ptr();
        e.events.count = 2;
        let refused = exchange(&e, &mut driver, &mut peer, &write(4, true), 2, true);
        assert_eq!(decode_confirmed_error(&refused).unwrap().invoke_id, 4);
        assert!(!current(&e));
        assert_eq!(journal_api::usage(journal, jl), 1);
        e.events.bindings = bindings.as_ptr();
        e.events.count = 1;
        let reply = exchange(&e, &mut driver, &mut peer, &write(5, true), 2, true);
        assert_eq!(decode_write_response_borrowed(&reply).unwrap().0, 5);
        assert!(current(&e));
        assert_eq!(journal_api::usage(journal, jl), 2);
        assert_eq!(info(r, rl).pending_members, 1);
        assert_eq!(info(r, rl).wake_at, 6);
        binding.record = OpenIec61850ArenaJournalRecordInput {
            entry_id: span(b"three"),
            time: span(&[0, 0, 0, 3]),
            time_key: 3,
            ..record
        };
        e.journal = Some(binding);
        let full = exchange(&e, &mut driver, &mut peer, &write(6, false), 2, true);
        assert_eq!(decode_confirmed_error(&full).unwrap().invoke_id, 6);
        assert!(current(&e));
        assert_eq!(journal_api::usage(journal, jl), 2);
        let gi = [OpenIec61850ArenaServerRcbCommand { kind: 3, value: 1 }];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(r, rl, OWNER, 2, gi.as_ptr(), 1)
            }),
            0
        );
        let limits = JournalLimits {
            encoding: if encoding == 0 {
                JournalVariableEncoding::Untagged
            } else {
                JournalVariableEncoding::ContextTagged
            },
            ..Default::default()
        };
        let mut encoded = [0; 256];
        let n = encode_read_journal_into(
            20,
            BorrowedJournalQuery {
                name: ObjectName::AssociationSpecific(b"log"),
                start: None,
                stop: None,
                variables: BorrowedJournalFilters::from_slice(&[]),
                after: None,
            },
            limits,
            &mut encoded,
        )
        .unwrap();
        let mut denied = journal_api::binding(journal, jl);
        denied.read.allow_read = 0;
        e.journal = Some(denied);
        let reply = exchange(&e, &mut driver, &mut peer, &encoded[..n], 0, true);
        assert_eq!(decode_confirmed_error(&reply).unwrap().invoke_id, 20);
        e.journal = Some(journal_api::binding(journal, jl));
        let reply = exchange(&e, &mut driver, &mut peer, &encoded[..n], 0, true);
        let (id, page) = decode_read_journal_borrowed(&reply, limits).unwrap();
        assert_eq!(id, 20);
        assert!(page.more_follows);
        let entry = page.entries.iter().next().unwrap();
        assert_eq!(entry.cursor.entry_id, b"one");
        assert_eq!(
            entry.variables.iter().next().unwrap().value,
            BorrowedData::Boolean(false)
        );
        assert!(current(&e));
        assert_eq!(info(r, rl).pending_members, 1);
        assert_eq!(info(r, rl).sequence, 255);
        assert_eq!(info(r, rl).wake_at, 2);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_events_deinit(e.events.arena, el) }),
            0
        );
        assert_eq!(
            unsafe { openiec61850_arena_journal_store_deinit(journal, jl) },
            0
        );
        assert_eq!(unsafe { openiec61850_arena_server_rcb_deinit(r, rl) }, 0);
        assert_eq!(unsafe { openiec61850_arena_model_deinit(model, ml) }, 0);
        assert_eq!(unsafe { openiec61850_arena_server_deinit(server, sl) }, 0);
    }
}
