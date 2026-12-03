//! Scoped wire queries, copied input lifetime and original count/cursor across handoffs.
use super::*;
use openiec61850_mms::{
    journal::{JournalLimits, JournalStart, JournalStop, decode_read_journal_request},
    variable_access::ObjectName,
};

fn input(scope: u32) -> OpenIec61850LogQueryInput {
    OpenIec61850LogQueryInput {
        scope,
        reserved: 0,
        domain: span(if scope == 2 { b"LD" } else { b"" }),
        item: span(b"LLN0$log"),
        after_time: span(if scope == 1 {
            b"\0\0\0\x07"
        } else {
            b"\0\0\0\x07\0\x01"
        }),
        after_entry_id: span(b"\xc8"),
        entry_count: 4,
        reserved_tail: 0,
    }
}
fn copy(value: OpenIec61850Bytes) -> Vec<u8> {
    if value.length == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(value.data, value.length) }.to_vec()
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One C ABI exchange covers copied inputs, detached metadata and resumed publication"
)]
fn entry_start_survives_detach_and_resumes_after_original_entry_eviction() {
    for filtered in [false, true] {
        check_entry_start_recovery(filtered);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One complete wire and recovery scenario"
)]
fn check_entry_start_recovery(filtered: bool) {
    let clock = Cell::new(1);
    let mut client = Client::new(&clock);
    let mut start = [255];
    let mut tag = *b"v";
    let filters = [span(&tag)];
    let mut spec = OpenIec61850LogEntryQuery {
        base: input(2),
        start_entry_id: span(&start),
    };
    let begin = |spec| unsafe {
        if filtered {
            openiec61850_ied_client_begin_recoverable_log_entry_filtered(
                client.ptr,
                spec,
                filters.as_ptr(),
                filters.len(),
                bounds(),
                70,
            )
        } else {
            openiec61850_ied_client_begin_recoverable_log_entry(client.ptr, spec, bounds(), 70)
        }
    };
    let writes = client.writes.get();
    assert_eq!(begin(spec), OPENIEC61850_STATUS_INVALID_ARGUMENT);
    spec.base.after_time = span(b"");
    spec.base.after_entry_id = span(b"");
    spec.base.entry_count = -3;
    assert_eq!(begin(spec), OPENIEC61850_STATUS_INVALID_ARGUMENT);
    spec.base.entry_count = 3;
    assert_eq!(
        begin(OpenIec61850LogEntryQuery {
            start_entry_id: span(b""),
            ..spec
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        begin(OpenIec61850LogEntryQuery {
            start_entry_id: span(&[7; 65]),
            ..spec
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(begin(spec), 0);
    assert_eq!(client.writes.get(), writes);
    start.fill(0);
    tag.fill(0);
    let expected_filters = if filtered {
        &[b"v".as_slice()][..]
    } else {
        &[]
    };
    let mut accepted = false;
    for _ in 0..10000 {
        client.poll();
        if client.info().accepted_entries == 2 {
            let mut evidence = metadata(client.cursor(0), 11, 10);
            evidence.profile = 1;
            assert_eq!(
                unsafe { openiec61850_ied_client_log_history(client.ptr, 0, evidence) },
                0
            );
            accepted = true;
            break;
        }
        if let Some(bytes) = client.pump() {
            let (_, query) = decode_read_journal_request(&bytes, JournalLimits::default()).unwrap();
            assert_eq!(query.start, Some(JournalStart::Entry(b"\xff")));
            assert_eq!(query.variables, expected_filters);
            assert_eq!(query.stop, Some(JournalStop::Entries(3)));
            fixture::respond(&mut client, &bytes, &[255, 2], true, None);
        }
    }
    assert!(accepted);
    fail(&mut client, false, 11, 10);
    let saved = Saved::take(&client);
    drop(client);
    let mut view = OpenIec61850LogEntryQuery {
        start_entry_id: span(b"sentinel"),
        ..spec
    };
    assert_eq!(
        unsafe { openiec61850_log_resume_query_entry(saved.0, &raw mut view) },
        0
    );
    assert_eq!(copy(view.start_entry_id), [255]);
    assert_eq!(view.base.scope, 2);
    assert_eq!(copy(view.base.domain), b"LD");
    assert_eq!(copy(view.base.item), b"LLN0$log");
    assert_eq!(view.base.entry_count, 3);
    assert_eq!(view.base.after_entry_id.length, 0);
    let mut count = 99;
    assert_eq!(
        unsafe {
            openiec61850_log_resume_query_filters(saved.0, core::ptr::null_mut(), 0, &raw mut count)
        },
        0
    );
    assert_eq!(count, expected_filters.len());
    let mut table = [span(b"sentinel")];
    if filtered {
        assert_eq!(
            unsafe {
                openiec61850_log_resume_query_filters(
                    saved.0,
                    table.as_mut_ptr(),
                    0,
                    &raw mut count,
                )
            },
            crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(count, 1);
        assert_eq!(copy(table[0]), b"sentinel");
    }
    assert_eq!(
        unsafe {
            openiec61850_log_resume_query_filters(
                saved.0,
                table.as_mut_ptr(),
                table.len(),
                &raw mut count,
            )
        },
        0
    );
    assert_eq!(count, expected_filters.len());
    if filtered {
        assert_eq!(copy(table[0]), b"v");
    }
    assert_eq!(
        unsafe { openiec61850_log_resume_query(saved.0, &raw mut view.base) },
        OPENIEC61850_STATUS_INVALID_STATE
    );

    let mut client = Client::new(&clock);
    let mut evidence = metadata(saved.cursor(), 11, 11);
    evidence.profile = 1;
    assert_eq!(
        unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, evidence) },
        0
    );
    let sentinel = span(b"sentinel");
    view.start_entry_id = sentinel;
    assert_eq!(
        unsafe { openiec61850_log_resume_query_entry(saved.0, &raw mut view) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(copy(view.start_entry_id), b"sentinel");
    if filtered {
        client.peer = None;
        let mut disconnected = false;
        for _ in 0..10000 {
            let mut evidence = metadata(client.cursor(0), 11, 11);
            evidence.profile = 1;
            assert_eq!(
                unsafe { openiec61850_ied_client_log_history(client.ptr, 1, evidence) },
                0
            );
            let event = client.poll();
            if event.kind == 2 {
                assert_ne!(event.status, 0);
                disconnected = true;
                break;
            }
        }
        assert!(disconnected);
        assert_eq!(client.info().accepted_entries, 2);
        assert_eq!(client.info().deadline_ms, 71);
        let repeated = Saved::take(&client);
        drop(client);
        clock.set(2);
        client = Client::new(&clock);
        let mut evidence = metadata(repeated.cursor(), 11, 11);
        evidence.profile = 1;
        evidence.observed_at_ms = 2;
        assert_eq!(
            unsafe { openiec61850_ied_client_resume_log(client.ptr, repeated.0, evidence) },
            0
        );
    }
    for _ in 0..10000 {
        let mut evidence = metadata(client.cursor(0), 11, 11);
        evidence.profile = 1;
        evidence.observed_at_ms = clock.get();
        assert_eq!(
            unsafe { openiec61850_ied_client_log_history(client.ptr, 1, evidence) },
            0
        );
        let event = client.poll();
        if event.kind == 2 {
            assert_eq!((event.operation, event.status), (10, 0));
            assert_eq!(client.info().accepted_entries, 3);
            assert_eq!(client.info().deadline_ms, 71);
            let mut log = core::ptr::null_mut();
            assert_eq!(
                unsafe { openiec61850_ied_client_take_log(client.ptr, &raw mut log) },
                0
            );
            let mut count = 0;
            assert_eq!(unsafe { openiec61850_log_count(log, &raw mut count) }, 0);
            assert_eq!(count, 3);
            unsafe { openiec61850_log_destroy(log) };
            return;
        }
        if let Some(bytes) = client.pump() {
            let (_, query) = decode_read_journal_request(&bytes, JournalLimits::default()).unwrap();
            assert_eq!(query.start, None);
            assert_eq!(query.variables, expected_filters);
            assert_eq!(query.stop, Some(JournalStop::Entries(1)));
            fixture::respond(&mut client, &bytes, &[9], false, Some(2));
        }
    }
    panic!("entry start recovery");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the detached view and native handoff in one fixture"
)]
fn extended_selectors_survive_handoff_and_are_inspectable() {
    let clock = Cell::new(1);
    let mut client = Client::new(&clock);
    let mut start = [0, 0, 0, 6, 0, 1];
    let mut stop = [0, 0, 0, 1, 0, 2];
    let mut tag = *b"v";
    let mut filters = [span(&tag), span(b"other")];
    let mut spec = OpenIec61850LogQuerySelectors {
        base: input(2),
        start_time: span(&start),
        stop_time: span(&stop),
        filters: filters.as_ptr(),
        filter_count: filters.len(),
    };
    let begin = |spec| unsafe {
        openiec61850_ied_client_begin_recoverable_log_selectors(client.ptr, spec, bounds(), 70)
    };
    let writes = client.writes.get();
    assert_eq!(begin(spec), OPENIEC61850_STATUS_INVALID_ARGUMENT);
    spec.base.entry_count = 0;
    let invalid_time = [0xff; 6];
    for invalid in [
        OpenIec61850LogQuerySelectors {
            start_time: span(&invalid_time),
            ..spec
        },
        OpenIec61850LogQuerySelectors {
            stop_time: span(&invalid_time),
            ..spec
        },
    ] {
        assert_eq!(begin(invalid), OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    assert_eq!(client.writes.get(), writes);
    assert_eq!(
        begin(OpenIec61850LogQuerySelectors {
            filters: core::ptr::null(),
            ..spec
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        begin(OpenIec61850LogQuerySelectors {
            start_time: spec.stop_time,
            stop_time: spec.start_time,
            ..spec
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(begin(spec), 0);
    assert_eq!(client.writes.get(), writes);
    start.fill(0);
    stop.fill(0);
    tag.fill(0);
    filters.fill(span(&[]));
    let mut admitted = false;
    for _ in 0..10000 {
        client.poll();
        if client.info().accepted_entries == 2 {
            let mut evidence = metadata(client.cursor(0), 11, 10);
            evidence.profile = 1;
            assert_eq!(
                unsafe { openiec61850_ied_client_log_history(client.ptr, 0, evidence) },
                0
            );
            admitted = true;
            break;
        }
        if let Some(bytes) = client.pump() {
            check_dated_wire(&bytes, 200);
            fixture::respond(&mut client, &bytes, &[255, 2], true, Some(200));
        }
    }
    assert!(admitted);
    fail(&mut client, false, 11, 10);
    let saved = Saved::take(&client);
    drop(client);
    let mut view = spec;
    assert_eq!(
        unsafe {
            openiec61850_log_resume_query_selectors(
                saved.0,
                core::ptr::null_mut(),
                0,
                &raw mut view,
            )
        },
        0
    );
    assert_eq!(view.filter_count, 2);
    assert!(view.filters.is_null());
    assert_eq!(copy(view.base.after_entry_id), [200]);
    assert_eq!(copy(view.start_time), [0, 0, 0, 6, 0, 1]);
    assert_eq!(copy(view.stop_time), [0, 0, 0, 1, 0, 2]);
    let mut table = [span(b"sentinel"); 2];
    assert_eq!(
        unsafe {
            openiec61850_log_resume_query_selectors(saved.0, table.as_mut_ptr(), 1, &raw mut view)
        },
        OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    assert!(view.filters.is_null());
    assert_eq!(copy(table[0]), b"sentinel");
    assert_eq!(
        unsafe {
            openiec61850_log_resume_query_selectors(saved.0, table.as_mut_ptr(), 2, &raw mut view)
        },
        0
    );
    assert_eq!(view.filters, table.as_ptr());
    assert_eq!(table.map(copy), [b"v".to_vec(), b"other".to_vec()]);

    let mut client = Client::new(&clock);
    let mut evidence = metadata(saved.cursor(), 11, 10);
    evidence.profile = 1;
    assert_eq!(
        unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, evidence) },
        0
    );
    assert_eq!(
        unsafe {
            openiec61850_log_resume_query_selectors(
                saved.0,
                core::ptr::null_mut(),
                0,
                &raw mut view,
            )
        },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    for _ in 0..10000 {
        let mut evidence = metadata(client.cursor(0), 11, 10);
        evidence.profile = 1;
        assert_eq!(
            unsafe { openiec61850_ied_client_log_history(client.ptr, 1, evidence) },
            0
        );
        let event = client.poll();
        if event.kind == 2 {
            assert_eq!((event.operation, event.status), (10, 0));
            assert_eq!(client.info().accepted_entries, 3);
            let mut log = core::ptr::null_mut();
            assert_eq!(
                unsafe { openiec61850_ied_client_take_log(client.ptr, &raw mut log) },
                0
            );
            let mut count = 0;
            assert_eq!(unsafe { openiec61850_log_count(log, &raw mut count) }, 0);
            assert_eq!(count, 3);
            unsafe { openiec61850_log_destroy(log) };
            return;
        }
        if let Some(bytes) = client.pump() {
            check_dated_wire(&bytes, 2);
            fixture::respond(&mut client, &bytes, &[9], false, Some(2));
        }
    }
    panic!("filtered dated recovery");
}

fn check_dated_wire(bytes: &[u8], after: u8) {
    let (_, query) = decode_read_journal_request(bytes, JournalLimits::default()).unwrap();
    assert_eq!(query.start, Some(JournalStart::Time(&[0, 0, 0, 6, 0, 1])));
    assert_eq!(query.stop, Some(JournalStop::Time(&[0, 0, 0, 1, 0, 2])));
    assert_eq!(query.variables, [b"v".as_slice(), b"other".as_slice()]);
    assert_eq!(query.after.unwrap().entry_id, [after]);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Exercise reverse selector admission, handoff and completion together"
)]
fn extended_reverse_selectors_preserve_count_and_refuse_advanced_retention() {
    let clock = Cell::new(1);
    let mut client = Client::new(&clock);
    let mut spec = OpenIec61850LogQuerySelectors {
        base: input(2),
        start_time: span(&[]),
        stop_time: span(&[]),
        filters: core::ptr::null(),
        filter_count: 0,
    };
    spec.base.entry_count = -3;
    assert_eq!(
        unsafe {
            openiec61850_ied_client_begin_recoverable_log_query(client.ptr, spec.base, bounds(), 70)
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_ied_client_begin_recoverable_log_selectors(
                client.ptr,
                OpenIec61850LogQuerySelectors {
                    start_time: span(b"\0\0\0\x01"),
                    ..spec
                },
                bounds(),
                70,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_ied_client_begin_recoverable_log_selectors(client.ptr, spec, bounds(), 70)
        },
        0
    );
    let mut admitted = false;
    for _ in 0..10000 {
        client.poll();
        if client.info().accepted_entries == 2 {
            let mut evidence = metadata(client.cursor(0), 11, 10);
            evidence.profile = 3;
            assert_eq!(
                unsafe { openiec61850_ied_client_log_history(client.ptr, 0, evidence) },
                0
            );
            admitted = true;
            break;
        }
        if let Some(bytes) = client.pump() {
            check_wire(&bytes, 2, 200, -3);
            fixture::respond(&mut client, &bytes, &[255, 2], true, Some(200));
        }
    }
    assert!(admitted);
    fail(&mut client, false, 11, 10);
    let saved = Saved::take(&client);
    drop(client);
    let mut view = spec;
    assert_eq!(
        unsafe {
            openiec61850_log_resume_query_selectors(
                saved.0,
                core::ptr::null_mut(),
                0,
                &raw mut view,
            )
        },
        0
    );
    assert_eq!(view.base.entry_count, -3);
    assert_eq!(copy(view.base.after_entry_id), [200]);
    let mut client = Client::new(&clock);
    let mut evidence = metadata(saved.cursor(), 11, 11);
    evidence.profile = 3;
    let writes = client.writes.get();
    assert_eq!(
        unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, evidence) },
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    assert_eq!(client.writes.get(), writes);
    let mut assessment = OpenIec61850LogHistoryAssessment {
        status: 0,
        reason: 0,
    };
    assert_eq!(
        unsafe { openiec61850_log_resume_history_status(saved.0, &raw mut assessment) },
        0
    );
    assert_eq!(assessment.reason, 18);
    evidence.retained_from = 10;
    assert_eq!(
        unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, evidence) },
        0
    );
    for _ in 0..10000 {
        let mut evidence = metadata(client.cursor(0), 11, 10);
        evidence.profile = 3;
        assert_eq!(
            unsafe { openiec61850_ied_client_log_history(client.ptr, 1, evidence) },
            0
        );
        let event = client.poll();
        if event.kind == 2 {
            assert_eq!((event.operation, event.status), (10, 0));
            assert_eq!(client.info().accepted_entries, 3);
            let mut log = core::ptr::null_mut();
            assert_eq!(
                unsafe { openiec61850_ied_client_take_log(client.ptr, &raw mut log) },
                0
            );
            unsafe { openiec61850_log_destroy(log) };
            return;
        }
        if let Some(bytes) = client.pump() {
            check_wire(&bytes, 2, 2, -1);
            fixture::respond(&mut client, &bytes, &[1], false, Some(2));
        }
    }
    panic!("reverse recovery");
}
fn begin_copied(client: &Client, scope: u32) {
    let mut spec = input(scope);
    let mut domain = copy(spec.domain);
    let mut item = copy(spec.item);
    let mut time = copy(spec.after_time);
    let mut id = copy(spec.after_entry_id);
    spec.domain = span(&domain);
    spec.item = span(&item);
    spec.after_time = span(&time);
    spec.after_entry_id = span(&id);
    assert_eq!(
        unsafe {
            openiec61850_ied_client_begin_recoverable_log_query(client.ptr, spec, bounds(), 70)
        },
        0
    );
    domain.fill(b'z');
    item.fill(b'x');
    time.fill(0);
    id.fill(0);
}
fn check_wire(bytes: &[u8], scope: u32, after: u8, remaining: i32) {
    let (_, query) = decode_read_journal_request(bytes, JournalLimits::default()).unwrap();
    let expected = if scope == 1 {
        ObjectName::VmdSpecific(b"LLN0$log")
    } else {
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$log",
        }
    };
    assert_eq!(query.name, expected);
    assert_eq!(query.start, None);
    assert_eq!(query.variables, [] as [&[u8]; 0]);
    assert_eq!(query.stop, Some(JournalStop::Entries(remaining)));
    let cursor = query.after.unwrap();
    assert_eq!(cursor.entry_id, [after]);
    let expected_time = if after == 200 {
        copy(input(scope).after_time)
    } else {
        b"\0\0\0\x07\0\x01".to_vec()
    };
    assert_eq!(cursor.time, expected_time);
}
fn prefix_scoped(clock: &Cell<u64>, scope: u32) -> Client {
    let mut client = Client::new(clock);
    let writes = client.writes.get();
    begin_copied(&client, scope);
    assert_eq!(writes, client.writes.get());
    for _ in 0..10000 {
        client.poll();
        if client.info().accepted_entries == 2 {
            client.source(0, 0, 11, 10);
            return client;
        }
        if let Some(bytes) = client.pump() {
            check_wire(&bytes, scope, 200, 4);
            fixture::respond(&mut client, &bytes, &[255, 2], true, Some(200));
        }
    }
    panic!("scoped retained prefix");
}
fn original(saved: &Saved, scope: u32) {
    assert_eq!(
        unsafe { openiec61850_log_resume_query(saved.0, saved.0.cast()) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let mut view = input(0);
    assert_eq!(
        unsafe { openiec61850_log_resume_query(saved.0, &raw mut view) },
        0
    );
    assert_eq!(
        (
            view.scope,
            view.reserved,
            view.reserved_tail,
            view.entry_count
        ),
        (scope, 0, 0, 4)
    );
    assert_eq!(copy(view.domain), copy(input(scope).domain));
    assert_eq!(copy(view.item), b"LLN0$log");
    assert_eq!(copy(view.after_time), copy(input(scope).after_time));
    assert_eq!(copy(view.after_entry_id), [200]);
}
#[derive(Clone, Copy)]
struct Tail {
    after: u8,
    remaining: i32,
    position: u64,
    retained: u64,
    last: u8,
}
fn tail(client: &mut Client, scope: u32, page: Tail) {
    let before = client.info().accepted_entries;
    for _ in 0..10000 {
        client.source(1, 0, page.position, page.retained);
        client.poll();
        if client.info().accepted_entries == before + 1 {
            return;
        }
        if let Some(bytes) = client.pump() {
            check_wire(&bytes, scope, page.after, page.remaining);
            // Even the last page reports more follows: the original whole-query count ends it.
            fixture::respond(client, &bytes, &[page.last], true, Some(page.after));
        }
    }
    panic!("scoped resumed page");
}

#[test]
fn c_scoped_query_copies_inputs_and_preserves_count_and_lower_cursor_across_two_losses() {
    for scope in [1, 2] {
        let clock = Cell::new(1);
        let mut old = prefix_scoped(&clock, scope);
        fail(&mut old, false, 11, 10);
        let saved = Saved::take(&old);
        original(&saved, scope);
        drop(old);
        let mut client = Client::new(&clock);
        saved.resume(&client, 11, 10);
        let mut untouched = input(91);
        assert_eq!(
            unsafe { openiec61850_log_resume_query(saved.0, &raw mut untouched) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(untouched.scope, 91);
        tail(
            &mut client,
            scope,
            Tail {
                after: 2,
                remaining: 2,
                position: 11,
                retained: 10,
                last: 9,
            },
        );
        client.source(2, 1, 12, 12);
        client.source(1, 0, 12, 12);
        client.poll();
        fail(&mut client, true, 12, 12);
        let saved = Saved::take(&client);
        original(&saved, scope); // Still count=4/after=200, not count=1/after=9.
        drop(client);
        let mut client = Client::new(&clock);
        saved.resume(&client, 12, 12);
        tail(
            &mut client,
            scope,
            Tail {
                after: 9,
                remaining: 1,
                position: 12,
                retained: 12,
                last: 17,
            },
        );
        assert_eq!(client.info().outcome, 1); // Wire-complete count is still source-gated.
        client.source(2, 1, 13, 13);
        client.source(1, 0, 13, 13);
        let event = client.poll();
        assert_eq!((event.kind, event.operation, event.status), (2, 10, 0));
        let accounting = client.info();
        assert_eq!(
            (
                accounting.requested_pages,
                accounting.accepted_pages,
                accounting.accepted_entries,
                accounting.deadline_ms
            ),
            (5, 3, 4, 71)
        );
        let mut log = std::ptr::null_mut();
        assert_eq!(
            unsafe { openiec61850_ied_client_take_log(client.ptr, &raw mut log) },
            0
        );
        let mut count = 0;
        assert_eq!(unsafe { openiec61850_log_count(log, &raw mut count) }, 0);
        assert_eq!(count, 4);
        unsafe {
            openiec61850_log_destroy(log);
        }
    }
}

#[test]
fn c_scoped_query_refuses_invalid_shapes_and_overlap_without_replacing_active_query() {
    let clock = Cell::new(1);
    let client = prefix(&clock);
    let before = client.info();
    let writes = client.writes.get();
    for bad in 0..16 {
        let mut spec = input(2);
        match bad {
            0 => spec.scope = 0,
            1 => spec.scope = 3,
            2 => spec.reserved = 1,
            3 => spec.reserved_tail = 1,
            4 => spec.entry_count = -1,
            5 => spec.entry_count = i32::MIN,
            6 => spec.item = span(&[]),
            7 => spec.domain = span(&[]),
            8 => spec.scope = 1, // Nonempty domain is not silently discarded.
            9 => spec.after_time = span(&[]),
            10 => spec.after_entry_id = span(&[]),
            11 => spec.after_time = span(b"12345"),
            12 => spec.after_time = span(b"\x05\x26\x5c\0"), // 86,400,000 ms.
            13 => {
                spec.after_entry_id = OpenIec61850Bytes {
                    data: std::ptr::null(),
                    length: 65,
                }
            }
            14 => {
                spec.item = OpenIec61850Bytes {
                    data: client.ptr.cast(),
                    length: 1,
                }
            }
            15 => {
                spec.domain = OpenIec61850Bytes {
                    data: std::ptr::null(),
                    length: 257,
                }
            }
            _ => unreachable!(),
        }
        assert_eq!(
            unsafe {
                openiec61850_ied_client_begin_recoverable_log_query(client.ptr, spec, bounds(), 70)
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT,
            "case {bad}"
        );
        let after = client.info();
        assert_eq!(
            (
                after.outcome,
                after.deadline_ms,
                after.requested_pages,
                after.accepted_entries
            ),
            (
                before.outcome,
                before.deadline_ms,
                before.requested_pages,
                before.accepted_entries
            )
        );
        assert_eq!(client.writes.get(), writes);
    }
    assert_eq!(
        unsafe {
            openiec61850_ied_client_begin_recoverable_log_query(client.ptr, input(2), bounds(), 70)
        },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_client_abandon_log(client.ptr) },
        0
    );
}

#[test]
fn c_scoped_query_accepts_zero_count_and_absent_initial_cursor_without_adding_wire_selectors() {
    let clock = Cell::new(1);
    let mut client = Client::new(&clock);
    let mut spec = input(1);
    spec.entry_count = 0;
    spec.after_time = span(&[]);
    spec.after_entry_id = span(&[]);
    assert_eq!(
        unsafe {
            openiec61850_ied_client_begin_recoverable_log_query(client.ptr, spec, bounds(), 70)
        },
        0
    );
    for _ in 0..10000 {
        client.poll();
        if let Some(bytes) = client.pump() {
            let (_, query) = decode_read_journal_request(&bytes, JournalLimits::default()).unwrap();
            assert_eq!(query.name, ObjectName::VmdSpecific(b"LLN0$log"));
            assert_eq!((query.start, query.stop, query.after), (None, None, None));
            assert_eq!(
                unsafe { openiec61850_ied_client_abandon_log(client.ptr) },
                0
            );
            return;
        }
    }
    panic!("unbounded initial query");
}

#[test]
fn c_scoped_query_count_does_not_override_resource_cap_or_publish_a_truncated_result() {
    let clock = Cell::new(1);
    let mut client = Client::new(&clock);
    let mut spec = input(1);
    spec.entry_count = 5;
    let mut limits = bounds();
    limits.entries = 2;
    assert_eq!(
        unsafe {
            openiec61850_ied_client_begin_recoverable_log_query(client.ptr, spec, limits, 70)
        },
        0
    );
    let mut first = true;
    let mut admitted = false;
    let mut failed = false;
    for _ in 0..10000 {
        let event = client.poll();
        if event.kind == 2 {
            assert_ne!(event.status, 0);
            failed = true;
            break;
        }
        if client.info().accepted_entries == 2 && !admitted {
            client.source(0, 0, 11, 10);
            admitted = true;
        }
        if let Some(bytes) = client.pump() {
            if first {
                check_wire(&bytes, 1, 200, 5);
                fixture::respond(&mut client, &bytes, &[255, 2], true, Some(200));
                first = false;
            } else {
                check_wire(&bytes, 1, 2, 3);
                fixture::respond(&mut client, &bytes, &[9], false, Some(2));
            }
        }
    }
    assert!(admitted && failed);
    let accounting = client.info();
    assert_eq!(
        (
            accounting.outcome,
            accounting.accepted_pages,
            accounting.accepted_entries
        ),
        (3, 1, 2)
    );
    let mut log = std::ptr::null_mut();
    let mut recovery = std::ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_ied_client_take_log(client.ptr, &raw mut log) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_client_take_log_resume(client.ptr, 1024, &raw mut recovery) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert!(log.is_null() && recovery.is_null());
    assert_eq!(
        unsafe { openiec61850_ied_client_abandon_log(client.ptr) },
        0
    );
}
