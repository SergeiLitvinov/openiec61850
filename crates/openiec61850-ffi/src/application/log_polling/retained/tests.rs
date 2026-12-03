//! Native export tests with fragmented callbacks, explicit RAM evidence and replaced clients.
use crate::*;
use openiec61850_mms::{
    connection::{MmsConnection, MmsPumpStatus},
    runner::MmsEvent,
};
use openiec61850_platform::{MonotonicClock, NeverCancel, OperationContext};
use std::{cell::Cell, ffi::c_void, io};
pub(in crate::application) mod fixture;
mod selectors;
use fixture::Client;
struct Clock;
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}
fn context() -> OperationContext<'static> {
    OperationContext::new(1000, &Clock, &NeverCancel)
}
fn span(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
fn bounds() -> OpenIec61850LogLimits {
    OpenIec61850LogLimits {
        pages: 5,
        entries: 4,
        bytes: 4096,
    }
}
fn metadata(
    cursor: OpenIec61850LogCursor,
    position: u64,
    retained_from: u64,
) -> OpenIec61850LogHistoryInput {
    OpenIec61850LogHistoryInput {
        profile: 2,
        has_position: 1,
        source: span(b"source"),
        history: span(b"history"),
        time: cursor.time,
        entry_id: cursor.entry_id,
        anchor_position: position,
        retained_from,
        next_position: 14,
        observed_at_ms: 1,
        maximum_age_ms: 100,
        maximum_observation_bytes: 1024,
        maximum_context_bytes: 1024,
    }
}
struct Saved(*mut OpenIec61850LogResumeState);
impl Drop for Saved {
    fn drop(&mut self) {
        assert_eq!(unsafe { openiec61850_log_resume_destroy(self.0) }, 0);
    }
}
impl Saved {
    fn take(client: &Client) -> Self {
        let mut value = std::ptr::null_mut();
        assert_eq!(
            unsafe { openiec61850_ied_client_take_log_resume(client.ptr, 1024, &raw mut value) },
            0
        );
        Self(value)
    }
    fn cursor(&self) -> OpenIec61850LogCursor {
        let mut value = OpenIec61850LogCursor {
            time: span(&[]),
            entry_id: span(&[]),
        };
        assert_eq!(
            unsafe { openiec61850_log_resume_cursor(self.0, 0, &raw mut value) },
            0
        );
        value
    }
    fn resume(&self, client: &Client, position: u64, retained: u64) {
        assert_eq!(
            unsafe {
                openiec61850_ied_client_resume_log(
                    client.ptr,
                    self.0,
                    metadata(self.cursor(), position, retained),
                )
            },
            0
        );
    }
}
fn prefix(clock: &Cell<u64>) -> Client {
    let mut client = Client::new(clock);
    assert_eq!(
        unsafe {
            openiec61850_ied_client_begin_recoverable_log(
                client.ptr,
                span(b"LD/LLN0.log"),
                bounds(),
                70,
            )
        },
        0
    );
    for _ in 0..10000 {
        client.poll();
        if client.info().accepted_entries == 2 {
            client.source(0, 0, 11, 10);
            return client;
        }
        if let Some(bytes) = client.pump() {
            fixture::respond(&mut client, &bytes, &[255, 2], true, None);
        }
    }
    panic!("C retained prefix");
}
fn fail(client: &mut Client, resumed: bool, position: u64, retained: u64) {
    client.peer = None;
    for _ in 0..10000 {
        if resumed {
            client.source(1, 0, position, retained);
        }
        let event = client.poll();
        if event.kind == 2 {
            assert_ne!(event.status, 0);
            assert_eq!(client.info().outcome, 3);
            return;
        }
    }
    panic!("C transport EOF");
}
fn page(client: &mut Client, after: u8, position: u64, retained: u64, last: u8, more: bool) {
    let initial = client.info().accepted_entries;
    for _ in 0..10000 {
        client.source(1, 0, position, retained);
        client.poll();
        if client.info().accepted_entries == initial + 1 {
            return;
        }
        if let Some(bytes) = client.pump() {
            fixture::respond(client, &bytes, &[last], more, Some(after));
        }
    }
    panic!("C resumed page");
}

#[test]
fn c_owned_journal_repeated_handoff_dense_advancement_and_complete_only_snapshot() {
    let clock = Cell::new(1);
    let mut old = prefix(&clock);
    fail(&mut old, false, 11, 10);
    assert_eq!(
        unsafe {
            openiec61850_ied_client_begin_recoverable_log(
                old.ptr,
                span(b"LD/LLN0.log"),
                bounds(),
                70,
            )
        },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_ied_client_take_log_resume(old.ptr, 1024, old.ptr.cast()) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let saved = Saved::take(&old);
    drop(old);
    let mut client = Client::new(&clock);
    saved.resume(&client, 11, 10);
    let writes = client.writes.get();
    assert_eq!(client.poll().kind, 0);
    assert_eq!(client.writes.get(), writes);
    page(&mut client, 2, 11, 10, 9, true);
    let mut untouched = std::ptr::dangling_mut::<OpenIec61850LogResumeState>();
    assert_eq!(
        unsafe { openiec61850_ied_client_take_log_resume(client.ptr, 1024, &raw mut untouched) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(untouched, std::ptr::dangling_mut());
    client.source(2, 1, 12, 12);
    client.source(1, 0, 12, 12);
    client.poll(); // Post-advancement receipt releases Progress without I/O.
    fail(&mut client, true, 12, 12);
    let saved = Saved::take(&client);
    assert_eq!(client.info().requested_pages, 4);
    drop(client);
    let mut client = Client::new(&clock);
    saved.resume(&client, 12, 12);
    page(&mut client, 9, 12, 12, 17, false);
    client.source(2, 1, 13, 13);
    let mut snapshot = std::ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_ied_client_take_log(client.ptr, &raw mut snapshot) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    client.source(1, 0, 13, 13);
    let event = client.poll();
    assert_eq!((event.kind, event.operation, event.status), (2, 10, 0));
    let info = client.info();
    assert_eq!(
        (
            info.requested_pages,
            info.accepted_pages,
            info.accepted_entries,
            info.deadline_ms
        ),
        (5, 3, 4, 71)
    );
    assert_eq!(
        unsafe { openiec61850_ied_client_take_log(client.ptr, &raw mut snapshot) },
        0
    );
    drop(client);
    let mut count = 0;
    assert_eq!(
        unsafe { openiec61850_log_count(snapshot, &raw mut count) },
        0
    );
    assert_eq!(count, 4);
    unsafe {
        openiec61850_log_destroy(snapshot);
    }
}

#[test]
fn c_owned_journal_clock_source_refusal_and_original_deadline_do_not_refresh_state() {
    let clock = Cell::new(1);
    let old = prefix(&clock);
    let saved = Saved::take(&old);
    let wrong_clock = Cell::new(1);
    let wrong = Client::new(&wrong_clock);
    let input = metadata(saved.cursor(), 11, 10);
    assert_eq!(
        unsafe { openiec61850_ied_client_resume_log(wrong.ptr, saved.0, input) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let client = Client::new(&clock);
    let mut input = metadata(saved.cursor(), 11, 10);
    let writes = client.writes.get();
    for malformed in [
        OpenIec61850LogHistoryInput {
            time: span(&[0xff; 4]),
            ..input
        },
        OpenIec61850LogHistoryInput {
            entry_id: span(&[]),
            ..input
        },
    ] {
        assert_eq!(
            unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, malformed) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(client.writes.get(), writes);
    }
    input.history = span(b"other-history");
    assert_eq!(
        unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, input) },
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    let mut refusal = OpenIec61850LogHistoryAssessment::default();
    assert_eq!(
        unsafe { openiec61850_log_resume_history_status(saved.0, &raw mut refusal) },
        0
    );
    assert_eq!((refusal.status, refusal.reason), (3, 8));
    clock.set(72);
    let input = metadata(saved.cursor(), 11, 10);
    assert_eq!(
        unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, input) },
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    let mut info = OpenIec61850LogRecovery::default();
    assert_eq!(
        unsafe { openiec61850_log_resume_recovery(saved.0, &raw mut info) },
        0
    );
    assert_eq!(
        (info.outcome, info.deadline_ms, info.requested_pages),
        (3, 71, 2)
    );
    assert_eq!(client.writes.get(), writes);
    let mut cursor = OpenIec61850LogCursor {
        time: span(&[]),
        entry_id: span(&[]),
    };
    assert_eq!(
        unsafe { openiec61850_log_resume_cursor(saved.0, 0, &raw mut cursor) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
}

#[test]
fn c_owned_journal_dense_gap_retires_data_and_copy_refusal_keeps_it_private() {
    for (retained_from, reason) in [(None, 16), (Some(13), 13), (Some(14), 15)] {
        check_dense_gap(retained_from, reason);
    }
}

fn check_dense_gap(retained_from: Option<u64>, reason: u32) {
    let clock = Cell::new(1);
    let old = prefix(&clock);
    let saved = Saved::take(&old);
    let mut client = Client::new(&clock);
    saved.resume(&client, 11, 10);
    page(&mut client, 2, 11, 10, 9, true);
    let mut input = metadata(client.cursor(1), 12, 12);
    input.maximum_observation_bytes = 1;
    let writes = client.writes.get();
    assert_eq!(
        unsafe { openiec61850_ied_client_log_history(client.ptr, 2, input) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(client.info().outcome, 1);
    let mut input = metadata(client.cursor(1), 13, 13);
    if let Some(retained_from) = retained_from {
        input.has_position = 0;
        input.anchor_position = 0;
        input.retained_from = retained_from;
    }
    assert_eq!(
        unsafe { openiec61850_ied_client_log_history(client.ptr, 2, input) },
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    let mut refusal = OpenIec61850LogHistoryAssessment::default();
    assert_eq!(
        unsafe { openiec61850_ied_client_log_history_status(client.ptr, &raw mut refusal) },
        0
    );
    assert_eq!(
        (refusal.status, refusal.reason),
        (if reason == 13 { 3 } else { 2 }, reason)
    );
    assert_eq!(client.info().outcome, 3);
    let mut state = std::ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_ied_client_take_log_resume(client.ptr, 1024, &raw mut state) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert!(state.is_null());
    assert_eq!(
        unsafe { openiec61850_ied_client_abandon_log(client.ptr) },
        0
    );
    assert_eq!(client.writes.get(), writes);
}

#[test]
fn c_owned_journal_shared_clock_rollback_cannot_be_revived() {
    let clock = Cell::new(1);
    let old = prefix(&clock);
    let saved = Saved::take(&old);
    clock.set(0);
    let client = Client::new(&clock);
    let input = metadata(saved.cursor(), 11, 10);
    let writes = client.writes.get();
    assert_eq!(
        unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, input) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let mut info = OpenIec61850LogRecovery::default();
    assert_eq!(
        unsafe { openiec61850_log_resume_recovery(saved.0, &raw mut info) },
        0
    );
    assert_eq!(info.outcome, 4);
    clock.set(1);
    let input = metadata(
        OpenIec61850LogCursor {
            time: span(b"\0\0\0\x07\0\x01"),
            entry_id: span(b"\x02"),
        },
        11,
        10,
    );
    assert_eq!(
        unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, input) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(client.writes.get(), writes);
}

#[test]
fn c_owned_journal_source_spans_cannot_alias_live_handle_allocations() {
    let clock = Cell::new(1);
    let old = prefix(&clock);
    let mut input = metadata(old.cursor(0), 11, 10);
    input.source = OpenIec61850Bytes {
        data: old.ptr.cast(),
        length: 1,
    };
    let writes = old.writes.get();
    assert_eq!(
        unsafe { openiec61850_ied_client_log_history(old.ptr, 0, input) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(old.writes.get(), writes);
    let saved = Saved::take(&old);
    let client = Client::new(&clock);
    let mut input = metadata(saved.cursor(), 11, 10);
    input.history = OpenIec61850Bytes {
        data: saved.0.cast(),
        length: 1,
    };
    let writes = client.writes.get();
    assert_eq!(
        unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, input) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(client.writes.get(), writes);
    saved.resume(&client, 11, 10);
}

#[test]
fn c_history_numeric_retention_gap_requires_dense_contract_to_retire_recovery() {
    for profile in [1, 2] {
        let clock = Cell::new(1);
        let old = prefix(&clock);
        let mut input = metadata(old.cursor(0), 11, 10);
        input.profile = profile;
        assert_eq!(
            unsafe { openiec61850_ied_client_log_history(old.ptr, 0, input) },
            0
        );
        let saved = Saved::take(&old);
        let client = Client::new(&clock);
        let mut input = metadata(saved.cursor(), 11, 13);
        input.profile = profile;
        input.has_position = 0;
        input.anchor_position = 0;
        let writes = client.writes.get();
        assert_eq!(
            unsafe { openiec61850_ied_client_resume_log(client.ptr, saved.0, input) },
            OPENIEC61850_STATUS_OPERATION_FAILED
        );
        let mut assessment = OpenIec61850LogHistoryAssessment::default();
        assert_eq!(
            unsafe { openiec61850_log_resume_history_status(saved.0, &raw mut assessment) },
            0
        );
        assert_eq!(
            (assessment.status, assessment.reason),
            if profile == 1 { (3, 13) } else { (2, 15) }
        );
        let mut accounting = OpenIec61850LogRecovery::default();
        assert_eq!(
            unsafe { openiec61850_log_resume_recovery(saved.0, &raw mut accounting) },
            0
        );
        assert_eq!(accounting.outcome, if profile == 1 { 4 } else { 3 });
        let mut cursor = OpenIec61850LogCursor {
            time: span(&[]),
            entry_id: span(&[]),
        };
        assert_eq!(
            unsafe { openiec61850_log_resume_cursor(saved.0, 0, &raw mut cursor) },
            if profile == 1 {
                0
            } else {
                OPENIEC61850_STATUS_INVALID_STATE
            }
        );
        assert_eq!(client.writes.get(), writes);
    }
}
